//! Signing in with an OAuth client registered in advance, and what becomes of its secret:
//! the first exchange, refreshes, later logins, `latch push` and `latch backup`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::{now_unix_ms, pkce_s256_challenge, run_interactive_login};
use latch::custody::refresh::RefreshCoordinator;
use latch::custody::{AuthPrompt, CustodyError, OAuthStaticConfig, OAuthTokenSet};
use latch::hub::custody_sync::{pull_hub_metadata, push_routes_to_hub};
use latch::hub::server::start_hub_server;
use latch::local_clone::{LocalExportOptions, create_local_backup, restore_local_backup};
use latch::pipe::tunnel::pair_with_hub;
use latch::store::{AccountRow, Store, UpsertAccount};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Has characters that HTTP Basic must form-encode first.
const SECRET: &str = "hush:1/+secret";
/// Entered by a person who then refuses the address it would go to.
const DECLINED: &str = "hush-declined";
const CLIENT: &str = "client 1";

#[derive(Clone, Default)]
struct Rules {
    /// `token_endpoint_auth_methods_supported`, left out when None.
    methods: Option<Vec<&'static str>>,
    /// The secret the provider wants, if any.
    secret: Option<&'static str>,
    /// How it must come.
    basic: bool,
    /// Answers errors with HTTP 200, as Slack does.
    slack: bool,
    /// Offers dynamic registration, which hands out `CLIENT` and this secret.
    dcr_secret: Option<&'static str>,
    /// Added to every token answer.
    extra: Option<(&'static str, &'static str)>,
    /// Sent with HTTP 200 instead of any token answer.
    busy: Option<&'static str>,
}

/// What the provider saw at its token endpoint: the form, and the Authorization header.
type Seen = Vec<(HashMap<String, String>, Option<String>)>;

struct Provider {
    url: String,
    rules: Arc<Mutex<Rules>>,
    seen: Arc<Mutex<Seen>>,
    challenge: Arc<Mutex<String>>,
}

fn refused(form: &HashMap<String, String>, auth: Option<&str>, rules: &Rules) -> bool {
    let Some(want) = rules.secret else {
        return form.contains_key("client_secret") || auth.is_some();
    };
    if rules.basic {
        let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let expected = format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", enc(CLIENT), enc(want)))
        );
        auth != Some(expected.as_str()) || form.contains_key("client_secret")
    } else {
        auth.is_some() || form.get("client_secret").map(String::as_str) != Some(want)
    }
}

async fn provider(rules: Rules) -> Provider {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider {
        url: url.clone(),
        rules: Arc::new(Mutex::new(rules)),
        seen: Arc::default(),
        challenge: Arc::default(),
    };
    let (rules, seen, challenge) = (
        Arc::clone(&provider.rules),
        Arc::clone(&provider.seen),
        Arc::clone(&provider.challenge),
    );
    tokio::spawn(async move {
        let mut issued = 0;
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, body) = loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let want = header(head, "content-length")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= want {
                        break (head.to_owned(), body.to_owned());
                    }
                }
                if n == 0 {
                    break (text, String::new());
                }
            };
            let path = head
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let rules = rules.lock().unwrap().clone();
            let (status, answer) = match path.as_str() {
                "/.well-known/oauth-authorization-server" => {
                    let mut meta = serde_json::json!({
                        "issuer": url,
                        "authorization_endpoint": format!("{url}/authorize"),
                        "token_endpoint": format!("{url}/token"),
                    });
                    if let Some(methods) = &rules.methods {
                        meta["token_endpoint_auth_methods_supported"] = serde_json::json!(methods);
                    }
                    if rules.dcr_secret.is_some() {
                        meta["registration_endpoint"] = format!("{url}/register").into();
                    }
                    (200, meta)
                }
                "/register" => (
                    201,
                    serde_json::json!({"client_id": CLIENT, "client_secret": rules.dcr_secret}),
                ),
                "/token" => {
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    let auth = header(&head, "authorization");
                    let refused = refused(&form, auth.as_deref(), &rules)
                        || form
                            .get("code_verifier")
                            .is_some_and(|v| pkce_s256_challenge(v) != *challenge.lock().unwrap())
                        || (form["grant_type"] == "refresh_token"
                            && form["refresh_token"] != format!("rt-{issued}"));
                    let sent = form.get("client_secret").cloned().unwrap_or_default();
                    seen.lock().unwrap().push((form, auth));
                    if let Some(detail) = rules.busy {
                        (
                            200,
                            serde_json::json!({
                                "error": "temporarily_unavailable",
                                "error_description": detail,
                            }),
                        )
                    } else if refused {
                        let status = if rules.slack { 200 } else { 401 };
                        (
                            status,
                            serde_json::json!({
                                "ok": false,
                                "error": "invalid_client",
                                "access_token": "",
                                "error_description": format!("no such client secret {sent}"),
                            }),
                        )
                    } else {
                        issued += 1;
                        let mut tokens = serde_json::json!({
                            "access_token": format!("at-{issued}"),
                            "refresh_token": format!("rt-{issued}"),
                            "expires_in": 3600,
                        });
                        if let Some((key, value)) = rules.extra {
                            tokens[key] = value.into();
                        }
                        (200, tokens)
                    }
                }
                _ => (404, serde_json::json!({})),
            };
            let answer = answer.to_string();
            let _ = sock
                .write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    )
                    .as_bytes(),
                )
                .await;
        }
    });
    provider
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

/// Stands in for the person and their browser: approves at once.
struct Approves {
    challenge: Arc<Mutex<String>>,
    redirect: Mutex<String>,
    asked: Option<&'static str>,
    told: Mutex<Option<String>>,
    declines: bool,
}

impl AuthPrompt for Approves {
    fn confirm_secret_destination(&self, _route: &str, origin: &str) -> Result<(), CustodyError> {
        *self.told.lock().unwrap() = Some(origin.to_owned());
        if self.declines {
            return Err(CustodyError::OAuth("declined".to_owned()));
        }
        Ok(())
    }

    fn present_auth_url(&self, _route: &str, url: &str) -> Result<(), CustodyError> {
        assert!(!url.contains("hush"), "the secret is in the browser's URL");
        let url = url::Url::parse(url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["code_challenge_method"], "S256");
        q["code_challenge"].clone_into(&mut self.challenge.lock().unwrap());
        q["redirect_uri"].clone_into(&mut self.redirect.lock().unwrap());
        let back = url::Url::parse(&q["redirect_uri"]).unwrap();
        let target = format!("{}?code=code-1&state={}", back.path(), q["state"]);
        let port = back.port().unwrap();
        tokio::spawn(async move {
            let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let req = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            sock.write_all(req.as_bytes()).await.unwrap();
            let _ = sock.read_to_end(&mut Vec::new()).await;
        });
        Ok(())
    }

    fn client_secret(&self, route: &str) -> Result<Zeroizing<String>, CustodyError> {
        self.asked
            .map(|s| Zeroizing::new(s.to_owned()))
            .ok_or_else(|| CustodyError::OAuth(format!("asked for the secret of {route}")))
    }
}

struct Machine {
    dir: PathBuf,
    paths: StatePaths,
    key: MasterKey,
    account: AccountRow,
    oauth: OAuthStaticConfig,
    resource: String,
}

impl Machine {
    fn new(resource: &str, oauth: OAuthStaticConfig) -> Self {
        // Short: a Unix socket's path in it has to fit.
        let id = uuid::Uuid::now_v7().simple().to_string();
        let dir = std::env::temp_dir().join(format!("lcs-{}", &id[24..]));
        let paths = StatePaths::from_root(dir.join("state"), None);
        paths.ensure_dirs().unwrap();
        let route: RouteConfig = serde_json::from_value(serde_json::json!({
            "kind": "oauth2", "url": resource, "oauth": oauth,
        }))
        .unwrap();
        let mut cfg = UserConfig::default();
        cfg.routes.insert("google".to_owned(), route.clone());
        cfg.save(&paths.config_file).unwrap();
        let store = Store::open(&paths.db_file).unwrap();
        let owner_id = store.ensure_local_owner(now_unix_ms()).unwrap();
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id,
                route_key: "google",
                kind: "oauth2",
                destination_origin: &route.destination_origin(),
                issuer: None,
                token_origin: None,
                config_json: &serde_json::to_string(&route).unwrap(),
                now_ms: now_unix_ms(),
            })
            .unwrap();
        Self {
            dir,
            paths,
            key: MasterKey::generate().unwrap(),
            account,
            oauth,
            resource: resource.to_owned(),
        }
    }

    async fn login(
        &self,
        provider: &Provider,
        secret: Option<&str>,
        asked: Option<&'static str>,
    ) -> Result<String, CustodyError> {
        let prompt = Approves {
            challenge: Arc::clone(&provider.challenge),
            redirect: Mutex::default(),
            asked,
            told: Mutex::default(),
            declines: secret == Some(DECLINED),
        };
        let mut store = Store::open(&self.paths.db_file).unwrap();
        run_interactive_login(
            &mut store,
            &self.key,
            &self.account,
            &self.resource,
            &self.oauth,
            secret.map(|s| Zeroizing::new(s.to_owned())),
            &prompt,
            true,
        )
        .await?;
        // Told where the secret goes whenever one was just entered.
        let told = prompt.told.lock().unwrap().clone();
        let entered = secret.is_some() || asked.is_some();
        assert_eq!(told, entered.then(|| provider.url.clone()));
        let redirect = prompt.redirect.lock().unwrap().clone();
        Ok(redirect)
    }

    async fn refresh(&self) -> Result<Vec<u8>, CustodyError> {
        RefreshCoordinator::new(self.dir.join("locks"))?
            .get_or_refresh_bearer(
                &self.paths.db_file,
                &self.key,
                self.account.id,
                "google",
                true,
                true,
            )
            .await
            .map(|t| t.as_slice().to_vec())
    }

    fn tokens(&self) -> Option<OAuthTokenSet> {
        let store = Store::open(&self.paths.db_file).unwrap();
        let row = store.get_secret(self.account.id).unwrap()?;
        let raw = self.key.unseal(&self.account.id, &row.ciphertext).unwrap();
        Some(serde_json::from_slice(raw.as_slice()).unwrap())
    }

    /// No file latch wrote holds the secret readably.
    fn assert_nothing_readable(&self) {
        let mut dirs = vec![self.dir.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.is_file() {
                    let raw = std::fs::read(&path).unwrap();
                    assert!(
                        !raw.windows(4).any(|w| w == b"hush"),
                        "{} holds the secret",
                        path.display()
                    );
                }
            }
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn static_client() -> OAuthStaticConfig {
    OAuthStaticConfig {
        client_id: Some(CLIENT.to_owned()),
        ..OAuthStaticConfig::default()
    }
}

fn resource(provider: &Provider) -> String {
    format!("{}/mcp", provider.url)
}

#[tokio::test]
async fn the_secret_goes_with_the_exchange_and_every_refresh() {
    for (methods, basic) in [
        (
            Some(vec!["client_secret_basic", "client_secret_post"]),
            false,
        ),
        (Some(vec!["client_secret_basic"]), true),
        (None, true),
    ] {
        let p = provider(Rules {
            methods,
            basic,
            secret: Some(SECRET),
            ..Rules::default()
        })
        .await;
        let m = Machine::new(&resource(&p), static_client());
        m.login(&p, Some(SECRET), None).await.unwrap();
        assert_eq!(m.refresh().await.unwrap(), b"at-2");
        assert_eq!(m.refresh().await.unwrap(), b"at-3");
        assert_eq!(p.seen.lock().unwrap().len(), 3);
        assert!(!format!("{:?}", m.tokens().unwrap()).contains("hush"));
        m.assert_nothing_readable();
    }
}

#[tokio::test]
async fn public_and_registered_clients_send_what_they_sent_before() {
    // A public static client: no secret, no question.
    let p = provider(Rules::default()).await;
    let m = Machine::new(&resource(&p), static_client());
    m.login(&p, None, None).await.unwrap();
    m.refresh().await.unwrap();
    {
        let seen = p.seen.lock().unwrap();
        assert!(seen.iter().all(|(f, a)| f["client_id"] == CLIENT
            && !f.contains_key("client_secret")
            && a.is_none()));
        assert!(seen[0].0.contains_key("code_verifier"));
    }

    // Dynamic registration: a secret handed out for method "none" is not sent.
    let p = provider(Rules {
        dcr_secret: Some("hush-dcr"),
        ..Rules::default()
    })
    .await;
    let m = Machine::new(&resource(&p), OAuthStaticConfig::default());
    m.login(&p, None, None).await.unwrap();
    m.refresh().await.unwrap();

    // Registered for client_secret_post: it is.
    let p = provider(Rules {
        dcr_secret: Some("hush-dcr"),
        secret: Some("hush-dcr"),
        ..Rules::default()
    })
    .await;
    let cfg = OAuthStaticConfig {
        token_endpoint_auth_method: Some("client_secret_post".to_owned()),
        ..OAuthStaticConfig::default()
    };
    let m = Machine::new(&resource(&p), cfg);
    m.login(&p, None, None).await.unwrap();
    m.refresh().await.unwrap();
}

#[tokio::test]
async fn a_later_login_uses_the_stored_secret_until_a_new_one_is_entered() {
    let p = provider(Rules {
        methods: Some(vec!["client_secret_post"]),
        secret: Some(SECRET),
        ..Rules::default()
    })
    .await;
    let m = Machine::new(&resource(&p), static_client());
    m.login(&p, Some(SECRET), None).await.unwrap();
    m.login(&p, None, None).await.unwrap();

    // The provider's secret is replaced: a refresh asks for a login, and that login says what
    // to do, without repeating the secret the provider echoed.
    p.rules.lock().unwrap().secret = Some("hush-2");
    assert!(matches!(
        m.refresh().await,
        Err(CustodyError::AuthRequired { .. })
    ));
    let err = m.login(&p, None, None).await.unwrap_err().to_string();
    assert!(err.contains("--client-secret-stdin"), "{err}");
    assert!(err.contains("[redacted]") && !err.contains("hush"), "{err}");
    m.login(&p, Some("hush-2"), None).await.unwrap();
    m.refresh().await.unwrap();
}

/// `latch push` and `latch send` hold a login until the other machine confirms it.
#[tokio::test]
async fn a_login_over_a_held_one_reuses_its_secret() {
    let p = provider(Rules {
        methods: Some(vec!["client_secret_post"]),
        secret: Some(SECRET),
        ..Rules::default()
    })
    .await;
    let m = Machine::new(&resource(&p), static_client());
    m.login(&p, Some(SECRET), None).await.unwrap();
    let held = || {
        let store = Store::open(&m.paths.db_file).unwrap();
        store.fences(m.account.owner_id).unwrap().len()
    };
    assert_eq!(held(), 0);
    rusqlite::Connection::open(&m.paths.db_file)
        .unwrap()
        .execute_batch(
            "INSERT INTO custody_fences SELECT account_id, randomblob(16), 'pk', 'team', ciphertext, 0 FROM account_secrets;
             DELETE FROM account_secrets;",
        )
        .unwrap();
    assert_eq!(held(), 1);
    m.login(&p, None, None).await.unwrap();
    m.refresh().await.unwrap();
    assert_eq!(held(), 0);
}

#[tokio::test]
async fn the_stored_secret_is_not_sent_to_another_provider_or_client() {
    let first = provider(Rules {
        methods: Some(vec!["client_secret_post"]),
        secret: Some(SECRET),
        ..Rules::default()
    })
    .await;
    let mut m = Machine::new(&resource(&first), static_client());
    m.login(&first, Some(SECRET), None).await.unwrap();

    let second = provider(Rules::default()).await;
    m.resource = resource(&second);
    m.login(&second, None, None).await.unwrap();
    let sent = second.seen.lock().unwrap()[0].clone();
    assert!(!sent.0.contains_key("client_secret") && sent.1.is_none());

    m.resource = resource(&first);
    m.login(&first, Some(SECRET), None).await.unwrap();
    m.oauth.client_id = Some("client 2".to_owned());
    assert!(m.login(&first, None, None).await.is_err());
    let sent = first.seen.lock().unwrap().last().unwrap().clone();
    assert!(!sent.0.contains_key("client_secret"));
}

#[tokio::test]
async fn the_secret_is_asked_for_only_when_the_config_says_there_is_one() {
    let p = provider(Rules {
        secret: Some(SECRET),
        ..Rules::default()
    })
    .await;
    let mut cfg = static_client();
    cfg.token_endpoint_auth_method = Some("client_secret_post".to_owned());
    let m = Machine::new(&resource(&p), cfg.clone());
    m.login(&p, None, Some(SECRET)).await.unwrap();
    m.refresh().await.unwrap();

    // Not configured: a refusal says how to enter it.
    let m = Machine::new(&resource(&p), static_client());
    let err = m.login(&p, None, None).await.unwrap_err().to_string();
    assert!(err.contains("--client-secret-stdin"), "{err}");

    // A secret that could never be sent is refused before the browser opens.
    cfg.token_endpoint_auth_method = Some("none".to_owned());
    let m = Machine::new(&resource(&p), cfg);
    let seen = p.seen.lock().unwrap().len();
    assert!(m.login(&p, Some(SECRET), None).await.is_err());
    let m = Machine::new(&resource(&p), OAuthStaticConfig::default());
    assert!(m.login(&p, Some(SECRET), None).await.is_err());
    assert_eq!(p.seen.lock().unwrap().len(), seen);
}

#[tokio::test]
async fn an_error_sent_with_http_200_is_an_error() {
    let p = provider(Rules {
        methods: Some(vec!["client_secret_post"]),
        secret: Some(SECRET),
        slack: true,
        ..Rules::default()
    })
    .await;
    let m = Machine::new(&resource(&p), static_client());
    let err = m.login(&p, Some("hush-bad"), None).await.unwrap_err();
    assert!(err.to_string().contains("invalid_client"), "{err}");
    assert!(m.tokens().is_none());

    // Refusing the address sends nothing and never opens the browser.
    let before = p.seen.lock().unwrap().len();
    *p.challenge.lock().unwrap() = String::new();
    assert!(m.login(&p, Some(DECLINED), None).await.is_err());
    assert_eq!(p.seen.lock().unwrap().len(), before);
    assert!(p.challenge.lock().unwrap().is_empty());

    m.login(&p, Some(SECRET), None).await.unwrap();
    p.rules.lock().unwrap().secret = Some("hush-2");
    assert!(matches!(
        m.refresh().await,
        Err(CustodyError::AuthRequired { .. })
    ));
    assert_eq!(m.tokens().unwrap().refresh_token.as_deref(), Some("rt-1"));
}

#[tokio::test]
async fn a_login_replaces_a_record_this_key_cannot_open() {
    let p = provider(Rules::default()).await;
    let mut m = Machine::new(&resource(&p), static_client());
    m.login(&p, None, None).await.unwrap();
    m.key = MasterKey::generate().unwrap();
    m.login(&p, None, None).await.unwrap();
    assert_eq!(m.refresh().await.unwrap(), b"at-3");
}

#[tokio::test]
async fn an_answer_with_http_200_is_judged_by_what_it_holds() {
    let p = provider(Rules {
        extra: Some(("error", "")),
        ..Rules::default()
    })
    .await;
    let m = Machine::new(&resource(&p), static_client());
    m.login(&p, None, None).await.unwrap();
    assert_eq!(m.refresh().await.unwrap(), b"at-2");

    // The provider's words cannot turn a passing fault into a lost login.
    p.rules.lock().unwrap().busy = Some("upstream gave HTTP 401");
    let err = m.refresh().await.unwrap_err();
    assert!(matches!(err, CustodyError::OAuth(_)), "{err}");
    p.rules.lock().unwrap().busy = None;
    assert_eq!(m.refresh().await.unwrap(), b"at-3");

    // An empty token is no login and does not replace the one there is.
    p.rules.lock().unwrap().extra = Some(("access_token", ""));
    assert!(m.refresh().await.is_err());
    assert_eq!(m.tokens().unwrap().access_token, "at-3");
    let fresh = Machine::new(&resource(&p), static_client());
    assert!(fresh.login(&p, None, None).await.is_err());
    assert!(fresh.tokens().is_none());
}

#[tokio::test]
async fn a_localhost_redirect_is_sent_as_registered() {
    let p = provider(Rules::default()).await;
    for host in ["localhost", "127.0.0.1"] {
        let mut cfg = static_client();
        cfg.redirect_url = Some(format!("http://{host}/oauth/back"));
        let m = Machine::new(&resource(&p), cfg);
        let redirect = m.login(&p, None, None).await.unwrap();
        assert!(
            redirect.starts_with(&format!("http://{host}:")),
            "{redirect}"
        );
        assert!(redirect.ends_with("/oauth/back"), "{redirect}");
        assert_eq!(
            p.seen.lock().unwrap().last().unwrap().0["redirect_uri"],
            redirect
        );
    }
}

#[tokio::test]
async fn a_backup_holds_the_secret_only_when_the_login_moves() {
    let p = provider(Rules {
        methods: Some(vec!["client_secret_post"]),
        secret: Some(SECRET),
        ..Rules::default()
    })
    .await;
    let from = Machine::new(&resource(&p), static_client());
    from.login(&p, Some(SECRET), None).await.unwrap();
    for move_oauth in [false, true] {
        let archive = from.dir.join("out.latch");
        create_local_backup(
            &from.paths,
            &from.key,
            "correct horse battery",
            &archive,
            &LocalExportOptions {
                move_oauth,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        from.assert_nothing_readable();
        assert_eq!(from.tokens().is_none(), move_oauth);

        let to = Machine::new(&resource(&p), static_client());
        restore_local_backup(&archive, "correct horse battery", &to.paths, &to.key, true).unwrap();
        to.assert_nothing_readable();
        if move_oauth {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(10), to.refresh())
                    .await
                    .unwrap()
                    .unwrap(),
                b"at-2"
            );
        } else {
            assert!(to.tokens().is_none());
        }
    }
}

#[tokio::test]
async fn a_push_hands_the_secret_to_the_hub_which_refreshes_with_it() {
    let p = provider(Rules {
        methods: Some(vec!["client_secret_basic"]),
        secret: Some(SECRET),
        basic: true,
        ..Rules::default()
    })
    .await;
    let mut m = Machine::new(&resource(&p), static_client());
    m.login(&p, Some(SECRET), None).await.unwrap();

    let hub_dir = m.dir.join("hub");
    std::fs::create_dir_all(&hub_dir).unwrap();
    let hub_toml = hub_dir.join("hub.toml");
    std::fs::write(
        &hub_toml,
        "[hub]\nbind = \"127.0.0.1:0\"\n[[members]]\nsubject = \"alice\"\nrole = \"owner\"\nroutes = [\"*\"]\n",
    )
    .unwrap();
    let hub = start_hub_server(
        hub_dir.clone(),
        hub_toml,
        Some("127.0.0.1:0".parse().unwrap()),
        Some(&hub_dir.join("master.key")),
    )
    .await
    .unwrap();
    let (_, code) = hub
        .state
        .pairings
        .lock()
        .unwrap()
        .create_slot(
            "alice".to_owned(),
            "owner".to_owned(),
            &hub.state.hub_pk(),
            now_unix_ms(),
            Some("111-222"),
        )
        .unwrap();
    // Pairing keeps its key in a file here, never in the login keychain.
    let key_file = m.dir.join("master.key");
    let paired = StatePaths::from_root(m.paths.root.clone(), Some(key_file.clone()));
    let paired_key = load_or_create_master_key(&m.paths.root, Some(&key_file)).unwrap();
    let sealed = serde_json::to_vec(&m.tokens().unwrap()).unwrap();
    let mut store = Store::open(&m.paths.db_file).unwrap();
    store.delete_secret(m.account.id).unwrap();
    let sealed = paired_key.seal(&m.account.id, &sealed).unwrap();
    store
        .put_or_cas_secret(m.account.id, None, &sealed, now_unix_ms())
        .unwrap()
        .stored()
        .unwrap();
    m.key = paired_key;
    pair_with_hub(
        &format!("{code}@{}", hub.addr),
        &paired,
        Some("team"),
        Some(&hub.cert_pem),
    )
    .await
    .unwrap();

    let pushed = push_routes_to_hub(&paired, &m.key, "team", &[], false, false, false)
        .await
        .unwrap();
    assert_eq!(pushed.oauth_handed_off, ["google"]);
    assert!(m.tokens().is_none(), "the secret left with the login");

    let on_hub = Store::open(&hub.state.db_path)
        .unwrap()
        .get_account(hub.state.hub_owner_id, "google")
        .unwrap()
        .unwrap();
    assert!(!on_hub.config_json.contains("hush"));
    let bearer = hub
        .state
        .refresh
        .get_or_refresh_bearer(
            &hub.state.db_path,
            &hub.state.master_key,
            on_hub.id,
            "google",
            true,
            true,
        )
        .await
        .unwrap();
    assert_eq!(bearer.as_slice(), b"at-2");

    let pulled = pull_hub_metadata(&paired, &m.key, "team").await.unwrap();
    assert!(!serde_json::to_string(&pulled).unwrap().contains("hush"));
    m.assert_nothing_readable();
    let _ = hub.state.shutdown_tx.send(true);
}
