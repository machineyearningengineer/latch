//! A mock OAuth provider, a person who signs in to it, and the machine they sign in on.
#![allow(dead_code, clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::{now_unix_ms, pkce_s256_challenge, run_interactive_login};
use latch::custody::refresh::RefreshCoordinator;
use latch::custody::{AuthPrompt, CustodyError, OAuthStaticConfig, OAuthTokenSet};
use latch::store::{AccountRow, Store, UpsertAccount};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Has characters that HTTP Basic must form-encode first.
pub const SECRET: &str = "hush:1/+secret";
/// Entered by a person who then refuses the address it would go to.
pub const DECLINED: &str = "hush-declined";
pub const CLIENT: &str = "client 1";

#[derive(Clone, Default)]
pub struct Rules {
    /// `token_endpoint_auth_methods_supported`, left out when None.
    pub methods: Option<Vec<&'static str>>,
    /// The secret the provider wants, if any.
    pub secret: Option<&'static str>,
    /// How it must come.
    pub basic: bool,
    /// Answers errors with HTTP 200, as Slack does.
    pub slack: bool,
    /// Offers dynamic registration, which hands out `CLIENT` and this secret.
    pub dcr_secret: Option<&'static str>,
    /// Added to every token answer.
    pub extra: Option<(&'static str, &'static str)>,
    /// Sent with HTTP 200 instead of any token answer.
    pub busy: Option<&'static str>,
    /// The `error` the browser comes back with, form-encoded, instead of a code.
    pub denies: Option<&'static str>,
    /// The `resource` in its protected resource metadata, which it has only then. Starting with a
    /// slash, it is on the provider's own origin.
    pub resource: Option<&'static str>,
    /// The JSON of `scopes_supported` in its sign-in server metadata, left out when None.
    pub scopes: Option<&'static str>,
    /// Refuses a refresh that names no `resource`, as it refuses any malformed request.
    pub wants_resource: bool,
    /// Gives no refresh token.
    pub no_refresh_token: bool,
    /// The body of every answer to a sign-in.
    pub on_sign_in: Option<&'static str>,
    /// The status and body of every answer to a refresh.
    pub on_refresh: Option<(u16, &'static str)>,
    /// Hangs up in the middle of the body of `on_refresh`.
    pub cuts_off: bool,
    /// Hangs up on a refresh without an answer.
    pub hangs_up: bool,
    /// Is an MCP server too, whose one tool answers every call with 401.
    pub refuses_calls: bool,
}

/// What the provider saw at its token endpoint: the form, and the Authorization header.
pub type Seen = Vec<(HashMap<String, String>, Option<String>)>;

pub struct Provider {
    pub url: String,
    pub rules: Arc<Mutex<Rules>>,
    pub seen: Arc<Mutex<Seen>>,
    pub challenge: Arc<Mutex<String>>,
    /// How many `tools/call` it was sent.
    pub calls: Arc<AtomicUsize>,
}

pub fn refused(form: &HashMap<String, String>, auth: Option<&str>, rules: &Rules) -> bool {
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

pub async fn provider(rules: Rules) -> Provider {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider {
        url: url.clone(),
        rules: Arc::new(Mutex::new(rules)),
        seen: Arc::default(),
        challenge: Arc::default(),
        calls: Arc::default(),
    };
    let calls = Arc::clone(&provider.calls);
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
                    if let Some(scopes) = rules.scopes {
                        meta["scopes_supported"] = serde_json::from_str(scopes).unwrap();
                    }
                    if rules.dcr_secret.is_some() {
                        meta["registration_endpoint"] = format!("{url}/register").into();
                    }
                    (200, meta)
                }
                "/.well-known/oauth-protected-resource" if rules.resource.is_some() => {
                    let name = rules.resource.unwrap_or_default();
                    let base = if name.starts_with('/') { &*url } else { "" };
                    (
                        200,
                        serde_json::json!({
                            "resource": format!("{base}{name}"),
                            "authorization_servers": [url],
                        }),
                    )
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
                    let refresh = form["grant_type"] == "refresh_token";
                    let on_refresh = match rules.on_refresh {
                        _ if !refresh => rules.on_sign_in.map(|body| (200, body)),
                        None if rules.wants_resource && !form.contains_key("resource") => {
                            Some((400, r#"{"error":"INVALID_REQUEST"}"#))
                        }
                        given => given,
                    };
                    seen.lock().unwrap().push((form, auth));
                    if refresh && rules.hangs_up {
                        continue;
                    }
                    if let Some((status, body)) = on_refresh {
                        let mut answer = response(status, body);
                        if rules.cuts_off {
                            answer.truncate(answer.len() - 1);
                        }
                        let _ = sock.write_all(answer.as_bytes()).await;
                        continue;
                    }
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
                        if rules.no_refresh_token {
                            tokens["refresh_token"] = serde_json::Value::Null;
                        }
                        if let Some((key, value)) = rules.extra {
                            tokens[key] = value.into();
                        }
                        (200, tokens)
                    }
                }
                "/mcp" if rules.refuses_calls && !body.is_empty() => {
                    let ask: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let result = match ask["method"].as_str().unwrap() {
                        "initialize" => serde_json::json!({
                            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                            "serverInfo": {"name": "mock", "version": "1"},
                        }),
                        "tools/list" => serde_json::json!({"tools": [{
                            "name": "read", "inputSchema": {"type": "object"},
                            "annotations": {"readOnlyHint": true},
                        }]}),
                        _ => serde_json::Value::Null,
                    };
                    if ask["method"] == "tools/call" {
                        calls.fetch_add(1, Ordering::SeqCst);
                        (401, serde_json::json!({}))
                    } else {
                        let answer = serde_json::json!({"jsonrpc": "2.0", "id": ask["id"], "result": result});
                        (200, answer)
                    }
                }
                _ => (404, serde_json::json!({})),
            };
            let answer = answer.to_string();
            let _ = sock.write_all(response(status, &answer).as_bytes()).await;
        }
    });
    provider
}

fn response(status: u16, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

/// Stands in for the person and their browser: approves at once.
pub struct Approves {
    pub challenge: Arc<Mutex<String>>,
    pub redirect: Mutex<String>,
    pub resource: Mutex<String>,
    pub asked: Option<&'static str>,
    pub told: Mutex<Option<String>>,
    pub declines: bool,
    /// Another command, run while the sign-in is open.
    pub meanwhile: Option<Box<dyn Fn() + Send + Sync>>,
    pub denies: Option<&'static str>,
}

impl Approves {
    pub fn while_running(provider: &Provider, other: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            challenge: Arc::clone(&provider.challenge),
            redirect: Mutex::default(),
            resource: Mutex::default(),
            asked: None,
            told: Mutex::default(),
            declines: false,
            meanwhile: Some(Box::new(other)),
            denies: provider.rules.lock().unwrap().denies,
        }
    }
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
        q["resource"].clone_into(&mut self.resource.lock().unwrap());
        if let Some(meanwhile) = &self.meanwhile {
            meanwhile();
        }
        let back = url::Url::parse(&q["redirect_uri"]).unwrap();
        let answer = self
            .denies
            .map_or_else(|| "code=code-1".to_owned(), |e| format!("error={e}"));
        let target = format!("{}?{answer}&state={}", back.path(), q["state"]);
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

pub struct Machine {
    pub dir: PathBuf,
    pub paths: StatePaths,
    pub key: MasterKey,
    pub account: AccountRow,
    pub oauth: OAuthStaticConfig,
    pub resource: String,
}

impl Machine {
    pub fn new(resource: &str, oauth: OAuthStaticConfig) -> Self {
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

    pub fn move_to(&mut self, resource: String) {
        let mut config = UserConfig::load(&self.paths.config_file).unwrap();
        config.routes.get_mut("google").unwrap().url = Some(resource.clone());
        config.save(&self.paths.config_file).unwrap();
        self.resource = resource;
    }

    pub async fn login(
        &self,
        provider: &Provider,
        secret: Option<&str>,
        asked: Option<&'static str>,
    ) -> Result<String, CustodyError> {
        let prompt = Approves {
            challenge: Arc::clone(&provider.challenge),
            redirect: Mutex::default(),
            resource: Mutex::default(),
            asked,
            told: Mutex::default(),
            declines: secret == Some(DECLINED),
            meanwhile: None,
            denies: provider.rules.lock().unwrap().denies,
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
            Some(&self.paths),
        )
        .await?;
        // The sign-in and the exchange name the same resource.
        let exchanged = provider.seen.lock().unwrap().last().unwrap().0["resource"].clone();
        assert_eq!(*prompt.resource.lock().unwrap(), exchanged);
        // Told where the secret goes whenever one was just entered.
        let told = prompt.told.lock().unwrap().clone();
        let entered = secret.is_some() || asked.is_some();
        assert_eq!(told, entered.then(|| provider.url.clone()));
        let redirect = prompt.redirect.lock().unwrap().clone();
        Ok(redirect)
    }

    pub async fn refresh(&self) -> Result<Vec<u8>, CustodyError> {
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

    pub fn tokens(&self) -> Option<OAuthTokenSet> {
        let store = Store::open(&self.paths.db_file).unwrap();
        let row = store.get_secret(self.account.id).unwrap()?;
        let raw = self.key.unseal(&self.account.id, &row.ciphertext).unwrap();
        Some(serde_json::from_slice(raw.as_slice()).unwrap())
    }

    /// No file latch wrote holds the secret readably.
    pub fn assert_nothing_readable(&self) {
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

pub fn static_client() -> OAuthStaticConfig {
    OAuthStaticConfig {
        client_id: Some(CLIENT.to_owned()),
        ..OAuthStaticConfig::default()
    }
}

pub fn resource(provider: &Provider) -> String {
    format!("{}/mcp", provider.url)
}

impl Machine {
    /// A login, with `meanwhile` run while it waits for the person.
    pub async fn login_while(
        &self,
        provider: &Provider,
        meanwhile: impl Fn() + Send + Sync + 'static,
    ) -> Result<OAuthTokenSet, CustodyError> {
        let prompt = Approves::while_running(provider, meanwhile);
        let mut store = Store::open(&self.paths.db_file).unwrap();
        run_interactive_login(
            &mut store,
            &self.key,
            &self.account,
            &self.resource,
            &self.oauth,
            None,
            &prompt,
            true,
            Some(&self.paths),
        )
        .await
    }
}
