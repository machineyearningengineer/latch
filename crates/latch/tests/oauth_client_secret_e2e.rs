//! Signing in with an OAuth client registered in advance, and what becomes of its secret:
//! the first exchange, refreshes, later logins, `latch push` and `latch backup`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use latch::config::StatePaths;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::{discover_oauth, now_unix_ms};
use latch::custody::{CustodyError, OAuthStaticConfig};
use latch::hub::custody_sync::{pull_hub_metadata, push_routes_to_hub};
use latch::hub::server::start_hub_server;
use latch::local_clone::{LocalExportOptions, create_local_backup, restore_local_backup};
use latch::pipe::tunnel::pair_with_hub;
use latch::store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "support/oauth_provider.rs"]
mod oauth_provider;
use oauth_provider::*;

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
async fn a_login_names_the_resource_as_the_server_does() {
    // (what the server calls itself, whether that is used)
    for (name, used) in [
        ("/mcp", true),
        ("/", true),
        ("/mc", false),
        ("/other", false),
        ("/mcp?tenant=b", false),
        ("/mcp#part", false),
        ("https://elsewhere.example/mcp", false),
    ] {
        let p = provider(Rules {
            resource: Some(name),
            ..Rules::default()
        })
        .await;
        let route = format!("{}/mcp?oauth=initialize", p.url);
        let m = Machine::new(&route, static_client());
        m.login(&p, None, None).await.unwrap();
        let want = if used {
            format!("{}{name}", p.url)
        } else {
            route
        };
        assert_eq!(p.seen.lock().unwrap()[0].0["resource"], want, "{name}");
    }
}

/// The MCP server and the sign-in server are on different hosts, so a login needs the metadata.
#[tokio::test]
async fn a_malformed_name_or_scope_list_does_not_hide_the_sign_in_server() {
    let all: &[&str] = &["a", "admin"];
    // (`resource`, the MCP server's scopes, the sign-in server's scopes, those asked for)
    for (resource, scopes, offered, want) in [
        ("7", r#"["a"]"#, r#"["a","admin"]"#, &all[..1]),
        (
            r#"["https://h.example/mcp"]"#,
            "null",
            r#"["a","admin"]"#,
            all,
        ),
        ("null", "[]", r#"["a","admin"]"#, all),
        // Never more than the server may have meant.
        ("null", r#""a""#, r#"["a","admin"]"#, &[]),
        ("null", r#"["a",7]"#, r#"["a","admin"]"#, &[]),
        ("null", "null", r#""a admin""#, &[]),
    ] {
        let p = provider(Rules {
            scopes: Some(offered),
            ..Rules::default()
        })
        .await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let route = format!("http://{}/mcp", listener.local_addr().unwrap());
        let body = format!(
            r#"{{"resource":{resource},"authorization_servers":["{}"],"scopes_supported":{scopes}}}"#,
            p.url
        );
        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = sock.read(&mut [0; 4096]).await;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        let found = discover_oauth(&route, None, true).await.unwrap();
        assert_eq!(found.issuer, p.url);
        assert_eq!(found.resource, None);
        assert_eq!(found.scopes_supported, want, "{scopes} {offered}");
        server.abort();
    }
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
    m.move_to(resource(&second));
    m.login(&second, None, None).await.unwrap();
    let sent = second.seen.lock().unwrap()[0].clone();
    assert!(!sent.0.contains_key("client_secret") && sent.1.is_none());

    m.move_to(resource(&first));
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
    assert!(matches!(err, CustodyError::NotRenewed { .. }), "{err}");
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
async fn a_backup_never_holds_the_login_or_its_secret() {
    let p = provider(Rules {
        methods: Some(vec!["client_secret_post"]),
        secret: Some(SECRET),
        ..Rules::default()
    })
    .await;
    let from = Machine::new(&resource(&p), static_client());
    from.login(&p, Some(SECRET), None).await.unwrap();
    let archive = from.dir.join("out.latch");
    let backup = async |move_oauth| {
        let opts = LocalExportOptions {
            move_oauth,
            ..Default::default()
        };
        let pass = "correct horse battery";
        create_local_backup(&from.paths, &from.key, pass, &archive, &opts).await
    };
    assert!(backup(true).await.is_err());
    assert!(!archive.exists() && from.tokens().is_some());

    backup(false).await.unwrap();
    from.assert_nothing_readable();
    assert!(from.tokens().is_some());
    let to = Machine::new(&resource(&p), static_client());
    restore_local_backup(&archive, "correct horse battery", &to.paths, &to.key, true).unwrap();
    to.assert_nothing_readable();
    assert!(to.tokens().is_none());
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
