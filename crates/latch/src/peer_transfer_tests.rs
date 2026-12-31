//! A move between this version and one from before transfer IDs. The login stays where it is, and
//! all else is copied.

use super::*;
use crate::config::UserConfig;
use crate::custody::new_url::tests::{daemon, done, failed};
use crate::daemon::ipc::{CtlRequest, CtlResponse};
use crate::store::UpsertAccount;

const CODE: &str = "482-910";

struct Laptop {
    paths: StatePaths,
    key: MasterKey,
}

impl Laptop {
    fn new() -> Self {
        // Unix socket paths are short on macOS, so this lives under /tmp.
        let root = std::path::Path::new("/tmp").join(format!("lp-{}", uuid::Uuid::now_v7()));
        let paths = StatePaths::from_root(root, None);
        paths.ensure_dirs().unwrap();
        let key = MasterKey::generate().unwrap();
        Self { paths, key }
    }

    /// With a login for `linear` and an API key for `openai`.
    fn with_secrets() -> Self {
        let laptop = Self::new();
        let config = "[routes.linear]\nkind = \"oauth2\"\nurl = \"https://mcp.example\"\n\
             [routes.openai]\nkind = \"api-key\"\nurl = \"https://api.example\"\n";
        let config: UserConfig = toml::from_str(config).unwrap();
        config.save(&laptop.paths.config_file).unwrap();
        let mut store = Store::open(&laptop.paths.db_file).unwrap();
        let owner_id = store.ensure_local_owner(1).unwrap();
        for (route_key, kind) in [("linear", "oauth2"), ("openai", "api-key")] {
            let account = store
                .upsert_account(&UpsertAccount {
                    owner_id,
                    route_key,
                    kind,
                    destination_origin: "https://mcp.example",
                    issuer: None,
                    token_origin: None,
                    config_json: "{}",
                    now_ms: 1,
                })
                .unwrap();
            let sealed = laptop.key.seal(&account.id, b"secret").unwrap();
            store.take(&[], &[(account.id, sealed)], 1).unwrap();
        }
        laptop
    }

    fn has(&self, route: &str) -> bool {
        let store = Store::open(&self.paths.db_file).unwrap();
        let owner = store.ensure_local_owner(1).unwrap();
        let account = store.get_account(owner, route).unwrap();
        account.is_some_and(|a| store.get_secret(a.id).unwrap().is_some())
    }

    fn holds_none(&self) -> bool {
        let store = Store::open(&self.paths.db_file).unwrap();
        let owner = store.ensure_local_owner(1).unwrap();
        store.fences(owner).unwrap().is_empty()
    }
}

impl Drop for Laptop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.paths.root);
    }
}

async fn line(reader: &mut BufReader<TcpStream>) -> serde_json::Value {
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).unwrap()
}

async fn say(stream: &mut BufReader<TcpStream>, value: &serde_json::Value) {
    write_json_line(stream.get_mut(), value).await.unwrap();
}

fn text(value: &serde_json::Value) -> [u8; 32] {
    let bytes = URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
    bytes.try_into().unwrap()
}

#[tokio::test]
async fn an_older_receiver_gets_everything_but_the_login() {
    let laptop = Laptop::with_secrets();
    let handle = start_peer_transfer_server(
        laptop.paths.clone(),
        laptop.key.clone(),
        "127.0.0.1:0".parse().unwrap(),
        PEER_WAIT,
        LocalExportOptions {
            route_filter: Vec::new(),
            move_oauth: true,
        },
        Some(CODE),
    )
    .await
    .unwrap();

    // The receiver of the version before: no `hello`, and an unsealed answer.
    let mut peer = BufReader::new(TcpStream::connect(handle.addr).await.unwrap());
    let code = normalize_pairing_code(CODE).unwrap();
    let (client, share) = SpakeClient::start(&code, PEER_CONTEXT).unwrap();
    let share = URL_SAFE_NO_PAD.encode(share);
    say(&mut peer, &serde_json::json!({ "share_a_b64": share })).await;
    let challenge = line(&mut peer).await;
    let session = client
        .finish(
            &text(&challenge["share_b_b64"]),
            &text(&challenge["confirm_b_b64"]),
        )
        .unwrap();
    let confirm = URL_SAFE_NO_PAD.encode(session.confirm_a);
    say(&mut peer, &serde_json::json!({ "confirm_a_b64": confirm })).await;
    let sealed: PeerBundleMsg = serde_json::from_value(line(&mut peer).await).unwrap();
    let bundle: LocalCloneBundle = unseal(&session.session_key, PEER_CONTEXT, &sealed).unwrap();
    say(&mut peer, &serde_json::json!({ "ok": true })).await;

    assert_eq!(bundle.static_secrets.len(), 1);
    assert_eq!(bundle.oauth_routes, ["linear"]);
    assert!(bundle.oauth_secrets.is_empty() && bundle.transfers.is_empty());
    let report = handle.result_rx.await.unwrap().unwrap();
    assert!(report.oauth_moved.is_empty());
    assert_eq!(report.oauth_not_moved[0].route, "linear");
    assert!(report.oauth_not_moved[0].reason.contains("Update latch"));
    assert!(laptop.has("linear") && laptop.holds_none());
}

#[tokio::test]
async fn an_older_sender_keeps_its_login() {
    let (old, new) = (Laptop::with_secrets(), Laptop::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("{CODE}@{}", listener.local_addr().unwrap());
    let sender = async {
        let mut peer = BufReader::new(listener.accept().await.unwrap().0);
        let code = normalize_pairing_code(CODE).unwrap();
        let (_, _, verifier) = SpakeVerifier::from_code(&code, PEER_CONTEXT);
        let share_a = text(&line(&mut peer).await["share_a_b64"]);
        let (share_b, session) =
            crate::hub::spake2::respond_spake_once(&verifier, PEER_CONTEXT, &share_a).unwrap();
        let challenge = serde_json::json!({
            "share_b_b64": URL_SAFE_NO_PAD.encode(share_b),
            "confirm_b_b64": URL_SAFE_NO_PAD.encode(session.confirm_b),
        });
        say(&mut peer, &challenge).await;
        assert_eq!(
            text(&line(&mut peer).await["confirm_a_b64"]),
            session.confirm_a
        );
        // The version before sent the login with nothing to name its transfer.
        let opts = LocalExportOptions::default();
        let (mut prepared, _) =
            prepare_local_bundle(&old.paths, &old.key, &opts, ExportTo::Archive).await?;
        let login = crate::local_clone::ClonedSecretEntry {
            route_key: "linear".to_owned(),
            kind: "oauth2".to_owned(),
            ..prepared.bundle.static_secrets[0].clone()
        };
        prepared.bundle.oauth_secrets.push(login);
        let bundle = seal(&session.session_key, PEER_CONTEXT, &prepared.bundle)?;
        write_json_line(peer.get_mut(), &bundle).await?;
        Ok::<_, String>(line(&mut peer).await)
    };
    let (ack, received) = tokio::join!(
        sender,
        receive_peer_transfer(&target, &new.paths, &new.key, false)
    );
    // The version before keeps its login when the answer is no.
    assert_eq!(ack.unwrap()["ok"], false);
    let report = received.unwrap();
    assert_eq!(report.oauth_refused, ["linear"]);
    assert!(report.oauth_restored.is_empty());
    assert!(new.has("openai") && !new.has("linear"));
}

/// `from` sends everything to `to`, logins included.
async fn send(from: &Laptop, to: &Laptop) -> (Result<LocalExportReport, String>, bool) {
    let handle = start_peer_transfer_server(
        from.paths.clone(),
        from.key.clone(),
        "127.0.0.1:0".parse().unwrap(),
        PEER_WAIT,
        LocalExportOptions {
            route_filter: Vec::new(),
            move_oauth: true,
        },
        Some(CODE),
    )
    .await
    .unwrap();
    let target = format!("{CODE}@{}", handle.addr);
    let received = receive_peer_transfer(&target, &to.paths, &to.key, false).await;
    (handle.result_rx.await.unwrap(), received.is_ok())
}

/// A receiver that can't apply the bundle refuses the login for good, and says so.
#[tokio::test]
async fn a_receiver_that_fails_gives_the_login_back() {
    let (from, to) = (Laptop::with_secrets(), Laptop::new());
    std::fs::write(&to.paths.config_file, "not toml").unwrap();
    let (sent, received) = send(&from, &to).await;
    let err = sent.unwrap_err();
    assert!(!received);
    assert!(err.contains("did not take it"), "{err}");
    assert!(from.has("linear") && from.holds_none(), "{err}");
    assert!(!to.has("linear") && !to.has("openai"));
}

/// A secret that can't be read stops the move before anything is sent, and every login stays in
/// use.
#[tokio::test]
async fn a_login_that_was_never_sent_stays_in_use() {
    let (from, to) = (Laptop::with_secrets(), Laptop::new());
    let mut store = Store::open(&from.paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let key = store.get_account(owner, "openai").unwrap().unwrap();
    store
        .take(&[], &[(key.id, b"unreadable".to_vec())], 2)
        .unwrap();
    let (sent, received) = send(&from, &to).await;
    let err = sent.unwrap_err();
    assert!(!received);
    assert!(err.contains("openai") && err.contains("'linear'"), "{err}");
    assert!(from.has("linear") && from.holds_none(), "{err}");
}

/// An older version could hold an API key as a login. The receiver refuses it, so the sender has
/// it back as the key it is, and the rest of the bundle is stored.
#[tokio::test]
async fn a_key_held_as_a_login_goes_back() {
    let from = Laptop::with_secrets();
    let (to, logged_in) = (Laptop::new(), Laptop::with_secrets());
    let mut store = Store::open(&from.paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let account = store.get_account(owner, "linear").unwrap().unwrap();
    let key = br#"{"value":"k","header_name":"authorization","header_prefix":""}"#;
    let sealed = from.key.seal(&account.id, key).unwrap();
    store.replace_secret(account.id, &sealed, 2).unwrap();
    let config = std::fs::read_to_string(&logged_in.paths.config_file).unwrap();
    let config = config.replace("https://mcp.example", "https://own.example");
    let config = config.replace("https://api.example", "https://old.example");
    std::fs::write(&logged_in.paths.config_file, config).unwrap();
    for to in [&to, &logged_in] {
        let id = Store::open(&to.paths.db_file).unwrap().machine_id();
        let there = Destination {
            id: id.unwrap(),
            hub_alias: None,
        };
        store.fence(&[account.id], &there, 2).unwrap();
        let (sent, received) = send(&from, to).await;
        let sent = sent.unwrap();
        assert!(received && sent.oauth_moved.is_empty(), "{sent:?}");
        assert_eq!(sent.oauth_not_moved[0].route, "linear");
        assert!(from.has("linear") && from.holds_none());
        assert!(to.has("openai"));
    }
    assert!(!to.has("linear"));
    // It keeps its own login, and the URL that is for.
    assert!(logged_in.has("linear"));
    let config = UserConfig::load(&logged_in.paths.config_file).unwrap();
    let url = |route: &str| config.routes[route].url.clone().unwrap();
    assert_eq!(url("linear"), "https://own.example");
    assert_eq!(url("openai"), "https://api.example");
}

type Answer = Box<dyn Fn(&CtlRequest) -> Option<CtlResponse> + Send>;

/// A receiver whose daemon still has the old URL stores no login, so it must not say it took it.
#[tokio::test]
async fn a_receiver_whose_daemon_keeps_the_old_url_gives_the_login_back() {
    let stuck = |request: &CtlRequest| match request {
        CtlRequest::Reload => None,
        _ => done(),
    };
    let fails = |request: &CtlRequest| match request {
        CtlRequest::Reload => failed("reload_failed"),
        _ => done(),
    };
    let answers: [Answer; 3] = [
        Box::new(fails),
        Box::new(stuck),
        Box::new(|_: &CtlRequest| None),
    ];
    for answer in answers {
        let (from, to) = (Laptop::with_secrets(), Laptop::with_secrets());
        let config = std::fs::read_to_string(&to.paths.config_file).unwrap();
        let config = config.replace("https://mcp.example", "https://old.example");
        std::fs::write(&to.paths.config_file, config).unwrap();
        daemon(&to.paths, answer);
        let (sent, received) = send(&from, &to).await;
        let err = sent.unwrap_err();
        assert!(!received);
        assert!(err.contains("did not take it"), "{err}");
        assert!(from.has("linear") && from.holds_none(), "{err}");
        // Its own login stays only with the URL that is for.
        let config = UserConfig::load(&to.paths.config_file).unwrap();
        let old = config.routes["linear"].url.as_deref() == Some("https://old.example");
        assert_eq!(to.has("linear"), old);
    }
}
