#![allow(clippy::unwrap_used)]
//! A revoked login is gone: a refresh that was under way does not bring it back, and a route
//! whose kind was changed in the config does not keep it.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use latch::config::StatePaths;
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::refresh::RefreshCoordinator;
use latch::local_clone::{LocalCloneBundle, apply_local_bundle};
use latch::pipe::mcp::McpRouter;
use latch::store::queries_custody::MOVES_DDL;
use latch::store::{Store, UpsertAccount};
use latch_kernel::brand;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const EXPIRED: Option<i64> = Some(1_000);

/// A home with one route, `linear`, removed when dropped.
struct Home {
    state: PathBuf,
    paths: StatePaths,
    key: MasterKey,
    account: [u8; 16],
}

impl Home {
    /// `kind` is what the config says now, whatever was stored before.
    fn new(kind: &str) -> Self {
        let short = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let state = PathBuf::from(format!("/tmp/lr-{short}"));
        let key_file = state.join("k");
        let paths = StatePaths::from_root(state.clone(), Some(key_file.clone()));
        paths.ensure_dirs().unwrap();
        std::fs::write(
            &paths.config_file,
            format!("[routes.linear]\nkind = \"{kind}\"\nurl = \"https://mcp.example/mcp\"\n"),
        )
        .unwrap();
        let key = load_or_create_master_key(&state, Some(&key_file)).unwrap();
        let store = Store::open(&paths.db_file).unwrap();
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id: store.ensure_local_owner(1).unwrap(),
                route_key: "linear",
                kind,
                destination_origin: "https://mcp.example",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1,
            })
            .unwrap()
            .id;
        Self {
            state,
            paths,
            key,
            account,
        }
    }

    fn latch(&self, args: &[&str], input: &str) -> (i32, String) {
        let app = brand::APP_NAME.to_ascii_uppercase();
        let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(args)
            .env(format!("{app}_HOME"), &self.state)
            .env(format!("{app}_MASTER_KEY_FILE"), self.state.join("k"))
            .env("TEST_PASSPHRASE", "correct horse battery")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that reads nothing may have ended already.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code().unwrap(), String::from_utf8(text).unwrap())
    }

    fn sealed_login(&self, access: &str, expires_at_ms: Option<i64>, endpoint: &str) -> Vec<u8> {
        let login = OAuthTokenSet {
            access_token: access.to_owned(),
            refresh_token: Some("rt-0".to_owned()),
            expires_at_ms,
            token_type: "Bearer".to_owned(),
            scope: None,
            client_id: "cid".to_owned(),
            client_secret: None,
            token_endpoint: endpoint.to_owned(),
            token_endpoint_auth_method: "none".to_owned(),
            issuer: "https://mcp.example".to_owned(),
            resource: None,
        };
        let login = serde_json::to_vec(&login).unwrap();
        self.key.seal(&self.account, &login).unwrap()
    }

    fn store_login(&self, access: &str, expires_at_ms: Option<i64>, endpoint: &str) {
        let sealed = self.sealed_login(access, expires_at_ms, endpoint);
        Store::open(&self.paths.db_file)
            .unwrap()
            .put_or_cas_secret(self.account, None, &sealed, 1)
            .unwrap()
            .stored()
            .unwrap();
    }

    fn stored(&self) -> Option<Vec<u8>> {
        let store = Store::open(&self.paths.db_file).unwrap();
        store
            .get_secret(self.account)
            .unwrap()
            .map(|s| s.ciphertext)
    }

    fn revoke(&self) {
        let (code, out) = self.latch(&["revoke", "linear"], "");
        assert!(code == 0 && out.starts_with("revoked 'linear'"), "{out}");
        assert_eq!(self.stored(), None, "the login was kept");
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.state);
    }
}

/// A revoke with the master key missing still ends the login, and makes no key: a new one would
/// open nothing that is stored.
#[test]
fn a_revoke_without_the_master_key_makes_none() {
    let home = Home::new("oauth2");
    home.store_login("old", None, "https://mcp.example/token");
    std::fs::remove_file(home.state.join("k")).unwrap();
    home.revoke();
    assert!(!home.state.join("k").exists(), "a new key was made");
}

/// An expired login whose refresh has reached the provider, which has not answered.
struct Refreshing {
    home: Home,
    asked: TcpStream,
    caller: tokio::task::JoinHandle<Result<Vec<u8>, String>>,
}

impl Refreshing {
    async fn start() -> Self {
        let home = Home::new("oauth2");
        let provider = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/token", provider.local_addr().unwrap());
        home.store_login("old", EXPIRED, &endpoint);
        let coordinator = RefreshCoordinator::new(home.paths.lock_dir.clone()).unwrap();
        let (db, key, account) = (home.paths.db_file.clone(), home.key.clone(), home.account);
        let caller = tokio::spawn(async move {
            coordinator
                .get_or_refresh_bearer(&db, &key, account, "linear", true, false)
                .await
                .map(|token| token.as_slice().to_vec())
                .map_err(|e| e.to_string())
        });
        let (mut asked, _) = provider.accept().await.unwrap();
        assert!(asked.read(&mut [0; 4096]).await.unwrap() > 0);
        Self {
            home,
            asked,
            caller,
        }
    }

    /// The provider answers only now. Returns what the refresh's caller gets.
    async fn answer(mut self) -> (Home, Result<Vec<u8>, String>) {
        let body = r#"{"access_token":"late","refresh_token":"rt-1","expires_in":3600}"#;
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        self.asked.write_all(answer.as_bytes()).await.unwrap();
        (self.home, self.caller.await.unwrap())
    }
}

#[tokio::test]
async fn a_late_refresh_leaves_a_key_added_after_revoke() {
    let refreshing = Refreshing::start().await;
    let home = &refreshing.home;
    home.revoke();
    let url = "https://mcp.example/mcp";
    let add = ["add", "linear", "--url", url, "--api-key-stdin"];
    let (code, out) = home.latch(&add, "key-1\n");
    assert_eq!(code, 0, "{out}");
    let key = home.stored();
    assert!(key.is_some());

    let (home, got) = refreshing.answer().await;
    assert!(home.stored() == key, "the revoked login is back");
    assert!(got.is_err(), "the revoked login was used");
}

#[tokio::test]
async fn a_late_refresh_leaves_a_login_made_after_revoke() {
    let refreshing = Refreshing::start().await;
    let home = &refreshing.home;
    home.revoke();
    home.store_login("new", None, "http://127.0.0.1:1/token");
    let new = home.stored();

    let (home, got) = refreshing.answer().await;
    assert!(home.stored() == new, "the revoked login is back");
    assert_eq!(got.unwrap(), b"new");
}

/// The route was `oauth2` when it was signed in to, and its kind was edited since. The first
/// use after that gives the account the new kind.
#[tokio::test]
async fn revoke_ends_a_login_whose_route_changed_kind() {
    for kind in ["mcp", "api-key"] {
        let home = Home::new(kind);
        home.store_login("old", None, "http://127.0.0.1:1/token");
        home.revoke();

        home.store_login("old", None, "http://127.0.0.1:1/token");
        // What the daemon runs for `latch revoke`.
        let router = McpRouter::new(home.paths.clone(), home.key.clone()).unwrap();
        assert!(router.revoke_route("linear").await.unwrap());
        assert_eq!(home.stored(), None, "the daemon kept the login");
    }
}

/// A key added before its route's kind was changed to `oauth2` is still a key.
#[test]
fn revoke_keeps_a_key_whose_route_became_oauth2() {
    let home = Home::new("oauth2");
    let secret = br#"{"value":"key-1","header_name":"authorization","header_prefix":"Bearer "}"#;
    let sealed = home.key.seal(&home.account, secret).unwrap();
    let mut store = Store::open(&home.paths.db_file).unwrap();
    let stored = store.put_or_cas_secret(home.account, None, &sealed, 1);
    stored.unwrap().stored().unwrap();
    let (code, out) = home.latch(&["revoke", "linear"], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(home.stored(), Some(sealed));
}

/// What can't be opened may be a login, so revoke does not say it is gone.
#[test]
fn revoke_reports_a_secret_it_cannot_open() {
    let home = Home::new("api-key");
    let other = MasterKey::generate().unwrap();
    let sealed = other.seal(&home.account, b"key-1").unwrap();
    let mut store = Store::open(&home.paths.db_file).unwrap();
    let stored = store.put_or_cas_secret(home.account, None, &sealed, 1);
    stored.unwrap().stored().unwrap();
    let (code, out) = home.latch(&["revoke", "linear"], "");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("could not tell whether what is stored for 'linear'"),
        "{out}"
    );
    assert_eq!(home.stored(), Some(sealed));
}

/// A backup leaves logins out, so restoring it does not bring back one revoked since.
#[test]
fn a_backup_leaves_out_a_login_whose_route_changed_kind() {
    let from = Home::new("mcp");
    from.store_login("old", None, "http://127.0.0.1:1/token");
    let archive = from.state.join("out.latch");
    let archive = archive.to_str().unwrap();
    let pass = ["--passphrase-env", "TEST_PASSPHRASE"];
    let (code, out) = from.latch(&["backup", archive, pass[0], pass[1]], "");
    assert_eq!(code, 0, "{out}");

    let home = Home::new("mcp");
    let (code, out) = home.latch(&["restore", archive, pass[0], pass[1]], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(home.stored(), None, "the archive had the login");
}

/// An archive can be restored on two machines, and a login must be on one. Refused before the
/// passphrase is asked for, so nothing is written or deleted.
#[test]
fn a_backup_never_moves_a_login() {
    let home = Home::new("oauth2");
    home.store_login("mine", None, "http://127.0.0.1:1/token");
    let login = home.stored();
    let archive = home.state.join("out.latch");
    std::fs::write(&archive, "an earlier backup").unwrap();
    let path = archive.to_str().unwrap();
    let pass = ["--passphrase-env", "TEST_PASSPHRASE"];
    for args in [
        &["backup", path, "--move-oauth"][..],
        &["backup", "--move-oauth", path, pass[0], pass[1], "--json"],
    ] {
        let (code, out) = home.latch(args, "");
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("latch send --move-oauth"), "{out}");
        assert_eq!(std::fs::read(&archive).unwrap(), b"an earlier backup");
        assert_eq!(home.stored(), login);
    }

    let (code, out) = home.latch(&["backup", path, pass[0], pass[1]], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Logins left out: linear."), "{out}");
    assert_eq!(home.stored(), login, "a backup deletes no login");
}

/// An archive from an earlier version may have one among its keys.
#[test]
fn an_older_archive_does_not_bring_back_a_login_kept_as_a_key() {
    let home = Home::new("mcp");
    let sealed = home.sealed_login("old", None, "http://127.0.0.1:1/token");
    let login = home.key.unseal(&home.account, &sealed).unwrap();
    let entry = |route: &str, secret: &[u8]| {
        serde_json::json!({
            "route_key": route,
            "kind": "mcp",
            "destination_origin": "https://mcp.example",
            "issuer": null,
            "token_origin": null,
            "config_json": "{}",
            "secret_value": std::str::from_utf8(secret).unwrap(),
        })
    };
    let bundle: LocalCloneBundle = serde_json::from_value(serde_json::json!({
        "version": 1,
        "created_at_ms": 1,
        "config_toml": "",
        "static_secrets": [entry("linear", login.as_slice()), entry("other", b"key-1")],
    }))
    .unwrap();
    let report = apply_local_bundle(&home.paths, &home.key, &bundle, false).unwrap();
    assert_eq!(home.stored(), None, "the login is back");
    assert_eq!(report.oauth_reauth_needed, ["linear"]);
    assert_eq!(report.static_keys_sealed, 1);
}

/// `latch custody` lists it, so `take-back` takes it back.
#[test]
fn a_held_login_whose_route_changed_kind_can_be_taken_back() {
    let home = Home::new("mcp");
    let sealed = home.sealed_login("old", None, "http://127.0.0.1:1/token");
    let db = rusqlite::Connection::open(&home.paths.db_file).unwrap();
    db.execute_batch(MOVES_DDL).unwrap();
    let id = uuid::Uuid::now_v7();
    db.execute(
        "INSERT INTO custody_fences VALUES (?1, ?2, 'hub-key', 'team', ?3, 1)",
        rusqlite::params![home.account.as_slice(), id.as_bytes(), sealed],
    )
    .unwrap();
    let (code, out) = home.latch(&["custody"], "");
    assert!(code == 0 && out.contains("linear"), "{out}");
    let (code, out) = home.latch(&["custody", "take-back", "linear", "--yes"], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(home.stored(), Some(sealed));
    home.revoke();
}
