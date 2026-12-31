#![allow(clippy::unwrap_used)]
//! Real-binary checks of a login held after a move that was not confirmed: `latch doctor` and
//! `latch custody` name the command that settles it, and only an explicit command ends it.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use latch::config::StatePaths;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::pipe::mcp::McpRouter;
use latch::store::queries_custody::MOVES_DDL;
use latch::store::{Store, UpsertAccount};
use latch_kernel::brand;

const PASSPHRASE: &str = "correct horse battery";

/// Runs latch with `input`, and returns its exit code and everything it printed.
fn latch_reads(state: &Path, args: &[&str], input: &str) -> (i32, String) {
    let app = brand::APP_NAME.to_ascii_uppercase();
    let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(args)
        .env(format!("{app}_HOME"), state)
        .env(format!("{app}_MASTER_KEY_FILE"), state.join("k"))
        .env("TEST_PASSPHRASE", PASSPHRASE)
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

fn latch(state: &Path, args: &[&str]) -> (i32, String) {
    latch_reads(state, args, "")
}

/// A home with one route, `linear`, removed when dropped.
struct Home {
    state: PathBuf,
    paths: StatePaths,
    store: Store,
    account: [u8; 16],
}

impl Home {
    fn new() -> Self {
        let short = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let state = PathBuf::from(format!("/tmp/lc-{short}"));
        let paths = StatePaths::from_root(state.clone(), Some(state.join("k")));
        paths.ensure_dirs().unwrap();
        std::fs::write(
            &paths.config_file,
            "[routes.linear]\nkind = \"oauth2\"\nurl = \"https://mcp.example/mcp\"\n",
        )
        .unwrap();
        let store = Store::open(&paths.db_file).unwrap();
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id: store.ensure_local_owner(1).unwrap(),
                route_key: "linear",
                kind: "oauth2",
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
            store,
            account,
        }
    }

    /// Holds the login, as a push to the Hub `team` leaves it when nothing answers.
    fn hold(&self) {
        let db = rusqlite::Connection::open(&self.paths.db_file).unwrap();
        db.execute_batch(MOVES_DDL).unwrap();
        db.execute(
            "INSERT INTO custody_fences VALUES (?1, ?2, 'hub-key', 'team', ?3, 1)",
            rusqlite::params![
                self.account.as_slice(),
                uuid::Uuid::now_v7().as_bytes(),
                b"sealed".as_slice()
            ],
        )
        .unwrap();
    }

    /// Whether the held login is still in the database, shown or not.
    fn holds(&self) -> bool {
        let db = rusqlite::Connection::open(&self.paths.db_file).unwrap();
        let count = "SELECT count(*) FROM custody_fences";
        db.query_row(count, [], |r| r.get::<_, i64>(0)).unwrap() > 0
    }

    fn add_key(&self) {
        let (code, out) = latch_reads(
            &self.state,
            &[
                "add",
                "linear",
                "--url",
                "https://mcp.example/mcp",
                "--api-key-stdin",
            ],
            "key-1\n",
        );
        assert_eq!(code, 0, "{out}");
    }

    /// The key latch made for this home.
    fn master_key(&self) -> MasterKey {
        let file = self.state.join("k");
        load_or_create_master_key(&self.state, Some(&file)).unwrap()
    }

    fn has_key(&self) -> bool {
        self.store.get_secret(self.account).unwrap().is_some()
    }

    fn assert_nothing_held(&self) {
        assert!(!self.holds());
        assert_eq!(
            latch(&self.state, &["custody"]),
            (0, "no login is held\n".into())
        );
        let (code, out) = latch(&self.state, &["custody", "take-back", "linear", "--yes"]);
        assert!(code == 1 && out.contains("is not held"), "{out}");
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.state);
    }
}

#[test]
fn a_held_login_is_shown_and_ended_only_by_command() {
    let home = Home::new();
    let (state, store) = (&home.state, &home.store);
    assert_eq!(latch(state, &["custody"]), (0, "no login is held\n".into()));
    home.hold();
    let settle = "`latch push team linear`";

    let (code, out) = latch(state, &["doctor"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("linear: login held"), "{out}");
    assert!(out.contains(settle), "{out}");
    assert!(!out.contains("auth required"), "{out}");
    let (code, out) = latch(state, &["custody"]);
    assert!(code == 0 && out.contains(settle), "{out}");
    assert!(out.contains("gone for good: latch login <route>"), "{out}");

    let (code, out) = latch(state, &["custody", "take-back", "linear"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("may end the login on both"), "{out}");
    assert!(out.contains("latch login linear is the safe way"), "{out}");
    assert!(
        store.get_secret(home.account).unwrap().is_none(),
        "asked first"
    );

    let (code, out) = latch(state, &["custody", "take-back", "linear", "--yes"]);
    assert_eq!(code, 0, "{out}");
    let back = store.get_secret(home.account).unwrap().unwrap();
    assert_eq!(back.ciphertext, b"sealed");
    let (code, _) = latch(state, &["custody", "take-back", "linear", "--yes"]);
    assert_eq!(code, 1, "nothing is held any more");
}

/// Push moves only the logins of `oauth2` routes, so it can't settle this one.
#[test]
fn a_held_login_whose_route_changed_kind_names_what_ends_it() {
    let home = Home::new();
    home.hold();
    let db = rusqlite::Connection::open(&home.paths.db_file).unwrap();
    db.execute("UPDATE accounts SET kind = 'http'", []).unwrap();
    names_what_ends_it(&home);
}

/// The store has the old kind until a daemon loads the config, which login reads too.
#[test]
fn a_held_login_whose_route_changed_only_in_the_config_does_too() {
    for config in [
        "[routes.linear]\nkind = \"http\"\nurl = \"https://mcp.example/mcp\"\n",
        "",
    ] {
        let home = Home::new();
        home.hold();
        std::fs::write(&home.paths.config_file, config).unwrap();
        names_what_ends_it(&home);
    }
}

/// A config that can't be read keeps nobody from their login.
#[test]
fn a_held_login_can_be_taken_back_with_a_broken_config() {
    let home = Home::new();
    home.hold();
    std::fs::write(&home.paths.config_file, "[routes").unwrap();
    let (code, out) = latch(&home.state, &["custody"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("  linear: settle with "), "{out}");
    let (code, out) = latch(&home.state, &["custody", "take-back", "linear", "--yes"]);
    assert_eq!(code, 0, "{out}");
    home.assert_nothing_held();
}

fn names_what_ends_it(home: &Home) {
    for args in [
        &["doctor"][..],
        &["custody"],
        &["custody", "take-back", "linear"],
    ] {
        let (_, out) = latch(&home.state, args);
        for command in ["`latch revoke linear`", "`latch custody take-back linear`"] {
            assert!(out.contains(command), "no {command} in: {out}");
        }
        // Neither works for a route of another kind.
        for command in ["latch push", "latch login"] {
            assert!(!out.contains(command), "{command} in: {out}");
        }
    }
    let (code, out) = latch(&home.state, &["custody", "take-back", "linear", "--yes"]);
    assert_eq!(code, 0, "{out}");
    home.assert_nothing_held();
}

#[test]
fn revoke_ends_a_held_login() {
    let home = Home::new();
    home.hold();
    let (code, out) = latch(&home.state, &["revoke", "linear"]);
    assert_eq!((code, out.as_str()), (0, "revoked 'linear'\n"));
    home.assert_nothing_held();
}

#[test]
fn a_key_added_over_a_held_login_replaces_it() {
    let home = Home::new();
    home.hold();
    home.add_key();
    home.assert_nothing_held();
    assert!(home.has_key());
}

#[test]
fn a_key_restored_over_a_held_login_replaces_it() {
    let from = Home::new();
    from.add_key();
    let archive = from.state.join("out.latch");
    let archive = archive.to_str().unwrap();
    let pass = ["--passphrase-env", "TEST_PASSPHRASE"];
    let (code, out) = latch(&from.state, &["backup", archive, pass[0], pass[1]]);
    assert_eq!(code, 0, "{out}");

    let home = Home::new();
    home.hold();
    let (code, out) = latch(&home.state, &["restore", archive, pass[0], pass[1]]);
    assert_eq!(code, 0, "{out}");
    home.assert_nothing_held();
    assert!(home.has_key());
}

/// An earlier build left the held login beside the key. Revoking the route ends it, and keeps
/// the key, with the daemon and without.
#[tokio::test]
async fn revoke_ends_a_login_left_beside_a_key() {
    let home = Home::new();
    home.add_key();
    home.hold();
    let (code, out) = latch(&home.state, &["revoke", "linear"]);
    assert_eq!((code, out.as_str()), (0, "revoked 'linear'\n"));
    home.assert_nothing_held();
    assert!(home.has_key());

    home.hold();
    let router = McpRouter::new(home.paths.clone(), home.master_key());
    // What the daemon runs for `latch revoke`.
    assert!(router.unwrap().revoke_route("linear").await.unwrap());
    home.assert_nothing_held();
    assert!(home.has_key());
}

/// `latch login --hub` seals its login in a folder of its own. Stopped part way, it leaves it.
#[test]
fn revoke_deletes_what_a_stopped_sign_in_left() {
    let home = Home::new();
    let folder = |age: Duration| {
        let made = (SystemTime::now() - age)
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let made = uuid::Timestamp::from_unix(uuid::NoContext, made.as_secs(), 0);
        let id = uuid::Uuid::new_v7(made);
        let dir = home.state.join(format!("oauth-hub-handoff-{id}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("tmp.db"), b"sealed").unwrap();
        dir
    };
    let left = folder(Duration::from_secs(2 * 60 * 60));
    let running = folder(Duration::from_secs(5 * 60));
    let (code, out) = latch(&home.state, &["revoke", "linear"]);
    assert_eq!(code, 0, "{out}");
    assert!(!left.exists() && running.exists());
}
