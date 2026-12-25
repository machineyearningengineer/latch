#![allow(clippy::unwrap_used)]
//! Real-binary checks of a login held after a move that was not confirmed: `latch doctor` and
//! `latch custody` name the command that settles it, and only an explicit command ends it.

use std::path::Path;
use std::process::Command;

use latch::config::StatePaths;
use latch::store::queries_custody::MOVES_DDL;
use latch::store::{Store, UpsertAccount};
use latch_kernel::brand;

/// Runs latch, and returns its exit code and everything it printed.
fn latch(state: &Path, args: &[&str]) -> (i32, String) {
    let app = brand::APP_NAME.to_ascii_uppercase();
    let out = Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(args)
        .env(format!("{app}_HOME"), state)
        .env(format!("{app}_MASTER_KEY_FILE"), state.join("k"))
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.code().unwrap(), String::from_utf8(text).unwrap())
}

#[test]
fn a_held_login_is_shown_and_ended_only_by_command() {
    let short = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let state = std::path::PathBuf::from(format!("/tmp/lc-{short}"));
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
        .unwrap();
    assert_eq!(
        latch(&state, &["custody"]),
        (0, "no login is held\n".into())
    );

    // As a push to the Hub `team` leaves it when nothing answers.
    let db = rusqlite::Connection::open(&paths.db_file).unwrap();
    db.execute_batch(MOVES_DDL).unwrap();
    db.execute(
        "INSERT INTO custody_fences VALUES (?1, ?2, 'hub-key', 'team', ?3, 1)",
        rusqlite::params![
            account.id.as_slice(),
            uuid::Uuid::now_v7().as_bytes(),
            b"sealed".as_slice()
        ],
    )
    .unwrap();
    let settle = "`latch push team linear`";

    let (code, out) = latch(&state, &["doctor"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("linear: login held"), "{out}");
    assert!(out.contains(settle), "{out}");
    assert!(!out.contains("auth required"), "{out}");
    let (code, out) = latch(&state, &["custody"]);
    assert!(code == 0 && out.contains(settle), "{out}");

    let (code, out) = latch(&state, &["custody", "take-back", "linear"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("may end the login on both"), "{out}");
    assert!(
        store.get_secret(account.id).unwrap().is_none(),
        "asked first"
    );

    let (code, out) = latch(&state, &["custody", "take-back", "linear", "--yes"]);
    assert_eq!(code, 0, "{out}");
    let back = store.get_secret(account.id).unwrap().unwrap();
    assert_eq!(back.ciphertext, b"sealed");
    let (code, _) = latch(&state, &["custody", "take-back", "linear", "--yes"]);
    assert_eq!(code, 1, "nothing is held any more");
    let _ = std::fs::remove_dir_all(&state);
}
