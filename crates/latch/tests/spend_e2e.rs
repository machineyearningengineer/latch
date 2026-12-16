//! Crash recovery through the actual host-local spend command.
#![allow(clippy::unwrap_used)]
use latch::{
    budget::{BudgetManager, ScopeCap},
    custody::oauth::now_unix_ms,
    store::{
        Store,
        m2::{BudgetScopeKind, NewLease},
    },
};
use std::process::Command;
use uuid::Uuid;

#[test]
fn settlement_survives_process_exit_and_cannot_be_replayed() {
    const CHILD: &str = "LATCH_TEST_RESERVATION_DIR";
    if let Some(dir) = std::env::var_os(CHILD) {
        let db = std::path::PathBuf::from(&dir).join("state.db");
        let store = Store::open(&db).unwrap();
        let now = now_unix_ms();
        let id = *Uuid::now_v7().as_bytes();
        let hash = [3; 32];
        store.put_policy(hash, &hash).unwrap();
        store
            .insert_lease(&NewLease {
                id,
                root_lease_id: id,
                parent_id: None,
                principal_id: store.ensure_local_owner(now).unwrap(),
                policy_hash: hash,
                budget_micros: Some(100),
                expires_at_ms: now + 60_000,
            })
            .unwrap();
        let scopes =
            [BudgetScopeKind::Worktree, BudgetScopeKind::Agent].map(|scope_kind| ScopeCap {
                scope_kind,
                scope_id: id.to_vec(),
                cap_micros: 100,
            });
        let _reservation = BudgetManager::new(Some(db))
            .reserve_now(scopes.into(), 75)
            .unwrap();
        // An operator cannot release an active request's budget from another process.
        let holds = store.pending_holds().unwrap();
        let attempt = Command::new(env!("CARGO_BIN_EXE_latch"))
            .env("LATCH_HOME", dir)
            .args(["spend", "--settle", &holds[0].operation, "0"])
            .output()
            .unwrap();
        assert!(!attempt.status.success());
        assert!(String::from_utf8_lossy(&attempt.stderr).contains("active operation"));
        // Skip Drop, including the pre-dispatch cancellation guard.
        std::process::exit(70);
    }
    let dir = std::env::temp_dir().join(Uuid::now_v7().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "settlement_survives_process_exit_and_cannot_be_replayed",
        ])
        .env(CHILD, &dir)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(70));
    let spend = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_latch"))
            .env("LATCH_HOME", &dir)
            .arg("spend")
            .args(args)
            .output()
            .unwrap()
    };
    let json = |args: &[&str]| {
        let out = spend(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let pending = json(&["--pending", "--json"]);
    assert_eq!(pending[0]["amount_micros"], 75);
    let operation = pending[0]["operation"].as_str().unwrap();
    assert!(
        !spend(&["--settle", operation, "0.000025 EUR"])
            .status
            .success()
    );
    assert_eq!(json(&["--pending", "--json"]), pending);
    let args = ["--settle", operation, "0.000025"];
    let manager = BudgetManager::new(Some(dir.join("state.db")));
    let other = manager
        .reserve_now(
            vec![ScopeCap {
                scope_kind: BudgetScopeKind::Agent,
                scope_id: Uuid::now_v7().as_bytes().to_vec(),
                cap_micros: 100,
            }],
            40,
        )
        .unwrap();
    assert!(spend(&args).status.success());
    let remaining = json(&["--pending", "--json"]);
    assert_eq!(remaining.as_array().unwrap().len(), 1);
    assert_eq!(remaining[0]["amount_micros"], 40);
    drop(other);
    assert!(!spend(&args).status.success());
    let rows = json(&["--by", "agent", "--tree", "--json"]);
    assert_eq!(rows[0]["agent"], pending[0]["agent"]);
    assert_eq!(rows[0]["direct_micros"], 25);
    assert_eq!(rows[0]["subtree_micros"], 25);
    assert_eq!(rows[0]["held_micros"], 0);
    std::fs::remove_dir_all(dir).unwrap();
}
