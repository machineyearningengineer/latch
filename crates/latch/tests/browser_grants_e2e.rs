//! `latch browser`: granting an agent browsers and cutting it off, through the real command.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

use latch::store::{BrowserLease, Store};

struct Home(std::path::PathBuf);

impl Home {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("latch-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_latch"));
        command
            .env("LATCH_HOME", &self.0)
            .env_remove("LATCH_LEASE")
            .args(args);
        command
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.command(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    fn refused(&self, args: &[&str]) -> String {
        let out = self.command(args).output().unwrap();
        assert!(!out.status.success(), "{args:?} was accepted");
        stderr(&out)
    }

    fn store(&self) -> Store {
        Store::open(&self.0.join("state.db")).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_person_grants_and_revokes_an_agents_browsers() {
    let home = Home::new();
    assert_eq!(home.ok(&["browser"]), "no browser grants\n");
    home.ok(&[
        "browser",
        "grant",
        "claude-code",
        "--identity",
        "work,home",
        "--days",
        "2",
        "--direct",
    ]);
    let store = home.store();
    let grant = store.agent_grant("claude-code").unwrap().unwrap();
    assert_eq!(grant.identities, ["work", "home"]);
    assert_eq!(grant.scopes, ["act", "observe"]);
    assert_eq!(
        grant.expires_at_ms - grant.created_at_ms,
        2 * 24 * 60 * 60 * 1_000
    );
    assert!(home.ok(&["browser"]).contains(&grant.id));

    let lease = BrowserLease {
        id: "lease-1".into(),
        grant_id: grant.id.clone(),
        session: None,
        agent: grant.agent.clone(),
        identities: grant.identities.clone(),
        scopes: grant.scopes.clone(),
        issued_at_ms: grant.created_at_ms,
        expires_at_ms: grant.expires_at_ms,
        parent_expires_at_ms: grant.expires_at_ms,
        revoked_at_ms: None,
    };
    assert!(
        store
            .issue_browser_lease(&lease, lease.issued_at_ms)
            .unwrap()
            .is_some()
    );
    let said = home.ok(&["browser", "revoke", "agent", "claude-code"]);
    assert!(said.contains("2 live grants and leases"), "{said}");
    let cut = store.browser_lease("lease-1").unwrap().unwrap();
    assert!(cut.revoked_at_ms.is_some());
    assert_eq!(store.latest_browser_revocation().unwrap(), 1);
    assert_eq!(home.ok(&["browser"]), "no browser grants\n");
}

#[test]
fn options_say_what_the_grant_covers() {
    let home = Home::new();
    home.ok(&[
        "browser",
        "grant",
        "watcher",
        "--identity",
        "work",
        "--observe",
        "--direct",
    ]);
    let grant = home.store().agent_grant("watcher").unwrap().unwrap();
    assert_eq!(
        (grant.scopes, grant.direct),
        (vec!["observe".to_owned()], true)
    );
    home.ok(&["browser", "grant", "plain", "--identity", "work"]);
    let plain = home.store().agent_grant("plain").unwrap().unwrap();
    assert!(!plain.direct, "the direct path is opt-in");
    let why = home.refused(&["browser", "grant", "watcher", "--identity", "home"]);
    assert!(why.contains("already has a grant"), "{why}");
}

#[test]
fn bad_input_grants_and_revokes_nothing() {
    let home = Home::new();
    home.ok(&["browser"]);
    for args in [
        &["browser", "grant", "codex"][..],
        &["browser", "grant", "-codex", "--identity", "work"],
        &["browser", "grant", "codex", "--identity", "Work"],
        &["browser", "grant", "codex", "--identity", "work,"],
        &[
            "browser",
            "grant",
            "codex",
            "--identity",
            "work",
            "--days",
            "0",
        ],
        &[
            "browser",
            "grant",
            "codex",
            "--identity",
            "work",
            "--days",
            "366",
        ],
        &["browser", "grant", "codex", "--identity", "work", "--act"],
        &["browser", "revoke", "agent", "a b"],
        &["browser", "revoke", "identity", "Work"],
        &["browser", "revoke", "lease", "a/b"],
        &["browser", "revoke", "site", "work"],
    ] {
        home.refused(args);
    }
    let store = home.store();
    assert_eq!(store.agent_grant("codex").unwrap(), None);
    assert_eq!(store.latest_browser_revocation().unwrap(), 0);
}

#[test]
fn an_agent_inside_a_lease_cannot_grant_itself_a_browser() {
    let home = Home::new();
    home.ok(&["browser"]);
    let out = home
        .command(&["browser", "grant", "codex", "--identity", "work"])
        .env("LATCH_LEASE", "held")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(home.store().agent_grant("codex").unwrap(), None);
}

#[test]
fn a_hubs_grants_are_its_own() {
    let home = Home::new();
    let hub = home.0.join("other-hub");
    let hub = Path::new(&hub).to_str().unwrap();
    let grant = [
        "hub",
        "browser",
        "grant",
        "codex",
        "--identity",
        "work",
        "--state-dir",
        hub,
    ];
    home.ok(&grant);
    assert_eq!(home.ok(&["browser"]), "no browser grants\n");
    assert!(
        home.ok(&["hub", "browser", "--state-dir", hub])
            .contains("codex")
    );
}
