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
            .env("LATCH_MASTER_KEY_FILE", self.0.join("k"))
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
fn a_prefix_is_shown_in_words_and_goes_with_an_identity_it_covers() {
    let home = Home::new();
    let grant = ["browser", "grant", "jobs", "--identity", "work,jobs-*"];
    let words = "work and every Identity starting with jobs-, including later ones";
    let said = home.ok(&grant);
    assert!(said.contains(&format!("jobs may use {words}\n")), "{said}");
    let list = home.ok(&["browser"]);
    assert!(list.contains(&format!("identities {words}  ")), "{list}");

    let said = home.ok(&["browser", "revoke", "identity", "jobs-app-x"]);
    assert_eq!(
        said,
        "revoked identity jobs-app-x: 1 live grants and leases\n\
         removed jobs-* from jobs's grant; its leases for other Identities it covered can \
         last up to an hour\n"
    );
    let left = home.store().agent_grant("jobs").unwrap().unwrap();
    assert_eq!(left.identities, ["work"]);
    assert!(home.ok(&["browser"]).contains("identities work  "));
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
        &["browser", "grant", "codex", "--identity", "*"],
        &["browser", "grant", "codex", "--identity", "work,*"],
        &["browser", "grant", "codex", "--identity", "*-jobs"],
        &["browser", "grant", "codex", "--identity", "jobs-*-x"],
        &["browser", "grant", "codex", "--identity", "jobs-**"],
        &["browser", "grant", "codex", "--identity", "Jobs-*"],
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
        &["browser", "revoke", "identity", "jobs-*"],
        &["browser", "revoke", "lease", "a/b"],
        &["browser", "revoke", "site", "work"],
    ] {
        home.refused(args);
    }
    let store = home.store();
    assert_eq!(store.agent_grant("codex").unwrap(), None);
    assert_eq!(store.latest_browser_revocation().unwrap(), 0);
}

/// A person pins a relay host's key, and latch's own key stays the same for it to pin.
#[test]
fn a_person_trusts_and_untrusts_a_relay_host() {
    let home = Home::new();
    let key = home.ok(&["browser", "key"]);
    let provider = latch_seam::sign::public_key(key.trim()).unwrap();
    assert_eq!(home.ok(&["browser", "key"]), key);

    // Any valid key does for a relay host here; this one is the provider's own.
    let kid = latch_seam::sign::key_id(&provider);
    let trust = ["browser", "trust", key.trim()];
    assert_eq!(home.ok(&trust), format!("trusted {kid}\n"));
    assert_eq!(home.ok(&trust), format!("already trusted {kid}\n"));
    let store = home.store();
    let host = store.relay_host(&kid).unwrap().unwrap();
    assert_eq!(&host.public_key, provider.as_bytes());
    assert!(home.ok(&["browser"]).contains(&format!("  {kid}\n")));

    assert!(
        home.ok(&["browser", "untrust", &kid])
            .contains("no longer trusted")
    );
    assert_eq!(store.relay_host(&kid).unwrap(), None);
    let log = store.browser_revocations_after(0).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!((&*log[0].kind, &log[0].target), ("device", &kid));
    // That is final for its key.
    let refused = home.refused(&trust);
    assert!(
        refused.contains("Give the relay host a new key"),
        "{refused}"
    );

    let zero = "A".repeat(43);
    for bad in [
        &["browser", "trust", &zero][..],
        &["browser", "untrust", &kid],
    ] {
        home.refused(bad);
    }
    assert_eq!(store.relay_hosts().unwrap(), []);
    assert_eq!(store.latest_browser_revocation().unwrap(), 1);
}

/// Any other valid Ed25519 public key: the first in RFC 8032's tests.
const SECOND_HOST: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// A person allows a relay host's device to sync logins, then removes it for good.
#[test]
fn a_person_allows_and_removes_a_device() {
    let home = Home::new();
    let key = home.ok(&["browser", "key"]);
    let host = latch_seam::sign::key_id(&latch_seam::sign::public_key(key.trim()).unwrap());
    home.ok(&["browser", "trust", key.trim()]);
    let store = home.store();
    // Two key IDs that Relay would show as the same `00000000`, and one of its own.
    let kid = |first: &str| format!("{first}{}", "A".repeat(43 - first.len()));
    let (laptop, twin, other) = (kid("_-79AB"), kid("AAAAAAA"), kid("AAAAAAB"));
    for (kid, label) in [(&laptop, "Work\u{202e}laptop"), (&twin, "b"), (&other, "c")] {
        store.request_device(&host, kid, label, 1).unwrap();
    }
    let list = home.ok(&["browser"]);
    let line = list.lines().find(|l| l.contains("Work")).unwrap();
    assert!(
        line.starts_with("device ffeefd00 \"Work\\u{202e}laptop\"  waiting for you to allow it"),
        "{line}"
    );
    assert!(
        home.ok(&["browser", "allow", "ffeefd00"])
            .contains("allowed ffeefd00")
    );
    assert!(
        home.ok(&["browser", "allow", &laptop])
            .contains("already allowed")
    );
    assert!(home.ok(&["browser"]).contains("syncs logins"));

    // Neither is guessed from a shared short ID, and an ID nobody asked about is an error.
    let shared = home.refused(&["browser", "revoke", "device", "00000000"]);
    assert!(
        shared.contains(&twin) && shared.contains(&other),
        "{shared}"
    );
    for command in [&["browser", "allow"][..], &["browser", "revoke", "device"]] {
        home.refused(&[command, &["12345678"]].concat());
    }
    assert_eq!(store.latest_browser_revocation().unwrap(), 0);

    let remove = ["browser", "revoke", "device", "FFEEFD00"];
    assert!(home.ok(&remove).starts_with("removed ffeefd00"));
    assert!(home.ok(&remove).starts_with("already removed"));
    let log = store.browser_revocations_after(0).unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!((&*log[0].kind, &log[0].target), ("device", &laptop));
    assert!(
        home.refused(&["browser", "allow", "ffeefd00"])
            .contains("was removed")
    );
    assert!(!home.ok(&["browser"]).contains("ffeefd00"));

    // Two relay hosts ask about one device: a person says which of them may have its logins.
    let second = latch_seam::sign::public_key(SECOND_HOST).unwrap();
    let second = latch_seam::sign::key_id(&second);
    home.ok(&["browser", "trust", SECOND_HOST]);
    let phone = kid("BBBBBBB");
    for host in [&host, &second] {
        store.request_device(host, &phone, "Phone", 3).unwrap();
    }
    let refused = home.refused(&["browser", "allow", &phone]);
    assert!(
        refused.contains(&host) && refused.contains(&second),
        "{refused}"
    );
    home.refused(&["browser", "allow", &phone, "12345678"]);
    home.ok(&["browser", "allow", &phone, &second]);
    let since = |host: &str| store.device(host, &phone).unwrap().unwrap().member_since();
    assert!(since(&second).is_some() && since(&host).is_none());
    // Asking for it again does not reach the other one.
    home.refused(&["browser", "allow", &phone]);
    assert!(since(&host).is_none());

    // Untrusting a relay host forgets its devices, though it may still let one in. The key ID
    // alone removes that one; the short ID no longer names it.
    let tablet = kid("CCCCCCC");
    store.request_device(&second, &tablet, "Tablet", 4).unwrap();
    home.ok(&["browser", "allow", &tablet]);
    home.ok(&["browser", "untrust", &second]);
    home.refused(&["browser", "revoke", "device", "08208208"]);
    home.ok(&["browser", "revoke", "device", &tablet]);
    let last = store.browser_revocations_after(0).unwrap().pop().unwrap();
    assert_eq!((&*last.kind, &last.target), ("device", &tablet));
    store.request_device(&host, &tablet, "Tablet", 5).unwrap();
    home.refused(&["browser", "allow", &tablet]);

    // A relay host is not one of its own devices.
    store.request_device(&host, &host, "itself", 6).unwrap();
    let refused = home.refused(&["browser", "revoke", "device", &host]);
    assert!(refused.contains("untrust"), "{refused}");
    assert!(store.relay_host(&host).unwrap().is_some());

    // A person sees when a relay host has too many waiting for another to show.
    for i in 0..64 {
        let kid = kid(&format!("D{i:02}"));
        store.request_device(&host, &kid, "x", 6).unwrap();
    }
    assert!(home.ok(&["browser"]).contains("64 of its devices wait"));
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
    let key = home.ok(&["browser", "key"]);
    let out = home
        .command(&["browser", "trust", key.trim()])
        .env("LATCH_LEASE", "held")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(home.store().relay_hosts().unwrap(), []);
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
