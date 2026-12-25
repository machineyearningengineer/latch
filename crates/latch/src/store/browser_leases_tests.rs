//! Grants, issued leases and the revocation log.

use super::*;
use crate::store::BrowserGate;
use crate::store::m4::NewHubLease;

const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;

fn store() -> Store {
    let store = Store::open_in_memory().unwrap();
    store.ensure_browser_tables().unwrap();
    store
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|&s| s.to_owned()).collect()
}

fn grant(id: &str, agent: &str, identities: &[&str]) -> AgentGrant {
    AgentGrant {
        id: id.into(),
        agent: agent.into(),
        identities: strings(identities),
        scopes: strings(&["act", "observe"]),
        direct: true,
        created_at_ms: NOW,
        expires_at_ms: NOW + 24 * HOUR,
        revoked_at_ms: None,
    }
}

fn lease(id: &str, grant: &AgentGrant, identities: &[&str]) -> BrowserLease {
    BrowserLease {
        id: id.into(),
        grant_id: grant.id.clone(),
        session: None,
        agent: grant.agent.clone(),
        identities: strings(identities),
        scopes: strings(&["act"]),
        issued_at_ms: NOW,
        expires_at_ms: NOW + HOUR,
        parent_expires_at_ms: grant.expires_at_ms,
        revoked_at_ms: None,
    }
}

/// Two agents, each with a lease on `work`; the first also has one on `home`.
fn two_agents() -> Store {
    let store = store();
    let (a, b) = (
        grant("g-a", "claude-code", &["work", "home"]),
        grant("g-b", "codex", &["work"]),
    );
    assert!(store.insert_agent_grant(&a).unwrap());
    assert!(store.insert_agent_grant(&b).unwrap());
    for l in [
        lease("a-work", &a, &["work"]),
        lease("a-home", &a, &["home"]),
        lease("b-work", &b, &["work"]),
    ] {
        assert!(store.issue_browser_lease(&l, NOW).unwrap().is_some());
    }
    store
}

fn live(store: &Store) -> Vec<String> {
    let mut ids: Vec<_> = store
        .live_browser_leases(NOW)
        .unwrap()
        .into_iter()
        .map(|l| l.id)
        .collect();
    ids.sort();
    ids
}

#[test]
fn a_lease_is_never_wider_or_longer_than_its_live_grant() {
    let store = store();
    let g = grant("g", "claude-code", &["work"]);
    assert!(store.insert_agent_grant(&g).unwrap());
    let good = lease("ok", &g, &["work"]);
    let with = |change: fn(&mut BrowserLease)| {
        let mut l = lease("bad", &g, &["work"]);
        change(&mut l);
        l
    };
    for (why, bad) in [
        (
            "identity",
            with(|l| l.identities = strings(&["work", "home"])),
        ),
        ("no identity", with(|l| l.identities.clear())),
        ("scope", with(|l| l.scopes = strings(&["admin"]))),
        ("agent", with(|l| l.agent = "codex".into())),
        ("grant", with(|l| l.grant_id = "other".into())),
        ("parent", with(|l| l.parent_expires_at_ms += 1)),
        (
            "expiry",
            with(|l| l.expires_at_ms = l.parent_expires_at_ms + 1),
        ),
        ("older", with(|l| l.issued_at_ms = NOW - 1)),
    ] {
        assert!(
            store.issue_browser_lease(&bad, NOW).unwrap().is_none(),
            "{why}"
        );
        assert_eq!(store.browser_lease("bad").unwrap(), None, "{why}");
    }
    let fronted = AgentGrant {
        direct: false,
        ..grant("g-f", "codex", &["work"])
    };
    assert!(store.insert_agent_grant(&fronted).unwrap());
    let direct = lease("bad", &fronted, &["work"]);
    assert_eq!(store.issue_browser_lease(&direct, NOW).unwrap(), None);
    let late = g.expires_at_ms;
    assert!(store.issue_browser_lease(&good, late).unwrap().is_none());
    assert!(store.issue_browser_lease(&good, NOW).unwrap().is_some());
    assert_eq!(store.browser_lease("ok").unwrap(), Some(good));
}

#[test]
fn an_agent_has_one_live_grant() {
    let store = store();
    assert!(
        store
            .insert_agent_grant(&grant("g-1", "codex", &["work"]))
            .unwrap()
    );
    let mut second = grant("g-2", "codex", &["home"]);
    second.created_at_ms = NOW + 1;
    assert!(!store.insert_agent_grant(&second).unwrap());
    store
        .revoke_browser(BrowserRevoke::Lease("g-1"), NOW + 1)
        .unwrap();
    assert!(store.insert_agent_grant(&second).unwrap());
    assert_eq!(store.agent_grant("codex").unwrap(), Some(second));
}

#[test]
fn a_revoke_cuts_the_leases_already_issued_and_only_those_it_names() {
    for (target, left) in [
        (BrowserRevoke::Lease("a-work"), vec!["a-home", "b-work"]),
        (BrowserRevoke::Lease("g-a"), vec!["b-work"]),
        (BrowserRevoke::Agent("claude-code"), vec!["b-work"]),
        (BrowserRevoke::Identity("work"), vec!["a-home"]),
        (
            BrowserRevoke::Device("kid"),
            vec!["a-home", "a-work", "b-work"],
        ),
    ] {
        let store = two_agents();
        store.revoke_browser(target, NOW).unwrap();
        assert_eq!(live(&store), left, "{target:?}");
    }
}

#[test]
fn nothing_is_issued_after_its_grant_is_revoked() {
    for target in [
        BrowserRevoke::Lease("g-a"),
        BrowserRevoke::Agent("claude-code"),
        BrowserRevoke::Identity("work"),
    ] {
        let store = two_agents();
        store.revoke_browser(target, NOW).unwrap();
        let late = lease("late", &grant("g-a", "claude-code", &["work"]), &["work"]);
        assert!(
            store.issue_browser_lease(&late, NOW).unwrap().is_none(),
            "{target:?}"
        );
    }
}

#[test]
fn revoking_an_identity_leaves_the_grants_other_identities() {
    let store = two_agents();
    store
        .revoke_browser(BrowserRevoke::Identity("work"), NOW)
        .unwrap();
    let a = store.agent_grant("claude-code").unwrap().unwrap();
    assert_eq!(
        (a.identities.clone(), a.live(NOW)),
        (strings(&["home"]), true)
    );
    assert!(
        store
            .issue_browser_lease(&lease("again", &a, &["home"]), NOW)
            .unwrap()
            .is_some()
    );
    assert!(!store.agent_grant("codex").unwrap().unwrap().live(NOW));
}

#[test]
fn a_prefix_covers_the_identities_that_start_with_it() {
    let store = store();
    let g = grant("g", "codex", &["jobs-*", "home", "*"]);
    assert!(store.insert_agent_grant(&g).unwrap());
    for (n, (names, issued)) in [
        (&["jobs-app-x"][..], true),
        (&["jobs-app-x", "home"], true),
        (&["jobs"], false),
        (&["work"], false),
        (&["my-jobs-x"], false),
        (&["jobs-app-x", "work"], false),
        // A lease holds exact names only.
        (&["jobs-*"], false),
        (&["jobs-app-*"], false),
        (&["*"], false),
    ]
    .into_iter()
    .enumerate()
    {
        let lease = lease(&format!("l-{n}"), &g, names);
        let got = store.issue_browser_lease(&lease, NOW).unwrap();
        assert_eq!(got.is_some(), issued, "{names:?}");
    }
    // Only an Identity can be a prefix.
    let mut wide = lease("scope", &g, &["home"]);
    wide.scopes = strings(&["a*"]);
    assert_eq!(store.issue_browser_lease(&wide, NOW).unwrap(), None);
}

#[test]
fn revoking_an_identity_takes_every_prefix_that_covers_it() {
    let store = store();
    let a = grant(
        "g-a",
        "claude-code",
        &["jobs-*", "jobs-app-*", "jobs-app-x", "jobs-run", "home"],
    );
    let b = grant("g-b", "codex", &["jobs-*"]);
    for g in [&a, &b] {
        assert!(store.insert_agent_grant(g).unwrap());
    }
    for l in [
        lease("a-x", &a, &["jobs-app-x"]),
        lease("a-y", &a, &["jobs-app-y"]),
        lease("b-x", &b, &["jobs-app-x"]),
    ] {
        assert!(store.issue_browser_lease(&l, NOW).unwrap().is_some());
    }

    let revoked = store
        .revoke_browser(BrowserRevoke::Identity("jobs-app-x"), NOW)
        .unwrap();
    let entry = (&*revoked.entry.kind, &*revoked.entry.target);
    assert_eq!(entry, ("identity", "jobs-app-x"));
    assert_eq!(revoked.cut, 4);
    let mut lost = revoked.prefixes;
    lost.sort();
    let want = [
        ("claude-code", "jobs-*"),
        ("claude-code", "jobs-app-*"),
        ("codex", "jobs-*"),
    ];
    assert_eq!(lost, want.map(|(a, p)| (a.to_owned(), p.to_owned())));

    // Leases already issued for other Identities run on; none is issued through the prefix.
    assert_eq!(live(&store), ["a-y"]);
    let left = store.agent_grant("claude-code").unwrap().unwrap();
    assert_eq!(left.identities, ["jobs-run", "home"]);
    assert!(!store.agent_grant("codex").unwrap().unwrap().live(NOW));
    for (g, name, issued) in [
        (&a, "jobs-app-x", false),
        (&a, "jobs-app-y", false),
        (&a, "jobs-run", true),
        (&b, "jobs-app-x", false),
    ] {
        let again = lease(&format!("again-{}-{name}", g.id), g, &[name]);
        let got = store.issue_browser_lease(&again, NOW).unwrap();
        assert_eq!(got.is_some(), issued, "{} {name}", g.agent);
    }
}

/// Who may sync logins and what an agent may use are separate: removing a device or a relay host
/// takes no prefix, name or lease from a grant, even when the key ID starts with the prefix.
#[test]
fn removing_a_device_or_relay_host_leaves_the_grants() {
    let store = store();
    let g = grant("g", "codex", &["jobs-*", "home"]);
    assert!(store.insert_agent_grant(&g).unwrap());
    let l = lease("l", &g, &["jobs-app-x"]);
    assert!(store.issue_browser_lease(&l, NOW).unwrap().is_some());
    let host = RelayHost {
        kid: "jobs-host".into(),
        public_key: [1; 32],
        added_at_ms: NOW,
    };
    assert!(store.trust_relay_host(&host).unwrap());
    store
        .request_device("jobs-host", "jobs-laptop", "Laptop", NOW)
        .unwrap();
    assert!(store.grant_device("jobs-host", "jobs-laptop", NOW).unwrap());

    for (kid, cut) in [("jobs-laptop", 0), ("jobs-host", 1)] {
        let revoked = store
            .revoke_browser(BrowserRevoke::Device(kid), NOW)
            .unwrap();
        assert_eq!((revoked.cut, revoked.prefixes), (cut, vec![]));
        assert_eq!(live(&store), ["l"]);
        let left = store.agent_grant("codex").unwrap().unwrap();
        assert_eq!(left.identities, ["jobs-*", "home"]);
    }
    let again = lease("again", &g, &["jobs-app-y"]);
    assert!(store.issue_browser_lease(&again, NOW).unwrap().is_some());
}

#[test]
fn a_revoke_that_no_prefix_covers_leaves_them() {
    let store = store();
    let g = grant("g", "codex", &["jobs-*", "work"]);
    assert!(store.insert_agent_grant(&g).unwrap());
    for name in ["work", "jobs"] {
        let revoked = store
            .revoke_browser(BrowserRevoke::Identity(name), NOW)
            .unwrap();
        assert_eq!(revoked.prefixes, []);
    }
    let left = store.agent_grant("codex").unwrap().unwrap();
    assert_eq!(left.identities, ["jobs-*"]);
    assert!(left.live(NOW));
}

/// An agent session of `owner`'s, as the router stores one. Its rows have already lapsed.
fn session(store: &Store, owner: [u8; 16], n: u8, acting_for: Option<[u8; 16]>) -> SessionLinks {
    let links = SessionLinks {
        root: [n; 16],
        link: [n + 100; 16],
    };
    store.put_policy([1; 32], b"p").unwrap();
    for (id, parent_id) in [(links.root, None), (links.link, Some(links.root))] {
        store
            .insert_hub_lease(&NewHubLease {
                id,
                root_lease_id: links.root,
                parent_id,
                principal_id: owner,
                on_behalf_of_id: acting_for,
                dpop_jkt: None,
                policy_hash: [1; 32],
                budget_micros: None,
                expires_at_ms: NOW - HOUR,
            })
            .unwrap();
    }
    links
}

/// `claude-code` with one lease in each of two sessions, and `codex` with one in no session.
fn sessions() -> (Store, [u8; 16], [SessionLinks; 2]) {
    let store = store();
    let owner = store.ensure_local_owner(NOW).unwrap();
    let links = [
        session(&store, owner, 1, None),
        session(&store, owner, 2, None),
    ];
    let (a, b) = (
        grant("g-a", "claude-code", &["work"]),
        grant("g-b", "codex", &["work"]),
    );
    for g in [&a, &b] {
        assert!(store.insert_agent_grant(g).unwrap());
    }
    for (id, g, session) in [
        ("first", &a, Some(links[0])),
        ("second", &a, Some(links[1])),
        ("none", &b, None),
    ] {
        let lease = BrowserLease {
            session,
            ..lease(id, g, &["work"])
        };
        assert!(store.issue_browser_lease(&lease, NOW).unwrap().is_some());
        assert_eq!(store.browser_lease(id).unwrap(), Some(lease));
    }
    (store, owner, links)
}

#[test]
fn every_revoke_of_a_session_logs_and_cuts_its_leases() {
    type Revoke = fn(&Store, [u8; 16], SessionLinks);
    let by: [(&str, Revoke, &[&str]); 4] = [
        (
            "root",
            |s, _, l| assert_eq!(s.revoke_lease_by_root(l.root, NOW).unwrap(), 2),
            &["first"],
        ),
        (
            "link",
            |s, _, l| assert!(s.revoke_lease_by_id(l.link, NOW).unwrap()),
            &["first"],
        ),
        (
            "principal",
            |s, owner, _| assert_eq!(s.revoke_leases_by_principal(owner, NOW).unwrap(), 4),
            &["first", "second"],
        ),
        (
            "other lease",
            |s, _, _| assert_eq!(s.revoke_lease_by_root([9; 16], NOW).unwrap(), 0),
            &[],
        ),
    ];
    for (why, revoke, cut) in by {
        let (store, owner, links) = sessions();
        revoke(&store, owner, links[0]);
        let mut logged: Vec<_> = store
            .browser_revocations_after(0)
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.target))
            .collect();
        logged.sort();
        let want: Vec<_> = cut
            .iter()
            .map(|&id| ("lease".to_owned(), id.to_owned()))
            .collect();
        assert_eq!(logged, want, "{why}");
        let mut left = vec!["first", "none", "second"];
        left.retain(|id| !cut.contains(id));
        assert_eq!(live(&store), left, "{why}");
        let grant = store.agent_grant("claude-code").unwrap().unwrap();
        assert!(grant.live(NOW), "{why}: the grant stays");
    }
}

#[test]
fn an_on_behalf_of_revoke_cuts_the_sessions_leases() {
    let (store, owner, _) = sessions();
    let g = store.agent_grant("claude-code").unwrap().unwrap();
    let theirs = BrowserLease {
        session: Some(session(&store, owner, 3, Some(owner))),
        ..lease("theirs", &g, &["work"])
    };
    assert!(store.issue_browser_lease(&theirs, NOW).unwrap().is_some());
    assert_eq!(store.revoke_leases_by_obo(owner, NOW).unwrap(), 2);
    assert_eq!(live(&store), ["first", "none", "second"]);
}

#[test]
fn a_revoked_or_unknown_session_gets_no_lease() {
    let (store, _, links) = sessions();
    let g = store.agent_grant("claude-code").unwrap().unwrap();
    let late = |session| BrowserLease {
        session: Some(session),
        ..lease("late", &g, &["work"])
    };
    store.revoke_lease_by_id(links[0].root, NOW).unwrap();
    store.revoke_lease_by_id(links[1].link, NOW).unwrap();
    let unknown = SessionLinks {
        root: [8; 16],
        link: [7; 16],
    };
    for session in [links[0], links[1], unknown] {
        assert!(
            store
                .issue_browser_lease(&late(session), NOW)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn a_revoke_works_in_a_store_without_the_browser_tables() {
    let store = Store::open_in_memory().unwrap();
    let owner = store.ensure_local_owner(NOW).unwrap();
    let links = session(&store, owner, 1, None);
    assert_eq!(store.revoke_lease_by_root(links.root, NOW).unwrap(), 2);
}

#[test]
fn a_lease_past_its_own_expiry_is_still_revoked() {
    // A page request may be decided until the parent expires, so the lease must be cut too.
    let store = two_agents();
    let later = NOW + 2 * HOUR;
    store
        .revoke_browser(BrowserRevoke::Agent("claude-code"), later)
        .unwrap();
    let cut = store.browser_lease("a-work").unwrap().unwrap();
    assert_eq!(cut.revoked_at_ms, Some(later));
}

#[test]
fn a_revoke_closes_the_gates_of_the_leases_it_cuts() {
    let store = two_agents();
    for lease in ["a-work", "b-work"] {
        store
            .insert_browser_gate(&BrowserGate {
                request_id: format!("req-{lease}"),
                decision_id: format!("dec-{lease}"),
                operation_id: "op".into(),
                lease_id: lease.into(),
                agent: "claude-code".into(),
                identity: "work".into(),
                origin: "https://shop.example".into(),
                class: "submit".into(),
                epoch: 1,
                ticket: "t".into(),
                evidence: None,
                kind: "ask".into(),
                grants_standing: true,
                created_at_ms: NOW,
                expires_at_ms: NOW + 600_000,
                outcome: None,
                approval_id: None,
                decided_at_ms: None,
            })
            .unwrap();
    }
    store
        .revoke_browser(BrowserRevoke::Agent("claude-code"), NOW)
        .unwrap();
    let waiting = store.list_pending_browser_gates(NOW).unwrap();
    let ids: Vec<_> = waiting.iter().map(|g| g.request_id.as_str()).collect();
    assert_eq!(ids, ["req-b-work"]);
}

#[test]
fn the_log_has_no_gaps_and_pages() {
    let store = store();
    assert_eq!(store.latest_browser_revocation().unwrap(), 0);
    for n in 1..=REVOCATION_PAGE as i64 + 2 {
        let Revoked { entry, cut, .. } = store
            .revoke_browser(BrowserRevoke::Device("kid"), NOW + n)
            .unwrap();
        assert_eq!((entry.seq, cut), (n, 0));
    }
    let first = store.browser_revocations_after(0).unwrap();
    assert_eq!((first.len(), first[0].seq), (REVOCATION_PAGE, 1));
    let rest = store
        .browser_revocations_after(first[REVOCATION_PAGE - 1].seq)
        .unwrap();
    assert_eq!(rest.len(), 2);
    assert_eq!(store.latest_browser_revocation().unwrap(), rest[1].seq);
}

#[test]
fn an_unfinished_issue_leaves_no_gap_in_the_log() {
    // A rolled-back entry must not use up a number: the relay host refuses a gap.
    let store = store();
    let tx = store.browser_write().unwrap();
    log(&tx, "device", "kid", NOW).unwrap();
    drop(tx);
    let Revoked { entry, .. } = store
        .revoke_browser(BrowserRevoke::Device("kid"), NOW)
        .unwrap();
    assert_eq!(entry.seq, 1);
}
