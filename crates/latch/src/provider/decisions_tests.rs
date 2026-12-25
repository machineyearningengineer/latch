#![allow(clippy::unwrap_used, clippy::panic)]
//! What latch decides from its own records, below the channel.

use latch_kernel::browser::{Class, LoginKind};
use latch_seam::meaning::{IssuedLease, lease_denies};

use super::*;
use crate::browser_policy::{APPROVAL_TTL_MS, GATE_TTL_MS};
use crate::custody::crypto::MasterKey;
use crate::provider::channel::testing::{open_decision, page_or_action};
use crate::store::m4::NewHubLease;
use crate::store::{AgentGrant, BrowserRevoke, SessionLinks};

const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;
const HOST: &str = "host-1";

struct Latch {
    store: Store,
    key: ProviderKey,
    dir: tempfile::TempDir,
}

/// One agent with a lease `lease` on `work`, for an hour of a two-hour grant.
fn latch() -> Latch {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    store.ensure_browser_tables().unwrap();
    let grant = AgentGrant {
        id: "grant".into(),
        agent: "codex".into(),
        identities: vec!["work".into(), "home".into()],
        scopes: vec!["act".into(), "observe".into()],
        direct: true,
        created_at_ms: NOW,
        expires_at_ms: NOW + 2 * HOUR,
        revoked_at_ms: None,
    };
    assert!(store.insert_agent_grant(&grant).unwrap());
    let latch = Latch {
        store,
        key: ProviderKey::from_master(&MasterKey::generate().unwrap()),
        dir,
    };
    latch.lease("lease", &["act"]);
    latch.lease("watch", &["observe"]);
    latch
}

impl Latch {
    /// The database itself, for what the store has no call for.
    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.path().join("state.db")).unwrap()
    }

    fn lease(&self, id: &str, scopes: &[&str]) {
        self.lease_on(id, scopes, &["work"], None);
    }

    fn lease_on(
        &self,
        id: &str,
        scopes: &[&str],
        identities: &[&str],
        session: Option<SessionLinks>,
    ) {
        let lease = BrowserLease {
            id: id.into(),
            grant_id: "grant".into(),
            session,
            agent: "codex".into(),
            identities: identities.iter().map(|&i| i.into()).collect(),
            scopes: scopes.iter().map(|&s| s.into()).collect(),
            issued_at_ms: NOW,
            expires_at_ms: NOW + HOUR,
            parent_expires_at_ms: NOW + 2 * HOUR,
            revoked_at_ms: None,
        };
        assert!(
            self.store
                .issue_browser_lease(&lease, NOW)
                .unwrap()
                .is_some()
        );
    }

    /// The verdict of the signed decision, and the gate it names.
    fn ask(&self, asked: &Asked, now_ms: i64) -> (Value, Option<String>) {
        let answer = decide(&self.store, &self.key, HOST, asked, now_ms).unwrap();
        let decision = open_decision(&self.key, &answer.decision);
        assert_eq!(decision["operation_id"], *asked.operation_id);
        assert_eq!(decision["ticket"], *asked.ticket);
        assert_eq!(
            decision["verdict"]["request_id"].as_str(),
            answer.request_id.as_deref()
        );
        (decision, answer.request_id)
    }

    fn denied(&self, asked: &Asked, now_ms: i64) -> String {
        let (decision, _) = self.ask(asked, now_ms);
        assert_eq!(decision["verdict"]["type"], "deny", "{decision}");
        decision["verdict"]["reason"].as_str().unwrap().to_owned()
    }

    fn outcome(&self, request_id: &str) -> Option<String> {
        self.store
            .browser_gate(request_id)
            .unwrap()
            .unwrap()
            .outcome
    }

    fn answered(&self, now_ms: i64) -> usize {
        self.store
            .answered_browser_gates(HOST, now_ms)
            .unwrap()
            .len()
    }
}

fn submit(operation_id: &str) -> Asked {
    Asked {
        page: false,
        operation_id: operation_id.into(),
        lease_id: Some("lease".into()),
        identity: "work".into(),
        op: "click".into(),
        class: Class::Submit,
        origin: "https://shop.example".into(),
        epoch: 4,
        ticket: "t-1".into(),
        password_field: false,
        login: LoginKind::Credentials,
        acp_session: Some("acp-1".into()),
    }
}

/// Every lease a descriptor can name gets the contract's answer.
#[test]
fn a_lease_denies_as_the_contract_says() {
    let latch = latch();
    latch.lease("cut", &["act"]);
    latch
        .store
        .revoke_browser(BrowserRevoke::Lease("cut"), NOW)
        .unwrap();
    let mut denials = 0;
    for page in [false, true] {
        for id in [Some("lease"), Some("cut"), Some("unknown"), None] {
            for identity in ["work", "home"] {
                for now in [NOW, NOW + HOUR - 1, NOW + HOUR, NOW + 2 * HOUR] {
                    if id.is_none() && !page {
                        continue;
                    }
                    let asked = Asked {
                        page,
                        lease_id: id.map(str::to_owned),
                        identity: identity.into(),
                        ..submit("op")
                    };
                    let issued = IssuedLease {
                        identities: &["work"],
                        revoked: id == Some("cut"),
                        expires_at_ms: (NOW + HOUR) as u64,
                        parent_expires_at_ms: Some((NOW + 2 * HOUR) as u64),
                    };
                    let known = [Some("lease"), Some("cut")].contains(&id);
                    let descriptor = page_or_action(page, id, identity);
                    let want = lease_denies(&descriptor, known.then_some(&issued), now as u64);
                    let (decision, gate) = latch.ask(&asked, now);
                    let why = serde_json::to_value(want).unwrap();
                    if want.is_some() {
                        denials += 1;
                        assert_eq!(decision["verdict"]["reason"], why, "{asked:?} {now}");
                        assert_eq!(gate, None);
                    } else {
                        assert_eq!(decision["verdict"]["type"], "gate", "{asked:?} {now}");
                    }
                }
            }
        }
    }
    assert!(denials > 20, "{denials}");
    let watch = Asked {
        lease_id: Some("watch".into()),
        ..submit("op-watch")
    };
    assert_eq!(latch.denied(&watch, NOW), "not_granted");
}

/// The session's own row counts, whatever the lease's row says.
#[test]
fn a_lease_ends_with_its_session() {
    let latch = latch();
    let links = SessionLinks {
        root: [1; 16],
        link: [2; 16],
    };
    let owner = latch.store.ensure_local_owner(NOW).unwrap();
    latch.store.put_policy([1; 32], b"p").unwrap();
    for (id, parent_id) in [(links.root, None), (links.link, Some(links.root))] {
        latch
            .store
            .insert_hub_lease(&NewHubLease {
                id,
                root_lease_id: links.root,
                parent_id,
                principal_id: owner,
                on_behalf_of_id: None,
                dpop_jkt: None,
                policy_hash: [1; 32],
                budget_micros: None,
                expires_at_ms: NOW + HOUR,
            })
            .unwrap();
    }
    latch.lease_on("hosted", &["act"], &["work"], Some(links));
    let asked = Asked {
        lease_id: Some("hosted".into()),
        ..submit("op")
    };
    assert!(latch.ask(&asked, NOW).1.is_some());
    let ended = latch.db().execute(
        crate::store::queries::REVOKE_LEASE_BY_ID,
        rusqlite::params![NOW, links.link],
    );
    assert_eq!(ended.unwrap(), 1);
    let lease = latch.store.browser_lease("hosted").unwrap().unwrap();
    assert_eq!(lease.revoked_at_ms, None);
    assert_eq!(latch.denied(&asked, NOW + 1), "revoked");
}

#[test]
fn asking_again_gets_the_same_gate_and_not_a_second_question() {
    let latch = latch();
    let (first, gate) = latch.ask(&submit("op"), NOW);
    let gate = gate.unwrap();
    assert_eq!(
        latch.ask(&submit("op"), NOW + 1),
        (first.clone(), Some(gate.clone()))
    );

    // Answered, it is still the same gate for as long as the approval counts.
    browser_policy::answer(&latch.store, &gate, true, false, NOW + 2).unwrap();
    assert_eq!(latch.ask(&submit("op"), NOW + 3).0, first);
    let late = NOW + 2 + APPROVAL_TTL_MS;
    let (_, next) = latch.ask(&submit("op"), late);
    let next = next.unwrap();
    assert_ne!(next, gate);

    // Nor is a gate that nobody answered in time.
    let expired = late + GATE_TTL_MS;
    assert_eq!(latch.ask(&submit("op"), expired - 1).1, Some(next.clone()));
    let last = latch.ask(&submit("op"), expired).1.unwrap();
    assert_ne!(last, next);
    let next = last;
    let late = expired;

    // Another relay host's operation of the same name is another operation.
    let other = decide(&latch.store, &latch.key, "host-2", &submit("op"), late).unwrap();
    assert_ne!(other.request_id, Some(next.clone()));
    assert_eq!(latch.outcome(&next), None);
}

#[test]
fn a_changed_operation_drops_the_old_gate() {
    let changes: [fn(&mut Asked); 6] = [
        |a| a.identity = "home".into(),
        |a| a.ticket = "t-2".into(),
        |a| a.epoch += 1,
        |a| a.origin = "https://other.example".into(),
        |a| a.class = Class::Pay,
        |a| {
            a.lease_id = Some("second".into());
        },
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let latch = latch();
        latch.lease("second", &["act"]);
        latch.lease_on("both", &["act"], &["work", "home"], None);
        let first = Asked {
            lease_id: Some("both".into()),
            ..submit("op")
        };
        let old = latch.ask(&first, NOW).1.unwrap();
        let mut asked = first;
        change(&mut asked);
        let new = latch.ask(&asked, NOW + 1).1.unwrap();
        assert_ne!(old, new, "{n}");
        assert_eq!(latch.outcome(&old).as_deref(), Some("revoked"), "{n}");
        assert!(
            browser_policy::answer(&latch.store, &old, true, true, NOW + 2).is_err(),
            "{n}"
        );
        assert_eq!(latch.outcome(&new), None, "{n}");
    }
}

/// The operation that a changed one replaced is asked about anew, not left with a closed gate.
#[test]
fn a_dropped_gate_is_never_named_again() {
    let latch = latch();
    let old = latch.ask(&submit("op"), NOW).1.unwrap();
    let read = Asked {
        class: Class::Read,
        ..submit("op")
    };
    let (allowed, _) = latch.ask(&read, NOW + 1);
    assert_eq!(allowed["verdict"]["type"], "allow");
    assert_eq!(latch.outcome(&old).as_deref(), Some("revoked"));
    let new = latch.ask(&submit("op"), NOW + 2).1.unwrap();
    assert_ne!(new, old);
    assert_eq!(latch.outcome(&new), None);
}

#[test]
fn no_gate_outlives_the_grant() {
    let latch = latch();
    let page = Asked {
        page: true,
        ..submit("op")
    };
    let late = NOW + 2 * HOUR - 1000;
    assert!(late + GATE_TTL_MS > NOW + 2 * HOUR);
    let (decision, _) = latch.ask(&page, late);
    assert_eq!(decision["expires_at_ms"], NOW + 2 * HOUR);
}

/// Nor does an approval outlive its gate, and only a person's answer is one.
#[test]
fn an_approval_ends_with_its_gate() {
    let latch = latch();
    let id = latch.ask(&submit("op"), NOW).1.unwrap();
    let gate = || latch.store.browser_gate(&id).unwrap().unwrap();
    assert_eq!(browser_policy::approval(&latch.key, &gate()), None);
    let at = NOW + GATE_TTL_MS - 1000;
    browser_policy::answer(&latch.store, &id, true, false, at).unwrap();
    let signed = browser_policy::approval(&latch.key, &gate()).unwrap();
    assert!(signed.is_object());
    assert_eq!(
        browser_policy::approval_ends(&gate()),
        Some(NOW + GATE_TTL_MS)
    );
    let revoked = BrowserGate {
        outcome: Some("revoked".into()),
        ..gate()
    };
    assert_eq!(browser_policy::approval(&latch.key, &revoked), None);
}

#[test]
fn an_answer_is_for_the_relay_host_that_asked_until_a_revoke() {
    let latch = latch();
    let yes = latch.ask(&submit("yes"), NOW).1.unwrap();
    let no = latch.ask(&submit("no"), NOW).1.unwrap();
    latch.ask(&submit("open"), NOW);
    assert_eq!(latch.answered(NOW), 0);
    browser_policy::answer(&latch.store, &yes, true, false, NOW + 1).unwrap();
    browser_policy::answer(&latch.store, &no, false, false, NOW + 2).unwrap();
    assert_eq!(latch.answered(NOW + 3), 2);
    assert_eq!(
        latch
            .store
            .answered_browser_gates("host-2", NOW + 3)
            .unwrap(),
        []
    );
    assert_eq!(latch.answered(NOW + GATE_TTL_MS), 0);
    latch
        .store
        .revoke_browser(BrowserRevoke::Agent("codex"), NOW + 3)
        .unwrap();
    assert_eq!(latch.answered(NOW + 3), 0);
    assert_eq!(latch.denied(&submit("yes"), NOW + 3), "revoked");
}

/// The log names the agent of latch's own lease record, and keeps what happened.
#[test]
fn every_decision_is_logged() {
    let latch = latch();
    let (gated, request_id) = latch.ask(&submit("op"), NOW);
    let (denied, _) = latch.ask(
        &Asked {
            lease_id: Some("unknown".into()),
            ..submit("op-2")
        },
        NOW,
    );
    let logged = |decision: &Value| {
        let id = decision["decision_id"].as_str().unwrap();
        latch.store.browser_decision(id).unwrap().unwrap()
    };
    let want = BrowserDecision {
        decision_id: gated["decision_id"].as_str().unwrap().into(),
        host_kid: HOST.into(),
        operation_id: "op".into(),
        lease_id: Some("lease".into()),
        agent: Some("codex".into()),
        identity: "work".into(),
        page: false,
        op: "click".into(),
        class: "submit".into(),
        origin: "https://shop.example".into(),
        verdict: "gate".into(),
        detail: Some("ask".into()),
        request_id,
        acp_session: Some("acp-1".into()),
        at_ms: NOW,
    };
    assert_eq!(logged(&gated), want);
    let denied = logged(&denied);
    assert_eq!(
        (denied.agent, &*denied.verdict, denied.detail.as_deref()),
        (None, "deny", Some("revoked"))
    );
}

/// What the relay host could not stop is logged too, and opens no gate.
#[test]
fn a_report_is_logged() {
    let latch = latch();
    let socket = Asked {
        page: true,
        op: "websocket".into(),
        ..submit("socket")
    };
    let id = report(&latch.store, HOST, &socket, NOW).unwrap();
    let logged = latch.store.browser_decision(&id).unwrap().unwrap();
    assert_eq!((&*logged.verdict, &*logged.op), ("reported", "websocket"));
    assert_eq!((logged.page, logged.request_id), (true, None));
}
