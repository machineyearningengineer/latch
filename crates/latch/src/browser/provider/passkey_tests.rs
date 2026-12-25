#![allow(clippy::unwrap_used)]
//! latch and `latch-seam` read the same passkey requests, and each gets one item.

use std::path::Path;

use latch_seam::decode::decode_value;
use latch_seam::validate::Target;

use super::*;
use crate::browser::policy::{APPROVAL_TTL_MS, BrowserPolicyError, By, answer, answer_by};
use crate::store::{AgentGrant, BrowserLease, BrowserReceipt, BrowserRevoke};

const NOW: i64 = 1_800_000_000_000;
const HOST: &str = "host-1";

/// The `passkey_request` of every fixture of the contract, accepted and refused.
fn fixtures() -> Vec<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seam/v1/fixtures");
    let mut found = Vec::new();
    for dir in ["accept", "reject"] {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let case: Value =
                serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
            if let Some(input) = case["input"].as_str()
                && let Ok(input) = serde_json::from_str::<Value>(input)
                && input["type"] == "passkey_request"
            {
                found.push(input);
            }
        }
    }
    found
}

fn agree(frame: &Value) -> bool {
    let line = frame.to_string().into_bytes();
    let ours = decode(&line, frame).is_ok();
    let theirs = decode_value(Target::HostToProvider, &line).is_ok();
    assert_eq!(ours, theirs, "{frame}");
    ours
}

#[test]
fn latch_reads_passkey_requests_exactly_as_the_contract_does() {
    let all = fixtures();
    let good: Vec<_> = all.iter().filter(|f| agree(f)).collect();
    assert!(good.len() >= 2 && all.len() > good.len(), "{}", all.len());

    let long = |n: usize| "a".repeat(n);
    let mut values = vec![
        json!(null),
        json!(true),
        json!(false),
        json!(-1),
        json!(0),
        json!(1.5),
        json!(MAX_INT),
        json!(MAX_INT + 1),
        json!([]),
        json!({}),
        json!("é".repeat(256)),
        json!("é".repeat(257)),
        json!(format!("{}.example", long(63))),
        json!(format!("{}.example", long(64))),
        json!(format!("https://{}.shop.example", long(63))),
    ];
    let words = [
        "",
        "a b",
        "a_b",
        "-a",
        "a-",
        "A",
        "shop.example",
        "login.shop.example",
        "example",
        "shop.example.",
        ".shop.example",
        "shop..example",
        "shop.example:443",
        "localhost",
        "https://shop.example",
        "https://shop.example:443",
        "https://shop.example:8443",
        "https://shop.example/",
        "https://notshop.example",
        "https://shop.example.evil.example",
        "https://evil.example",
        "http://shop.example",
        "http://localhost:3000",
        "https://app.localhost",
        "https://127.0.0.1",
        "https://[::1]",
        "127.0.0.1",
        // 16 bytes, once with bits left over that a canonical encoding never sets.
        "AAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAB",
        "AAAAAAAAAAAAAAAAAAAAAA==",
        "AAAAAAAAAAAAAAAAAAAAA+",
    ];
    values.extend(words.iter().map(|w| json!(w)));
    for n in [20, 21, 63, 64, 65, 256, 257, 1364, 1366, 1367, 1368] {
        values.push(json!(long(n)));
        values.push(json!("A".repeat(n)));
    }
    let mut accepted = 0;
    for base in good {
        let members = base["ceremony"].as_object().unwrap().keys().cloned();
        for member in members.chain(["key".to_owned()]) {
            let mut without = base.clone();
            without["ceremony"].as_object_mut().unwrap().remove(&member);
            agree(&without);
            for value in &values {
                let mut changed = base.clone();
                changed["ceremony"][&member] = value.clone();
                accepted += usize::from(agree(&changed));
            }
        }
        for ceremony in [json!(null), json!([]), json!("x")] {
            let mut changed = base.clone();
            changed["ceremony"] = ceremony;
            assert!(!agree(&changed));
        }
        let mut extra = base.clone();
        extra["x"] = json!(1);
        assert!(!agree(&extra));
    }
    assert!(accepted > 100, "{accepted}");
}

struct Latch {
    store: Store,
    _dir: tempfile::TempDir,
}

/// codex, with a lease `lease` on `work` for an hour.
fn latch() -> Latch {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    store.ensure_browser_tables().unwrap();
    let grant = AgentGrant {
        id: "grant".into(),
        agent: "codex".into(),
        identities: vec!["work".into(), "home".into()],
        scopes: vec!["act".into()],
        direct: true,
        created_at_ms: NOW,
        expires_at_ms: NOW + 7_200_000,
        revoked_at_ms: None,
    };
    assert!(store.insert_agent_grant(&grant).unwrap());
    let lease = BrowserLease {
        id: "lease".into(),
        grant_id: "grant".into(),
        session: None,
        agent: "codex".into(),
        identities: vec!["work".into()],
        scopes: vec!["act".into()],
        issued_at_ms: NOW,
        expires_at_ms: NOW + 3_600_000,
        parent_expires_at_ms: NOW + 7_200_000,
        revoked_at_ms: None,
    };
    assert!(store.issue_browser_lease(&lease, NOW).unwrap().is_some());
    Latch { store, _dir: dir }
}

fn ceremony(operation: &str) -> Value {
    json!({"operation_id": operation, "identity": "work", "lease_id": "lease", "epoch": 4,
        "browser_run": "run", "browser_request": 1, "challenge": "AAAAAAAAAAAAAAAAAAAAAA",
        "rp_id": "shop.example", "origin": "https://login.shop.example",
        "account": "agent@shop.example", "credential": "pk-1", "verification_required": false})
}

impl Latch {
    fn ask(&self, ceremony: &Value, now_ms: i64) -> Result<String, &'static str> {
        self.ask_as(HOST, ceremony, now_ms)
    }

    fn ask_as(&self, host: &str, ceremony: &Value, now_ms: i64) -> Result<String, &'static str> {
        let frame = json!({"type": "passkey_request", "ceremony": ceremony});
        let line = frame.to_string().into_bytes();
        ask(&self.store, host, &line, &frame, now_ms).unwrap()
    }

    fn waiting(&self, now_ms: i64) -> usize {
        self.store.list_pending_browser_gates(now_ms).unwrap().len()
    }

    fn answered(&self, now_ms: i64) -> Vec<(BrowserGate, bool)> {
        self.store.answered_passkeys(HOST, now_ms).unwrap()
    }
}

#[test]
fn the_lease_says_which_agent_asks_and_where() {
    let latch = latch();
    let changed = |member: &str, value: &str| {
        let mut c = ceremony("op");
        c[member] = json!(value);
        c
    };
    for refused in [changed("lease_id", "other"), changed("identity", "home")] {
        assert_eq!(latch.ask(&refused, NOW), Err("auth.scope"), "{refused}");
    }
    assert_eq!(
        latch.ask(&ceremony("op"), NOW + 3_600_000),
        Err("auth.scope")
    );
    assert_eq!(latch.waiting(NOW), 0);

    let id = latch.ask(&ceremony("op"), NOW).unwrap();
    let gate = latch.store.browser_gate(&id).unwrap().unwrap();
    assert_eq!((&*gate.agent, gate.grants_standing), ("codex", false));
    // It is asked again for the next sign-in, however the last one was answered.
    answer(&latch.store, &id, true, false, NOW).unwrap();
    let next = latch.ask(&ceremony("op-2"), NOW).unwrap();
    assert_eq!(latch.waiting(NOW), 1);
    let remembered = answer(&latch.store, &next, true, true, NOW);
    assert!(matches!(
        remembered,
        Err(BrowserPolicyError::NothingToRemember)
    ));

    // A revoke closes the item, and the operation never opens another.
    latch
        .store
        .revoke_browser(BrowserRevoke::Lease("lease"), NOW + 1)
        .unwrap();
    assert_eq!(
        (latch.waiting(NOW + 1), latch.answered(NOW + 1).len()),
        (0, 0)
    );
    assert_eq!(latch.ask(&ceremony("op-2"), NOW + 1), Err("auth.scope"));
}

#[test]
fn an_operation_has_one_item_that_never_changes() {
    let latch = latch();
    let id = latch.ask(&ceremony("op"), NOW).unwrap();
    assert_eq!(latch.ask(&ceremony("op"), NOW + 1).as_ref(), Ok(&id));
    for (member, value) in [
        ("challenge", json!("BAAAAAAAAAAAAAAAAAAAAA")),
        ("account", json!("other@shop.example")),
        ("origin", json!("https://shop.example")),
        ("credential", json!("pk-2")),
        ("browser_request", json!(2)),
        ("browser_run", json!("run-2")),
        ("epoch", json!(5)),
        ("verification_required", json!(true)),
    ] {
        let mut other = ceremony("op");
        other[member] = value;
        assert_eq!(latch.ask(&other, NOW + 1), Err("meaning.wrong_operation"));
    }
    assert_eq!(latch.waiting(NOW + 1), 1);
    // Another relay host's operation of the same name is its own.
    let other = latch.ask_as("host-2", &ceremony("op"), NOW).unwrap();
    assert_ne!(other, id);
    answer(&latch.store, &other, true, false, NOW).unwrap();
    assert!(latch.answered(NOW).is_empty());

    answer(&latch.store, &id, true, false, NOW + 2).unwrap();
    assert_eq!(latch.ask(&ceremony("op"), NOW + 3).as_ref(), Ok(&id));
    // Once the answer can no longer be used, the operation is over.
    let ended = NOW + 2 + APPROVAL_TTL_MS;
    assert_eq!(latch.ask(&ceremony("op"), ended), Err("meaning.expired"));
    latch.ask(&ceremony("late"), NOW).unwrap();
    let ended = NOW + GATE_TTL_MS;
    assert_eq!(latch.ask(&ceremony("late"), ended), Err("meaning.expired"));
}

#[test]
fn a_receipt_ends_the_operation() {
    let latch = latch();
    let receipt = |operation: &str| {
        let line = json!({"type": "receipt", "receipt": {"operation_id": operation, "epoch": 4,
            "seq": 1, "outcome": {"type": "refused", "reason": "takeover"}, "at_ms": 7}});
        let bytes = line.to_string().into_bytes();
        super::super::receipt::take(&latch.store, HOST, &bytes, &line, false, NOW)
            .unwrap()
            .unwrap();
    };
    let host = crate::store::RelayHost {
        kid: HOST.into(),
        public_key: [1; 32],
        added_at_ms: NOW,
    };
    assert!(latch.store.trust_relay_host(&host).unwrap());
    let id = latch.ask(&ceremony("op"), NOW).unwrap();
    let other = latch.ask(&ceremony("other"), NOW).unwrap();
    receipt("op");
    let waiting = latch.store.list_pending_browser_gates(NOW).unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].request_id, other);
    assert!(answer(&latch.store, &id, true, false, NOW).is_err());
    assert_eq!(latch.ask(&ceremony("op"), NOW), Err("meaning.expired"));
    // One latch never heard of ends the same way, and an answer is not sent after its receipt.
    receipt("unheard");
    assert_eq!(latch.ask(&ceremony("unheard"), NOW), Err("meaning.expired"));
    answer(&latch.store, &other, true, false, NOW).unwrap();
    assert_eq!(latch.answered(NOW).len(), 1);
    receipt("other");
    assert!(latch.answered(NOW).is_empty());
    let kept: Option<BrowserReceipt> = latch.store.browser_receipt(HOST, "other").unwrap();
    assert_eq!(kept.unwrap().outcome, "refused");
}

#[test]
fn a_site_that_wants_the_person_verified_gets_no_other_approval() {
    let latch = latch();
    let mut strict = ceremony("strict");
    strict["verification_required"] = json!(true);
    let id = latch.ask(&strict, NOW).unwrap();
    let refused = answer(&latch.store, &id, true, false, NOW);
    assert!(matches!(refused, Err(BrowserPolicyError::Unverified)));
    assert_eq!(latch.waiting(NOW), 1);
    answer_by(&latch.store, &id, true, false, By::Verified, NOW).unwrap();
    // Saying no takes no proof, and a site that did not ask gets the plain truth.
    strict["operation_id"] = json!("no");
    let no = latch.ask(&strict, NOW).unwrap();
    answer(&latch.store, &no, false, false, NOW).unwrap();
    let plain = latch.ask(&ceremony("plain"), NOW).unwrap();
    answer(&latch.store, &plain, true, false, NOW).unwrap();
    let said: Vec<_> = latch
        .answered(NOW)
        .into_iter()
        .map(|(g, verified)| (g.request_id, g.outcome.unwrap(), verified))
        .collect();
    assert_eq!(said.len(), 3);
    for expected in [
        (id, "approved".to_owned(), true),
        (no, "denied".to_owned(), false),
        (plain, "approved".to_owned(), false),
    ] {
        assert!(said.contains(&expected), "{expected:?} {said:?}");
    }
}
