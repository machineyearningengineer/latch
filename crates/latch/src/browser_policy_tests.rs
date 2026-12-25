use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;
use latch_kernel::browser::{BrowserVerdict, Class, DenyReason, GateKind, LoginKind};
use latch_seam::meaning::{Clock, Held, check_approval, check_decision};
use latch_seam::sign::open_as;
use latch_seam::types::{
    AdapterEvidence, Approval, ApprovalOutcome, ConsequenceClass, Decision, Envelope, PayloadType,
};
use latch_seam::validate::Target;
use serde_json::Value;

use super::*;
use crate::store::{RelaxationScope, Store};

const NOW: i64 = 1_800_000_000_000;
const AGENT: &str = "agent-a";
const ORIGIN: &str = "https://shop.example";

fn setup() -> (Store, ProviderKey) {
    let store = Store::open_in_memory().unwrap();
    store.ensure_browser_tables().unwrap();
    let master = crate::custody::crypto::MasterKey::generate().unwrap();
    (store, ProviderKey::from_master(&master))
}

fn op(class: Class) -> Operation<'static> {
    Operation {
        operation_id: "op-1",
        lease_id: "lease-1",
        lease_ends_at_ms: i64::MAX,
        identity: "mac-chrome",
        origin: ORIGIN,
        class,
        epoch: 3,
        ticket: "ticket-3",
        password_field: false,
        login: LoginKind::Credentials,
        evidence: None,
    }
}

fn evidence() -> &'static Value {
    static EVIDENCE: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::json!({
            "adapter": "shop.example",
            "amount": "1999",
            "currency": "USD",
            "destination": "Shop Example Ltd",
        })
    });
    &EVIDENCE
}

fn seam_class(class: Class) -> ConsequenceClass {
    serde_json::from_value(Value::from(class_name(class))).unwrap()
}

/// The signed payload, decoded. Read it only after `latch-seam` opened the
/// envelope.
fn payload(env: &Value) -> Value {
    let bytes = URL_SAFE_NO_PAD.decode(env["payload"].as_str().unwrap());
    serde_json::from_slice(&bytes.unwrap()).unwrap()
}

/// The seam/v1 spelling of what `decide` returned.
fn verdict_json(decided: &Decided) -> Value {
    let gate = |kind: &str| {
        let gate = decided.gate.as_ref().unwrap();
        assert_eq!(gate.kind, kind);
        serde_json::json!({"type": "gate", "request_id": gate.request_id, "kind": kind})
    };
    match decided.verdict {
        BrowserVerdict::Allow => serde_json::json!({"type": "allow"}),
        BrowserVerdict::Deny(DenyReason::Policy) => {
            serde_json::json!({"type": "deny", "reason": "policy"})
        }
        BrowserVerdict::Deny(DenyReason::CapExceeded) => {
            serde_json::json!({"type": "deny", "reason": "cap_exceeded"})
        }
        BrowserVerdict::Gate(GateKind::Ask) => gate("ask"),
        BrowserVerdict::Gate(GateKind::HumanStep) => gate("human_step"),
    }
}

fn envelope(value: &Value) -> Envelope {
    serde_json::from_value(value.clone()).unwrap()
}

/// `browser_policy::decide`, with every signed decision opened by
/// `latch-seam` (signature, schema) and checked against the operation, and
/// its signed verdict compared with the one returned.
fn decide(
    store: &Store,
    key: &ProviderKey,
    agent: &str,
    op: &Operation<'_>,
    spend: Spend,
    type_switch: bool,
    now: i64,
) -> Result<Decided, BrowserPolicyError> {
    let decided = super::decide(store, key, agent, op, spend, type_switch, now)?;
    let decision: Decision = open_as(
        &envelope(&decided.envelope),
        &[VerifyingKey::from_bytes(&key.public()).unwrap()],
        PayloadType::Decision,
        Target::Decision,
    )
    .unwrap();
    let clock = Clock {
        now_ms: now as u64,
        consumed: &[],
    };
    check_decision(&decision, &held(op, None, None), &clock).unwrap();
    let signed = payload(&decided.envelope);
    assert_eq!(signed["verdict"], verdict_json(&decided));
    assert_eq!(signed["issued_at_ms"], now);
    if decided.gate.is_none() {
        assert_eq!(signed["expires_at_ms"], now + DECISION_TTL_MS);
    }
    if let Some(gate) = &decided.gate {
        assert_eq!(gate.expires_at_ms, now + GATE_TTL_MS);
        assert_eq!(signed["expires_at_ms"], gate.expires_at_ms);
        assert_eq!(signed["decision_id"], gate.decision_id);
        assert_eq!(
            store.browser_gate(&gate.request_id).unwrap().as_ref(),
            Some(gate)
        );
    }
    Ok(decided)
}

/// `browser_policy::answer`, with every signed approval opened by
/// `latch-seam` (signature, schema) and compared, field for field, with the
/// gate as stored.
fn answer(
    store: &Store,
    key: &ProviderKey,
    request_id: &str,
    approved: bool,
    remember: bool,
    now: i64,
) -> Result<Value, BrowserPolicyError> {
    super::answer(store, request_id, approved, remember, now)?;
    let gate = store.browser_gate(request_id).unwrap().unwrap();
    let env = approval(key, &gate).unwrap();
    open_approval(key, &env);
    let outcome = if approved { "approved" } else { "denied" };
    assert_eq!(gate.outcome.as_deref(), Some(outcome));
    let mut expected = serde_json::json!({
        "type": "approval",
        "approval_id": gate.approval_id,
        "request_id": gate.request_id,
        "decision_id": gate.decision_id,
        "operation_id": gate.operation_id,
        "origin": gate.origin,
        "epoch": gate.epoch,
        "ticket": gate.ticket,
        "outcome": outcome,
        "issued_at_ms": now,
        "expires_at_ms": (now + APPROVAL_TTL_MS).min(gate.expires_at_ms),
    });
    if let Some(evidence) = &gate.evidence {
        expected["evidence"] = serde_json::from_str(evidence).unwrap();
    }
    assert_eq!(payload(&env), expected);
    Ok(env)
}

fn decide_now(store: &Store, key: &ProviderKey, op: &Operation<'_>, now: i64) -> Decided {
    decide(store, key, AGENT, op, Spend::default(), true, now).unwrap()
}

fn held<'a>(
    op: &'a Operation<'a>,
    gate: Option<&'a BrowserGate>,
    evidence: Option<&'a AdapterEvidence>,
) -> Held<'a> {
    Held {
        operation_id: op.operation_id,
        origin: op.origin,
        class: seam_class(op.class),
        epoch: op.epoch,
        driver_since: None,
        ticket: Some(op.ticket),
        request_id: gate.map(|g| g.request_id.as_str()),
        decision_id: gate.map(|g| g.decision_id.as_str()),
        evidence,
    }
}

fn open_approval(key: &ProviderKey, env: &Value) -> Approval {
    open_as(
        &envelope(env),
        &[VerifyingKey::from_bytes(&key.public()).unwrap()],
        PayloadType::Approval,
        Target::Approval,
    )
    .unwrap()
}

#[test]
fn a_new_site_asks_once_then_the_approval_leaves_a_standing_grant() {
    let (store, key) = setup();
    let navigate = op(Class::Navigate);
    let first = decide_now(&store, &key, &navigate, NOW);
    assert_eq!(first.verdict, BrowserVerdict::Gate(GateKind::Ask));
    let gate = first.gate.unwrap();
    assert!(gate.grants_standing);

    let decision: Decision = open_as(
        &envelope(&first.envelope),
        &[VerifyingKey::from_bytes(&key.public()).unwrap()],
        PayloadType::Decision,
        Target::Decision,
    )
    .unwrap();
    let clock = Clock {
        now_ms: NOW as u64,
        consumed: &[],
    };
    check_decision(&decision, &held(&navigate, None, None), &clock).unwrap();

    let env = answer(
        &store,
        &key,
        &gate.request_id,
        true,
        gate.grants_standing,
        NOW + 1,
    )
    .unwrap();
    let approval = open_approval(&key, &env);
    assert_eq!(approval.outcome, ApprovalOutcome::Approved);
    check_approval(&approval, &held(&navigate, Some(&gate), None), &clock).unwrap();

    let grants = store.list_browser_grants(NOW + 2).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].class, "navigate");
    assert_eq!(grants[0].expires_at_ms, NOW + 1 + STANDING_GRANT_TTL_MS);
    let again = decide_now(&store, &key, &navigate, NOW + 2);
    assert_eq!(again.verdict, BrowserVerdict::Allow);
    assert!(again.gate.is_none());
    // The grant lapses after 30 days.
    let later = decide_now(&store, &key, &navigate, NOW + 2 + STANDING_GRANT_TTL_MS);
    assert_eq!(later.verdict, BrowserVerdict::Gate(GateKind::Ask));
}

#[test]
fn a_gate_is_answered_at_most_once() {
    let (store, key) = setup();
    let gate = decide_now(&store, &key, &op(Class::Submit), NOW)
        .gate
        .unwrap();
    answer(&store, &key, &gate.request_id, false, false, NOW + 1).unwrap();
    for approved in [true, false] {
        assert!(matches!(
            answer(
                &store,
                &key,
                &gate.request_id,
                approved,
                gate.grants_standing,
                NOW + 2
            ),
            Err(BrowserPolicyError::AlreadySettled)
        ));
    }
    assert!(store.list_browser_grants(NOW + 2).unwrap().is_empty());
}

#[test]
fn an_expired_gate_signs_nothing() {
    let (store, key) = setup();
    let gate = decide_now(&store, &key, &op(Class::Submit), NOW)
        .gate
        .unwrap();
    assert!(matches!(
        answer(
            &store,
            &key,
            &gate.request_id,
            true,
            gate.grants_standing,
            gate.expires_at_ms
        ),
        Err(BrowserPolicyError::AlreadySettled)
    ));
    assert!(store.list_pending_browser_gates(NOW).unwrap().len() == 1);
}

#[test]
fn a_human_step_cannot_be_approved_for_the_agent() {
    let (store, key) = setup();
    let unknown = decide_now(&store, &key, &op(Class::Unknown), NOW);
    assert_eq!(unknown.verdict, BrowserVerdict::Gate(GateKind::HumanStep));
    let gate = unknown.gate.unwrap();
    assert!(matches!(
        answer(
            &store,
            &key,
            &gate.request_id,
            true,
            gate.grants_standing,
            NOW + 1
        ),
        Err(BrowserPolicyError::HumanStep)
    ));
    let env = answer(&store, &key, &gate.request_id, false, false, NOW + 1).unwrap();
    assert_eq!(open_approval(&key, &env).outcome, ApprovalOutcome::Denied);
}

#[test]
fn strict_never_leaves_a_standing_grant() {
    let (store, key) = setup();
    store
        .set_browser_level("mac-chrome", "strict", NOW)
        .unwrap();
    let navigate = op(Class::Navigate);
    for t in 0..2 {
        let gate = decide_now(&store, &key, &navigate, NOW + t).gate.unwrap();
        assert!(!gate.grants_standing);
        answer(
            &store,
            &key,
            &gate.request_id,
            true,
            gate.grants_standing,
            NOW + t,
        )
        .unwrap();
    }
    assert!(store.list_browser_grants(NOW + 3).unwrap().is_empty());
}

#[test]
fn an_approved_payment_binds_the_adapter_evidence_and_never_stands() {
    let (store, key) = setup();
    let pay = Operation {
        evidence: Some(evidence()),
        ..op(Class::Pay)
    };
    for t in 0..2 {
        let decided = decide_now(&store, &key, &pay, NOW + t);
        assert_eq!(decided.verdict, BrowserVerdict::Gate(GateKind::Ask));
        let gate = decided.gate.unwrap();
        let approval = open_approval(
            &key,
            &answer(
                &store,
                &key,
                &gate.request_id,
                true,
                gate.grants_standing,
                NOW + t,
            )
            .unwrap(),
        );
        let read: AdapterEvidence = serde_json::from_value(evidence().clone()).unwrap();
        assert_eq!(approval.evidence.as_ref(), Some(&read));
        let clock = Clock {
            now_ms: (NOW + t) as u64,
            consumed: &[],
        };
        check_approval(&approval, &held(&pay, Some(&gate), Some(&read)), &clock).unwrap();
    }
    assert!(store.list_browser_grants(NOW + 3).unwrap().is_empty());
}

#[test]
fn a_relaxation_trusts_only_what_it_names_until_it_is_revoked() {
    let (store, key) = setup();
    let pay = Operation {
        evidence: Some(evidence()),
        ..op(Class::Pay)
    };
    store
        .insert_browser_relaxation(
            "r1",
            RelaxationScope::Route("browser-mac-chrome"),
            false,
            NOW,
            NOW + 1_000,
        )
        .unwrap();
    assert_eq!(
        decide_now(&store, &key, &pay, NOW).verdict,
        BrowserVerdict::Allow
    );
    let over = decide(
        &store,
        &key,
        AGENT,
        &pay,
        Spend {
            over_cap: true,
            ..Spend::default()
        },
        true,
        NOW,
    )
    .unwrap();
    assert_eq!(over.verdict, BrowserVerdict::Deny(DenyReason::CapExceeded));
    // Another Identity is not named.
    let other = Operation {
        identity: "work-chrome",
        ..pay.clone()
    };
    assert_eq!(
        decide_now(&store, &key, &other, NOW).verdict,
        BrowserVerdict::Gate(GateKind::Ask)
    );
    // Expired, then revoked, it trusts nothing.
    assert_eq!(
        decide_now(&store, &key, &pay, NOW + 1_000).verdict,
        BrowserVerdict::Gate(GateKind::Ask)
    );
    assert!(store.revoke_browser_relaxation("r1", NOW + 1).unwrap());
    assert_eq!(
        decide_now(&store, &key, &pay, NOW + 2).verdict,
        BrowserVerdict::Gate(GateKind::Ask)
    );
}

#[test]
fn a_relaxation_that_lifts_caps_allows_past_the_cap() {
    let (store, key) = setup();
    let pay = Operation {
        evidence: Some(evidence()),
        ..op(Class::Pay)
    };
    store
        .insert_browser_relaxation(
            "r1",
            RelaxationScope::Identity("mac-chrome"),
            true,
            NOW,
            NOW + 1_000,
        )
        .unwrap();
    let over = decide(
        &store,
        &key,
        AGENT,
        &pay,
        Spend {
            over_cap: true,
            ..Spend::default()
        },
        true,
        NOW,
    )
    .unwrap();
    assert_eq!(over.verdict, BrowserVerdict::Allow);
}

#[test]
fn a_revoked_grant_stops_covering_the_site() {
    let (store, key) = setup();
    let input = op(Class::Input);
    let gate = decide_now(&store, &key, &input, NOW).gate.unwrap();
    answer(
        &store,
        &key,
        &gate.request_id,
        true,
        gate.grants_standing,
        NOW,
    )
    .unwrap();
    assert_eq!(
        decide_now(&store, &key, &input, NOW + 1).verdict,
        BrowserVerdict::Allow
    );
    let id = store.list_browser_grants(NOW + 1).unwrap().remove(0).id;
    assert!(store.revoke_browser_grant(&id, NOW + 1).unwrap());
    assert_eq!(
        decide_now(&store, &key, &input, NOW + 2).verdict,
        BrowserVerdict::Gate(GateKind::Ask)
    );
}

#[test]
fn a_grant_covers_only_its_class_except_at_strict() {
    for (granted, other) in [
        (Class::Navigate, Class::Input),
        (Class::Input, Class::Navigate),
    ] {
        let (store, key) = setup();
        let gate = decide_now(&store, &key, &op(granted), NOW).gate.unwrap();
        answer(&store, &key, &gate.request_id, true, true, NOW).unwrap();
        let same = decide_now(&store, &key, &op(granted), NOW + 1);
        assert_eq!(same.verdict, BrowserVerdict::Allow);
        // The other class asks once more, and can be remembered too.
        let asked = decide_now(&store, &key, &op(other), NOW + 1);
        assert_eq!(asked.verdict, BrowserVerdict::Gate(GateKind::Ask));
        assert!(asked.gate.unwrap().grants_standing);

        // At strict, any grant marks the site as granted.
        store
            .set_browser_level("mac-chrome", "strict", NOW)
            .unwrap();
        for class in [Class::Read, granted, other] {
            let strict = decide_now(&store, &key, &op(class), NOW + 2);
            assert_eq!(strict.verdict, BrowserVerdict::Allow, "{class:?}");
        }
        let submit = decide_now(&store, &key, &op(Class::Submit), NOW + 2);
        assert_eq!(submit.verdict, BrowserVerdict::Gate(GateKind::Ask));
    }
}

#[test]
fn a_grant_is_per_agent() {
    let (store, key) = setup();
    let navigate = op(Class::Navigate);
    let gate = decide_now(&store, &key, &navigate, NOW).gate.unwrap();
    answer(
        &store,
        &key,
        &gate.request_id,
        true,
        gate.grants_standing,
        NOW,
    )
    .unwrap();
    let other = decide(
        &store,
        &key,
        "agent-b",
        &navigate,
        Spend::default(),
        true,
        NOW + 1,
    )
    .unwrap();
    assert_eq!(other.verdict, BrowserVerdict::Gate(GateKind::Ask));
}

#[test]
fn typing_a_password_with_the_switch_off_is_denied_even_when_trusted() {
    let (store, key) = setup();
    store
        .insert_browser_relaxation(
            "r1",
            RelaxationScope::Identity("mac-chrome"),
            true,
            NOW,
            NOW + 1_000,
        )
        .unwrap();
    let input = Operation {
        password_field: true,
        ..op(Class::Input)
    };
    let d = decide(&store, &key, AGENT, &input, Spend::default(), false, NOW).unwrap();
    assert_eq!(d.verdict, BrowserVerdict::Deny(DenyReason::Policy));
}

#[test]
fn declining_remember_leaves_no_grant_and_a_stale_remember_is_refused() {
    let (store, key) = setup();
    let navigate = op(Class::Navigate);
    let gate = decide_now(&store, &key, &navigate, NOW).gate.unwrap();
    answer(&store, &key, &gate.request_id, true, false, NOW).unwrap();
    assert!(store.list_browser_grants(NOW + 1).unwrap().is_empty());

    store
        .set_browser_level("mac-chrome", "strict", NOW)
        .unwrap();
    let gate = decide_now(&store, &key, &navigate, NOW + 1).gate.unwrap();
    assert!(matches!(
        answer(&store, &key, &gate.request_id, true, true, NOW + 1),
        Err(BrowserPolicyError::NothingToRemember)
    ));
    // Refused before anything was settled: the gate still waits.
    assert!(
        store
            .pending_browser_gate(&gate.request_id, NOW + 1)
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_grant_names_the_gate_it_came_from() {
    let (store, key) = setup();
    let gate = decide_now(&store, &key, &op(Class::Submit), NOW)
        .gate
        .unwrap();
    answer(&store, &key, &gate.request_id, true, true, NOW).unwrap();
    let grants = store.list_browser_grants(NOW).unwrap();
    assert_eq!(
        grants[0].source_request_id.as_deref(),
        Some(gate.request_id.as_str())
    );
    assert!(
        store
            .pending_browser_gate(&gate.request_id, NOW)
            .unwrap()
            .is_none()
    );
}

#[test]
fn revoking_a_lease_closes_only_its_gates() {
    let (store, key) = setup();
    let mine = decide_now(&store, &key, &op(Class::Navigate), NOW)
        .gate
        .unwrap();
    let other_op = Operation {
        lease_id: "lease-2",
        operation_id: "op-2",
        ..op(Class::Navigate)
    };
    let other = decide_now(&store, &key, &other_op, NOW).gate.unwrap();
    assert_eq!(
        store
            .close_browser_gates_for_lease("lease-1", NOW + 1)
            .unwrap(),
        1
    );
    assert!(matches!(
        answer(&store, &key, &mine.request_id, true, true, NOW + 2),
        Err(BrowserPolicyError::AlreadySettled)
    ));
    assert!(store.list_browser_grants(NOW + 2).unwrap().is_empty());
    answer(&store, &key, &other.request_id, true, true, NOW + 2).unwrap();
    assert_eq!(store.list_browser_grants(NOW + 2).unwrap().len(), 1);
}

#[test]
fn revoking_a_lease_leaves_an_expired_gate_alone() {
    let (store, key) = setup();
    let gate = decide_now(&store, &key, &op(Class::Navigate), NOW)
        .gate
        .unwrap();
    // It expires at exactly the moment of the revoke.
    let closed = store.close_browser_gates_for_lease("lease-1", gate.expires_at_ms);
    assert_eq!(closed.unwrap(), 0);
    let after = store.browser_gate(&gate.request_id).unwrap().unwrap();
    assert_eq!(after.outcome, None);
    let closed = store.close_browser_gates_for_lease("lease-1", gate.expires_at_ms - 1);
    assert_eq!(closed.unwrap(), 1);
}

#[test]
fn an_expired_grant_or_relaxation_cannot_be_revoked() {
    let (store, key) = setup();
    let gate = decide_now(&store, &key, &op(Class::Submit), NOW)
        .gate
        .unwrap();
    answer(&store, &key, &gate.request_id, true, true, NOW).unwrap();
    let grant = store.list_browser_grants(NOW).unwrap().remove(0);
    assert!(
        !store
            .revoke_browser_grant(&grant.id, grant.expires_at_ms)
            .unwrap()
    );
    store
        .insert_browser_relaxation(
            "r1",
            RelaxationScope::Identity("mac-chrome"),
            false,
            NOW,
            NOW + 10,
        )
        .unwrap();
    assert!(!store.revoke_browser_relaxation("r1", NOW + 10).unwrap());
    assert!(store.revoke_browser_relaxation("r1", NOW + 9).unwrap());
}
