//! Browser action policy on latch's side (PLAN L4, SEAM C3).
//!
//! [`decide`] answers one browser operation from the kernel's matrix
//! ([`latch_kernel::browser::decide`]) and latch's records: standing grants,
//! a person's trusted relaxations and each Identity's base level. It returns
//! the signed decision the provider channel sends, and records any gate it
//! opens. [`answer`] turns a person's answer to that gate into a signed,
//! single-use approval; approving a gate the matrix marks as leaving a
//! standing grant records the grant in the same transaction.
//!
//! The provider channel (lane D1) carries these messages; the inbox (lane N)
//! lists and revokes grants. Neither may raise a level or add a grant from an
//! agent's request.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use latch_kernel::browser::{self as kernel, BrowserVerdict, Class, Facts, GateKind, Level};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::store::{BrowserGate, RelaxationScope, Store, StoreError};

/// How long a standing grant lasts unless a person says otherwise.
pub const STANDING_GRANT_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1_000;
/// How long a gate waits for a person.
pub const GATE_TTL_MS: i64 = 600_000;
/// How long the relay host may hold a decision before acting on it. One that opens a gate lasts
/// as long as the gate, or the host would stop waiting while a person still sees the question.
pub const DECISION_TTL_MS: i64 = 60_000;
/// How long an approval stays valid after the person answers. The relay host
/// revalidates it immediately before dispatch.
pub const APPROVAL_TTL_MS: i64 = 120_000;

#[derive(Debug, thiserror::Error)]
pub enum BrowserPolicyError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("this descriptor is not decided by agent policy")]
    NotDecided,
    #[error("no pending gate {0}")]
    NoGate(String),
    #[error("a human step is done by the person, never approved for the agent")]
    HumanStep,
    #[error("this gate offers no standing grant to remember")]
    NothingToRemember,
    #[error("the gate was already answered or has expired")]
    AlreadySettled,
    #[error("message does not match seam/v1")]
    Contract,
}

/// One operation the relay host asks about, as an `action` or `page`
/// descriptor reports it (SEAM C3). The provider channel (lane D1) decodes
/// the descriptor with `latch-seam` and fills this in; `observe` carries no
/// ticket and `human` is never sent for agent policy.
#[derive(Debug, Clone)]
pub struct Operation<'a> {
    pub operation_id: &'a str,
    /// The session lease the operation is attributed to: the `action`'s, or
    /// for a `page` descriptor the current driver's. Revoking it closes the
    /// operation's gate.
    pub lease_id: &'a str,
    pub identity: &'a str,
    /// WHATWG-serialized, exactly as the descriptor carried it.
    pub origin: &'a str,
    pub class: Class,
    pub epoch: u64,
    pub ticket: &'a str,
    pub password_field: bool,
    /// Absent on the wire means credentials.
    pub login: kernel::LoginKind,
    /// The descriptor's adapter evidence, as the JSON object it carried.
    pub evidence: Option<&'a Value>,
}

/// What the spend lifecycle knows about the adapter's amount.
#[derive(Debug, Clone, Copy, Default)]
pub struct Spend {
    /// The amount exceeds the remaining cap.
    pub over_cap: bool,
    /// The adapter reports a currency other than the cap's.
    pub currency_differs: bool,
}

/// The provider's answer for one operation.
#[derive(Debug, Clone)]
pub struct Decided {
    pub verdict: BrowserVerdict,
    /// The signed `decision` envelope, as seam/v1 JSON.
    pub envelope: Value,
    /// The gate it opened, if any.
    pub gate: Option<BrowserGate>,
}

/// The class as seam/v1 spells it.
#[must_use]
pub const fn class_name(class: Class) -> &'static str {
    match class {
        Class::Read => "read",
        Class::Navigate => "navigate",
        Class::Input => "input",
        Class::Submit => "submit",
        Class::Login => "login",
        Class::Pay => "pay",
        Class::Send => "send",
        Class::Delete => "delete",
        Class::Unknown => "unknown",
    }
}

fn new_id() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

/// The context string every seam/v1 envelope signature starts with.
const ENVELOPE_CONTEXT: &[u8] = b"latch-seam/v1/envelope\0";

/// Signs `payload` as a seam/v1 envelope of `payload_type`: Ed25519 over the
/// context, the type, a NUL and the exact payload bytes. `latch-seam` is not
/// published, so this mirrors its `sign_envelope`; the tests open every
/// envelope with `latch-seam` to keep the two in step.
fn signed(
    key: &SigningKey,
    payload_type: &str,
    payload: &Value,
) -> Result<Value, BrowserPolicyError> {
    let bytes = serde_json::to_vec(payload).map_err(|_| BrowserPolicyError::Contract)?;
    let mut input =
        Vec::with_capacity(ENVELOPE_CONTEXT.len() + payload_type.len() + 1 + bytes.len());
    input.extend_from_slice(ENVELOPE_CONTEXT);
    input.extend_from_slice(payload_type.as_bytes());
    input.push(0);
    input.extend_from_slice(&bytes);
    let sig = key.sign(&input);
    Ok(json!({
        "payload_type": payload_type,
        "kid": URL_SAFE_NO_PAD.encode(Sha256::digest(key.verifying_key().as_bytes())),
        "payload": URL_SAFE_NO_PAD.encode(&bytes),
        "sig": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    }))
}

/// The level and relaxation that apply to the Identity now.
fn level_for(
    store: &Store,
    identity: &str,
    now_ms: i64,
) -> Result<(Level, Option<bool>), StoreError> {
    let route = format!("browser-{identity}");
    let named = [
        store.browser_relaxation(RelaxationScope::Identity(identity), now_ms)?,
        store.browser_relaxation(RelaxationScope::Route(&route), now_ms)?,
    ];
    let relaxation = named.into_iter().flatten().reduce(|a, b| a || b);
    let level = if relaxation.is_some() {
        Level::Trusted
    } else if store.browser_level(identity)?.as_deref() == Some("strict") {
        Level::Strict
    } else {
        Level::Default
    };
    Ok((level, relaxation))
}

/// Decides one operation for `agent`, the agent the provider resolved from
/// the descriptor's session lease.
///
/// `type_switch` is the Identity's type-passwords switch (on at every level
/// today). A gate is recorded before the signed decision is returned, so an
/// answer can never arrive for a gate latch does not hold.
///
/// This does not check the lease. The caller must, and must keep a revoke of
/// `op.lease_id` from landing between that check and the end of this call:
/// hold one lock across both here, and across the revoke and
/// [`Store::close_browser_gates_for_lease`] on the other side. Otherwise a
/// gate recorded just after the revoke stays answerable until it expires.
pub fn decide(
    store: &Store,
    key: &SigningKey,
    agent: &str,
    op: &Operation<'_>,
    spend: Spend,
    type_switch: bool,
    now_ms: i64,
) -> Result<Decided, BrowserPolicyError> {
    let class = op.class;
    let class_name = class_name(class);
    // One snapshot for every fact, so a person's change between two reads
    // (revoke a grant, then lower the level) never mixes into a looser state.
    let snapshot = store.read_snapshot()?;
    let granted = store.browser_grant_classes(agent, op.identity, op.origin, now_ms)?;
    let (level, relaxation) = level_for(store, op.identity, now_ms)?;
    drop(snapshot);
    let facts = Facts {
        // At `strict` any grant marks the site as granted. At `default` a grant covers only its
        // own class, so leave to open pages on a site is not leave to type there.
        site_granted: level == Level::Strict && !granted.is_empty(),
        standing_grant: granted.iter().any(|c| c == class_name),
        adapter: op.evidence.is_some(),
        password_field: op.password_field,
        type_switch,
        login: op.login,
        relaxed: relaxation.is_some(),
        over_cap: spend.over_cap,
        caps_lifted: relaxation == Some(true),
        cap_currency_differs: spend.currency_differs,
    };
    let decision = kernel::decide(level, class, &facts);
    let decision_id = new_id();
    let (verdict, gate) = match decision.verdict {
        BrowserVerdict::Allow => (json!({"type": "allow"}), None),
        BrowserVerdict::Deny(reason) => (
            json!({"type": "deny", "reason": match reason {
                kernel::DenyReason::Policy => "policy",
                kernel::DenyReason::CapExceeded => "cap_exceeded",
            }}),
            None,
        ),
        BrowserVerdict::Gate(kind) => {
            let kind = match kind {
                GateKind::Ask => "ask",
                GateKind::HumanStep => "human_step",
            };
            let gate = BrowserGate {
                request_id: new_id(),
                decision_id: decision_id.clone(),
                operation_id: op.operation_id.to_owned(),
                lease_id: op.lease_id.to_owned(),
                agent: agent.to_owned(),
                identity: op.identity.to_owned(),
                origin: op.origin.to_owned(),
                class: class_name.to_owned(),
                epoch: i64::try_from(op.epoch).map_err(|_| BrowserPolicyError::Contract)?,
                ticket: op.ticket.to_owned(),
                evidence: op.evidence.map(Value::to_string),
                kind: kind.to_owned(),
                grants_standing: decision.approval_grants_standing,
                created_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(GATE_TTL_MS),
                outcome: None,
                approval_id: None,
            };
            (
                json!({"type": "gate", "request_id": gate.request_id, "kind": kind}),
                Some(gate),
            )
        }
    };
    let expires_at_ms = gate.as_ref().map_or_else(
        || now_ms.saturating_add(DECISION_TTL_MS),
        |gate| gate.expires_at_ms,
    );
    let payload = json!({
        "type": "decision",
        "decision_id": decision_id,
        "operation_id": op.operation_id,
        "origin": op.origin,
        "class": class_name,
        "epoch": op.epoch,
        "ticket": op.ticket,
        "verdict": verdict,
        "issued_at_ms": now_ms,
        "expires_at_ms": expires_at_ms,
    });
    let envelope = signed(key, "decision", &payload)?;
    if let Some(gate) = &gate {
        store.insert_browser_gate(gate)?;
    }
    Ok(Decided {
        verdict: decision.verdict,
        envelope,
        gate,
    })
}

/// A person's answer to a gate: a signed, single-use `approval` envelope.
///
/// `remember` is the person's "remember for 30 days" choice. Offer it only
/// when `gate.grants_standing`; a `remember` on a gate that offers no grant
/// is refused, so a stale page never believes it made one. Declining it is
/// only ever stricter.
///
/// Call it only from a path that authenticated the person (the inbox or the
/// host's own prompt), never from an agent's request. Each gate is answered
/// at most once: a second answer, or one after the gate expired, is refused
/// and signs nothing. A human step cannot be approved for the agent; it can
/// only be dismissed.
pub fn answer(
    store: &Store,
    key: &SigningKey,
    request_id: &str,
    approved: bool,
    remember: bool,
    now_ms: i64,
) -> Result<Value, BrowserPolicyError> {
    let gate = store
        .browser_gate(request_id)?
        .ok_or_else(|| BrowserPolicyError::NoGate(request_id.to_owned()))?;
    if approved && gate.kind != "ask" {
        return Err(BrowserPolicyError::HumanStep);
    }
    if approved && remember && !gate.grants_standing {
        return Err(BrowserPolicyError::NothingToRemember);
    }
    if gate.outcome.is_some() || now_ms >= gate.expires_at_ms {
        return Err(BrowserPolicyError::AlreadySettled);
    }
    let approval_id = new_id();
    let outcome = if approved { "approved" } else { "denied" };
    let evidence: Option<Value> = gate
        .evidence
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| BrowserPolicyError::Contract)?;
    let mut payload = json!({
        "type": "approval",
        "approval_id": approval_id,
        "request_id": gate.request_id,
        "decision_id": gate.decision_id,
        "operation_id": gate.operation_id,
        "origin": gate.origin,
        "epoch": gate.epoch,
        "ticket": gate.ticket,
        "outcome": outcome,
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms.saturating_add(APPROVAL_TTL_MS).min(gate.expires_at_ms),
    });
    if let (Some(evidence), Some(map)) = (evidence, payload.as_object_mut()) {
        map.insert("evidence".into(), evidence);
    }
    let envelope = signed(key, "approval", &payload)?;
    let grant_id = new_id();
    let grant = (approved && remember).then(|| {
        (
            grant_id.as_str(),
            now_ms.saturating_add(STANDING_GRANT_TTL_MS),
        )
    });
    if !store.settle_browser_gate(request_id, approved, &approval_id, grant, now_ms)? {
        return Err(BrowserPolicyError::AlreadySettled);
    }
    Ok(envelope)
}

#[cfg(test)]
#[path = "browser_policy_tests.rs"]
mod tests;
