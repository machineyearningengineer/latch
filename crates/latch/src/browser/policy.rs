//! Browser action policy on latch's side (PLAN L4, SEAM C3).
//!
//! [`decide`] answers one browser operation from the kernel's matrix
//! ([`latch_kernel::browser::decide`]) and latch's records: standing grants,
//! a person's trusted relaxations and each Identity's base level. It returns
//! the signed decision the provider channel sends, and records any gate it
//! opens. [`answer`] records a person's answer to that gate; approving a gate
//! the matrix marks as leaving a standing grant records the grant in the same
//! transaction. [`approval`] signs the recorded answer, single-use.
//!
//! The provider channel (lane D1) asks and signs with its own key, the one a
//! relay host pinned; the inbox (lane N) answers, lists and revokes grants.
//! Neither may raise a level or add a grant from an agent's request.

use latch_kernel::browser::{self as kernel, BrowserVerdict, Class, Facts, GateKind, Level};
use serde_json::{Value, json};

use crate::browser::card;
use crate::browser::provider::ProviderKey;
use crate::custody::oauth::now_unix_ms;
use crate::gate::GateBroker;
use crate::store::{BrowserGate, RelaxationScope, Store, StoreError, presence};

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

/// The class of a gate that asks about a sign-in with an agent passkey, which no descriptor can
/// have. Its evidence is the ceremony the relay host sent.
pub(crate) const PASSKEY: &str = "passkey";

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
    #[error(
        "this site asks for Touch ID or a passkey. Approve it in the inbox, or run latch gate --enroll first"
    )]
    Unverified,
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
    /// When a revoke stops looking for the lease: no gate outlives it.
    pub lease_ends_at_ms: i64,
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
    pub decision_id: String,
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

pub(crate) fn new_id() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

/// A verdict as the decision log names it, and which kind or why.
pub(crate) const fn verdict_name(verdict: BrowserVerdict) -> (&'static str, Option<&'static str>) {
    match verdict {
        BrowserVerdict::Allow => ("allow", None),
        BrowserVerdict::Gate(GateKind::Ask) => ("gate", Some("ask")),
        BrowserVerdict::Gate(GateKind::HumanStep) => ("gate", Some("human_step")),
        BrowserVerdict::Deny(kernel::DenyReason::Policy) => ("deny", Some("policy")),
        BrowserVerdict::Deny(kernel::DenyReason::CapExceeded) => ("deny", Some("cap_exceeded")),
    }
}

/// The signed decision that denies `op` for its lease alone: `revoked` or `not_granted`.
pub(crate) fn deny(
    key: &ProviderKey,
    op: &Operation<'_>,
    reason: &str,
    now_ms: i64,
) -> (String, Value) {
    let id = new_id();
    let payload = json!({
        "type": "decision",
        "decision_id": id,
        "operation_id": op.operation_id,
        "origin": op.origin,
        "class": class_name(op.class),
        "epoch": op.epoch,
        "ticket": op.ticket,
        "verdict": {"type": "deny", "reason": reason},
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms.saturating_add(DECISION_TTL_MS),
    });
    let envelope = key.envelope("decision", &payload);
    (id, envelope)
}

/// The signed decision that opened `gate`, as it was first sent.
pub(crate) fn gate_decision(key: &ProviderKey, gate: &BrowserGate) -> Value {
    let payload = json!({
        "type": "decision",
        "decision_id": gate.decision_id,
        "operation_id": gate.operation_id,
        "origin": gate.origin,
        "class": gate.class,
        "epoch": gate.epoch,
        "ticket": gate.ticket,
        "verdict": {"type": "gate", "request_id": gate.request_id, "kind": gate.kind},
        "issued_at_ms": gate.created_at_ms,
        "expires_at_ms": gate.expires_at_ms,
    });
    key.envelope("decision", &payload)
}

/// When the answer to `gate` stops counting, if a person gave one.
pub(crate) fn approval_ends(gate: &BrowserGate) -> Option<i64> {
    let decided = gate.decided_at_ms?;
    Some(
        decided
            .saturating_add(APPROVAL_TTL_MS)
            .min(gate.expires_at_ms),
    )
}

/// The signed, single-use `approval` that carries a person's answer to `gate`. `None` unless a
/// person answered it.
#[must_use]
pub fn approval(key: &ProviderKey, gate: &BrowserGate) -> Option<Value> {
    let outcome = gate
        .outcome
        .as_deref()
        .filter(|o| ["approved", "denied"].contains(o))?;
    let mut payload = json!({
        "type": "approval",
        "approval_id": gate.approval_id.as_deref()?,
        "request_id": gate.request_id,
        "decision_id": gate.decision_id,
        "operation_id": gate.operation_id,
        "origin": gate.origin,
        "epoch": gate.epoch,
        "ticket": gate.ticket,
        "outcome": outcome,
        "issued_at_ms": gate.decided_at_ms?,
        "expires_at_ms": approval_ends(gate)?,
    });
    if let Some(evidence) = &gate.evidence {
        payload["evidence"] = serde_json::from_str(evidence).ok()?;
    }
    Some(key.envelope("approval", &payload))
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
/// This does not check the lease. The caller must, and must hold the store's
/// write transaction from that check to its commit after this call, as a
/// revoke does. Then a gate is recorded before the revoke that closes it, or
/// never, and every fact here is from one state: a person's change between
/// two reads never mixes into a looser one.
pub fn decide(
    store: &Store,
    key: &ProviderKey,
    agent: &str,
    op: &Operation<'_>,
    spend: Spend,
    type_switch: bool,
    now_ms: i64,
) -> Result<Decided, BrowserPolicyError> {
    let class = op.class;
    let class_name = class_name(class);
    let granted = store.browser_grant_classes(agent, op.identity, op.origin, now_ms)?;
    let (level, relaxation) = level_for(store, op.identity, now_ms)?;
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
                expires_at_ms: now_ms.saturating_add(GATE_TTL_MS).min(op.lease_ends_at_ms),
                outcome: None,
                approval_id: None,
                decided_at_ms: None,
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
    let envelope = key.envelope("decision", &payload);
    if let Some(gate) = &gate {
        store.insert_browser_gate(gate)?;
    }
    Ok(Decided {
        decision_id,
        verdict: decision.verdict,
        envelope,
        gate,
    })
}

/// Records a person's answer to a gate. The provider channel then sends it, signed, to the relay
/// host that asked ([`approval`]).
///
/// `remember` is the person's "remember for 30 days" choice. Offer it only
/// when `gate.grants_standing`; a `remember` on a gate that offers no grant
/// is refused, so a stale page never believes it made one. Declining it is
/// only ever stricter.
///
/// Call it only from a path that authenticated the person (the inbox or the
/// host's own prompt), never from an agent's request. Each gate is answered
/// at most once: a second answer, or one after the gate expired, is refused
/// and changes nothing. A human step cannot be approved for the agent; it can
/// only be dismissed.
pub fn answer(
    store: &Store,
    request_id: &str,
    approved: bool,
    remember: bool,
    now_ms: i64,
) -> Result<(), BrowserPolicyError> {
    answer_by(store, request_id, approved, remember, By::Person, now_ms)
}

/// How the person who answers proved they were there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    /// They use this OS account, or a device paired with the inbox.
    Person,
    /// They also passed Touch ID or a passkey for exactly this answer. A site may ask for that
    /// before it takes a passkey sign-in.
    Verified,
}

/// [`answer`], and how the person proved they were there.
pub(crate) fn answer_by(
    store: &Store,
    request_id: &str,
    approved: bool,
    remember: bool,
    by: By,
    now_ms: i64,
) -> Result<(), BrowserPolicyError> {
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
    if approved && by != By::Verified && needs_verification(&gate) {
        return Err(BrowserPolicyError::Unverified);
    }
    let approval_id = new_id();
    let grant_id = new_id();
    let grant = (approved && remember).then(|| {
        (
            grant_id.as_str(),
            now_ms.saturating_add(STANDING_GRANT_TTL_MS),
        )
    });
    let verified = approved && by == By::Verified;
    if !store.settle_browser_gate(request_id, approved, verified, &approval_id, grant, now_ms)? {
        return Err(BrowserPolicyError::AlreadySettled);
    }
    Ok(())
}

/// Whether `gate` asks about a passkey sign-in at a site that wants the person verified.
fn needs_verification(gate: &BrowserGate) -> bool {
    let ceremony = |e: &String| serde_json::from_str::<Value>(e).ok();
    gate.class == PASSKEY
        && gate
            .evidence
            .as_ref()
            .and_then(ceremony)
            .is_none_or(|c| c["verification_required"] != false)
}

impl GateBroker {
    /// Records a person's answer to browser request `request_id`. As for any gate, an approval is
    /// taken only from the operator, and from an enrolled one only with their signature.
    pub(crate) fn answer_browser(
        &self,
        peer: Option<u32>,
        request_id: &str,
        approve: bool,
        remember: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let store = Store::open(&self.db_path)?;
        store.ensure_browser_tables()?;
        let now = now_unix_ms();
        let mut by = By::Person;
        if approve {
            self.ensure_operator(peer)?;
            let gate = store
                .pending_browser_gate(request_id, now)?
                .ok_or(BrowserPolicyError::AlreadySettled)?;
            let challenge = card::challenge(&gate, remember, &[], 0);
            let id = uuid::Uuid::parse_str(request_id)?;
            if presence::check_browser(&self.db_path, id, &challenge)? {
                by = By::Verified;
            }
        }
        answer_by(&store, request_id, approve, remember, by, now)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
