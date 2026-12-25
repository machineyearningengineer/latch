//! Decisions and approvals for a relay host (SEAM C3). latch takes the agent from its own record
//! of the lease, never from the descriptor, and [`browser_policy`] decides.
//!
//! The lease check, the decision, its gate and its log entry share one write transaction, and a
//! revoke runs in another: a gate is recorded before the revoke that closes it, or never.

use serde_json::Value;

use super::ProviderKey;
use super::describe::Asked;
use crate::browser_policy::{self, BrowserPolicyError, Operation, Spend, class_name};
use crate::store::{BrowserDecision, BrowserGate, BrowserLease, Store, StoreError};

/// An answer to a descriptor.
pub(super) struct Answer {
    /// The signed `decision`.
    pub decision: Value,
    /// The gate that waits for a person, or that one has answered.
    pub request_id: Option<String>,
}

/// Decides `asked` for the relay host `host_kid`, and logs the decision.
///
/// A relay host that lost the answer asks again with the same operation. While its gate can
/// still be used it gets the same gate, not a second question for the person.
pub(super) fn decide(
    store: &Store,
    key: &ProviderKey,
    host_kid: &str,
    asked: &Asked,
    now_ms: i64,
) -> Result<Answer, BrowserPolicyError> {
    let tx = store.browser_write()?;
    let lease = lease(store, asked)?;
    let op = Operation {
        operation_id: &asked.operation_id,
        lease_id: asked.lease_id.as_deref().unwrap_or_default(),
        lease_ends_at_ms: lease.as_ref().map_or(now_ms, |l| l.parent_expires_at_ms),
        identity: &asked.identity,
        origin: &asked.origin,
        class: asked.class,
        epoch: asked.epoch,
        ticket: &asked.ticket,
        password_field: asked.password_field,
        login: asked.login,
        evidence: None,
    };
    let (decision_id, decision, verdict, detail, request_id) = if let Some(reason) =
        refused(store, lease.as_ref(), &asked.identity, asked.page, now_ms)?
    {
        let (id, envelope) = browser_policy::deny(key, &op, reason, now_ms);
        (id, envelope, "deny", Some(reason.to_owned()), None)
    } else {
        if let Some(gate) = store.browser_gate_of(host_kid, &asked.operation_id)? {
            if same(&gate, &op) && usable(&gate, now_ms) {
                return Ok(Answer {
                    decision: browser_policy::gate_decision(key, &gate),
                    request_id: Some(gate.request_id),
                });
            }
            store.drop_browser_gate(&gate.request_id, now_ms)?;
        }
        let agent = lease.as_ref().map_or("", |l| &l.agent);
        let made = browser_policy::decide(store, key, agent, &op, Spend::default(), true, now_ms)?;
        let (verdict, detail) = browser_policy::verdict_name(made.verdict);
        let request_id = made.gate.map(|g| g.request_id);
        let detail = detail.map(str::to_owned);
        (made.decision_id, made.envelope, verdict, detail, request_id)
    };
    let entry = BrowserDecision {
        request_id: request_id.clone(),
        detail,
        ..entry(host_kid, asked, lease, decision_id, verdict, now_ms)
    };
    store.log_browser_decision(&entry)?;
    tx.commit().map_err(StoreError::from)?;
    Ok(Answer {
        decision,
        request_id,
    })
}

/// Logs what the relay host could not stop. Returns the ID it is logged under.
pub(super) fn report(
    store: &Store,
    host_kid: &str,
    asked: &Asked,
    now_ms: i64,
) -> Result<String, StoreError> {
    let tx = store.browser_write()?;
    let lease = lease(store, asked)?;
    let entry = entry(
        host_kid,
        asked,
        lease,
        browser_policy::new_id(),
        "reported",
        now_ms,
    );
    store.log_browser_decision(&entry)?;
    tx.commit()?;
    Ok(entry.decision_id)
}

fn lease(store: &Store, asked: &Asked) -> Result<Option<BrowserLease>, StoreError> {
    match &asked.lease_id {
        Some(id) => store.browser_lease(id),
        None => Ok(None),
    }
}

/// Why the lease alone denies it (SEAM, `lease_denies`). A page's request may outlast the lease,
/// never the grant: a sign-in page polls while the person approves elsewhere.
pub(super) fn refused(
    store: &Store,
    lease: Option<&BrowserLease>,
    identity: &str,
    page: bool,
    now_ms: i64,
) -> Result<Option<&'static str>, StoreError> {
    let Some(lease) = lease.filter(|l| l.revoked_at_ms.is_none()) else {
        return Ok(Some("revoked"));
    };
    if !store.session_live(lease.session)? {
        return Ok(Some("revoked"));
    }
    let ends = if page {
        lease.parent_expires_at_ms
    } else {
        lease.expires_at_ms
    };
    let granted = now_ms < ends
        && lease.identities.iter().any(|i| i == identity)
        && lease.scopes.iter().any(|s| s == "act");
    Ok((!granted).then_some("not_granted"))
}

/// Whether the gate asks about exactly this operation.
fn same(gate: &BrowserGate, op: &Operation<'_>) -> bool {
    gate.lease_id == op.lease_id
        && gate.identity == op.identity
        && gate.origin == op.origin
        && gate.class == class_name(op.class)
        && u64::try_from(gate.epoch) == Ok(op.epoch)
        && gate.ticket == op.ticket
}

/// Whether the gate can still lead to an approval, or its approval can still be used.
fn usable(gate: &BrowserGate, now_ms: i64) -> bool {
    match gate.outcome.as_deref() {
        None => now_ms < gate.expires_at_ms,
        Some("revoked") => false,
        Some(_) => browser_policy::approval_ends(gate).is_some_and(|ends| now_ms < ends),
    }
}

fn entry(
    host_kid: &str,
    asked: &Asked,
    lease: Option<BrowserLease>,
    decision_id: String,
    verdict: &str,
    now_ms: i64,
) -> BrowserDecision {
    BrowserDecision {
        decision_id,
        host_kid: host_kid.to_owned(),
        operation_id: asked.operation_id.clone(),
        lease_id: asked.lease_id.clone(),
        agent: lease.map(|l| l.agent),
        identity: asked.identity.clone(),
        page: asked.page,
        op: asked.op.clone(),
        class: class_name(asked.class).to_owned(),
        origin: asked.origin.clone(),
        verdict: verdict.to_owned(),
        detail: None,
        request_id: None,
        acp_session: asked.acp_session.clone(),
        at_ms: now_ms,
    }
}

#[cfg(test)]
#[path = "decisions_tests.rs"]
mod tests;
