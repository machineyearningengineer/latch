//! Browser requests in the inbox (SEAM C3, C4): gates waiting on a person, human steps, and
//! the standing grants past approvals left. Lane E2 owns the records and the answers
//! ([`crate::browser_policy`]); this lists them and carries the person's choice.
//!
//! Approving needs the operator's passkey, over a challenge that binds the whole recorded gate
//! and the "remember" choice. Denying, dismissing and revoking only take access away, so the
//! device's signature is enough. A human step is never approved for the agent.

use http::StatusCode;
use serde_json::{Value, json};

use super::api::{Reply, fail, unavailable};
use crate::action_card::escape_controls;
use crate::browser_card;
pub(super) use crate::browser_card::challenge;
use crate::browser_policy::{self, BrowserPolicyError, By};
use crate::custody::oauth::now_unix_ms;
use crate::hub::state::HubState;
use crate::store::{BrowserGate, BrowserGrant, Store, StoreError};

/// Opens the store with E2's additive tables present.
pub(super) fn open(state: &HubState) -> Result<Store, StoreError> {
    let store = Store::open(&state.db_path)?;
    store.ensure_browser_tables()?;
    Ok(store)
}

fn item(gate: &BrowserGate) -> Value {
    let card = browser_card::card(gate);
    let said = |key: &str| browser_card::said(gate, key);
    let human = gate.kind != "ask";
    json!({
        "kind": if human { "human_step" } else { "browser" },
        "id": gate.request_id,
        "headline": card.headline,
        "verb": card.action_verb,
        "fields": card.fields,
        "amount": said("amount").zip(said("currency"))
            .map(|(minor, currency)| json!({"minor": minor, "currency": currency})),
        "destructive": card.destructive,
        "remember": !human && gate.grants_standing,
        "details": card.raw_detail,
        "expires_at_ms": gate.expires_at_ms,
    })
}

/// Every browser request and human step waiting on a person.
pub(super) fn waiting(store: &Store, now: i64) -> Result<Vec<Value>, StoreError> {
    Ok(store
        .list_pending_browser_gates(now)?
        .iter()
        .map(item)
        .collect())
}

/// Every live standing grant.
pub(super) fn grants(store: &Store, now: i64) -> Result<Vec<Value>, StoreError> {
    let entry = |g: BrowserGrant| {
        json!({
            "id": g.id,
            "agent": escape_controls(&g.agent),
            "identity": escape_controls(&g.identity),
            "origin": escape_controls(&g.origin),
            "class": escape_controls(&g.class),
            "created_at_ms": g.created_at_ms,
            "expires_at_ms": g.expires_at_ms,
        })
    };
    Ok(store
        .list_browser_grants(now)?
        .into_iter()
        .map(entry)
        .collect())
}

/// The requests to announce: the first waiting one of each agent, Identity, site, action and
/// kind. An agent that asks again for the same thing sends no second notification while the
/// first still waits; the inbox lists every one.
pub(super) fn to_announce(gates: Vec<BrowserGate>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    gates
        .into_iter()
        .filter_map(|g| {
            seen.insert((g.agent, g.identity, g.origin, g.class, g.kind))
                .then_some(g.request_id)
        })
        .collect()
}

/// The waiting request `id`, if a person may approve it (and, with `remember`, leave a grant).
pub(super) fn approvable(
    state: &HubState,
    id: &str,
    remember: bool,
) -> Result<BrowserGate, (StatusCode, Value)> {
    let gate = open(state)
        .and_then(|s| s.pending_browser_gate(id, now_unix_ms()))
        .map_err(unavailable)?
        .ok_or_else(|| refuse(&BrowserPolicyError::AlreadySettled))?;
    if gate.kind != "ask" {
        return Err(refuse(&BrowserPolicyError::HumanStep));
    }
    if remember && !gate.grants_standing {
        return Err(refuse(&BrowserPolicyError::NothingToRemember));
    }
    Ok(gate)
}

fn refuse(error: &BrowserPolicyError) -> (StatusCode, Value) {
    match error {
        BrowserPolicyError::NoGate(_) | BrowserPolicyError::AlreadySettled => {
            fail(StatusCode::CONFLICT, "already decided or expired")
        }
        BrowserPolicyError::HumanStep => fail(StatusCode::CONFLICT, "only you can do this step"),
        BrowserPolicyError::NothingToRemember => {
            fail(StatusCode::CONFLICT, "this request cannot be remembered")
        }
        _ => unavailable(()),
    }
}

/// Records a person's answer once. The provider channel sends it to the relay host. The
/// caller has already authenticated the person: a passkey to approve, the device to refuse.
pub(super) fn answer(state: &HubState, id: &str, approved: bool, remember: bool) -> Reply {
    let store = open(state).map_err(unavailable)?;
    let by = if approved { By::Verified } else { By::Person };
    browser_policy::answer_by(&store, id, approved, remember, by, now_unix_ms())
        .map_err(|e| refuse(&e))?;
    Ok(json!({ if approved { "approved" } else { "denied" }: id }))
}

pub(super) fn revoke(state: &HubState, grant: &str) -> Reply {
    match open(state).and_then(|s| s.revoke_browser_grant(grant, now_unix_ms())) {
        Ok(true) => Ok(json!({ "revoked": grant })),
        Ok(false) => Err(fail(StatusCode::CONFLICT, "already revoked or expired")),
        Err(e) => Err(unavailable(e)),
    }
}

#[cfg(test)]
#[path = "browser_tests.rs"]
mod tests;
