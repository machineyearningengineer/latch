//! Browser requests in the inbox (SEAM C3, C4): gates waiting on a person, human steps, and
//! the standing grants past approvals left. Lane E2 owns the records and signs the answers
//! ([`crate::browser_policy`]); this lists them and carries the person's choice.
//!
//! Approving needs the operator's passkey, over a challenge that binds the whole recorded gate
//! and the "remember" choice. Denying, dismissing and revoking only take access away, so the
//! device's signature is enough. A human step is never approved for the agent.

use http::StatusCode;
use serde_json::{Value, json};

use super::api::{Reply, fail, unavailable};
use crate::action_card::escape_controls;
use crate::browser_policy::{self, BrowserPolicyError};
use crate::custody::oauth::now_unix_ms;
use crate::hub::state::{BrowserAnswer, HubState};
use crate::store::{BrowserGate, BrowserGrant, Store, StoreError};

/// Opens the store with E2's additive tables present.
pub(super) fn open(state: &HubState) -> Result<Store, StoreError> {
    let store = Store::open(&state.db_path)?;
    store.ensure_browser_tables()?;
    Ok(store)
}

/// The passkey challenge for approving `gate`. It covers every recorded field the person was
/// shown or the agent's operation is bound to, each length-prefixed, and the choice to
/// remember, so an assertion for one request or choice is worthless for any other.
pub(super) fn challenge(gate: &BrowserGate, remember: bool, nonce: &[u8], issued: u64) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("Latch browser approval v1");
    let mut field = |bytes: &[u8]| {
        hash.update(&(bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    for text in [
        &gate.request_id,
        &gate.decision_id,
        &gate.operation_id,
        &gate.lease_id,
        &gate.agent,
        &gate.identity,
        &gate.origin,
        &gate.class,
        &gate.ticket,
        &gate.kind,
    ] {
        field(text.as_bytes());
    }
    field(&[u8::from(gate.evidence.is_some())]);
    field(gate.evidence.as_deref().unwrap_or_default().as_bytes());
    field(&gate.epoch.to_be_bytes());
    field(&gate.expires_at_ms.to_be_bytes());
    field(&[u8::from(gate.grants_standing), u8::from(remember)]);
    field(&issued.to_be_bytes());
    field(nonce);
    *hash.finalize().as_bytes()
}

/// What the agent wants to do, as a phrase after "wants to".
fn action(class: &str) -> &'static str {
    match class {
        "read" => "read a page",
        "navigate" => "open the site",
        "input" => "type into the page",
        "submit" => "submit a form",
        "login" => "sign in",
        "pay" => "pay",
        "send" => "send a message",
        "delete" => "delete something",
        _ => "do something latch cannot classify",
    }
}

fn item(gate: &BrowserGate) -> Value {
    let evidence: Value = gate
        .evidence
        .as_deref()
        .and_then(|e| serde_json::from_str(e).ok())
        .unwrap_or(Value::Null);
    let said = |key: &str| evidence[key].as_str().map(escape_controls);
    let agent = escape_controls(&gate.agent);
    let mut fields = vec![
        ("Agent", agent.clone()),
        ("Identity", escape_controls(&gate.identity)),
        ("Site", escape_controls(&gate.origin)),
        ("Action", escape_controls(&gate.class)),
    ];
    fields.extend(said("destination").map(|v| ("Pays", v)));
    fields.extend(said("account").map(|v| ("From", v)));
    let mut details = format!(
        "request   {}\noperation {}\nlease     {}\nticket    {}\nepoch     {}",
        gate.request_id, gate.operation_id, gate.lease_id, gate.ticket, gate.epoch
    );
    if let Some(raw) = &gate.evidence {
        details.push_str("\nevidence  ");
        details.push_str(raw);
    }
    let human = gate.kind != "ask";
    let headline = if human {
        format!("{agent} needs you to {}", human_action(&gate.class))
    } else {
        format!("{agent} wants to {}", action(&gate.class))
    };
    json!({
        "kind": if human { "human_step" } else { "browser" },
        "id": gate.request_id,
        "headline": headline,
        "verb": "Allow",
        "fields": fields,
        "amount": said("amount").zip(said("currency"))
            .map(|(minor, currency)| json!({"minor": minor, "currency": currency})),
        "destructive": gate.class == "delete",
        "remember": !human && gate.grants_standing,
        "details": details.lines().map(escape_controls).collect::<Vec<_>>().join("\n"),
        "expires_at_ms": gate.expires_at_ms,
    })
}

/// A step only the person can do, as a phrase after "needs you to".
fn human_action(class: &str) -> &'static str {
    match class {
        "login" => "sign in",
        "pay" => "make a payment",
        "send" => "send a message",
        "delete" => "delete something",
        _ => "do a step in the browser",
    }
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

/// Records a person's answer once and hands the signed approval to the provider channel. The
/// caller has already authenticated the person: a passkey to approve, the device to refuse.
pub(super) fn answer(state: &HubState, id: &str, approved: bool, remember: bool) -> Reply {
    let store = open(state).map_err(unavailable)?;
    let key = &state.hub_identity;
    let envelope = browser_policy::answer(&store, key, id, approved, remember, now_unix_ms())
        .map_err(|e| refuse(&e))?;
    // No receiver only means no relay host is connected; it asks again when it is.
    let _ = state.browser_answers.send(BrowserAnswer {
        request_id: id.to_owned(),
        envelope,
    });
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
