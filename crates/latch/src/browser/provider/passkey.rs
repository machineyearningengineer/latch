//! Agent passkeys (SEAM, Passkeys and WebAuthn; capability `seam.passkey`). A page wants to sign
//! in with a passkey the relay host holds for the agent. latch asks a person, every time, and
//! signs what they answered to the whole ceremony they were shown.
//!
//! The item is a [`BrowserGate`] of class [`PASSKEY`], so it is listed, settled once and closed
//! with its lease like any other. No policy decides it, and it can leave no standing grant.

use serde::Deserialize;
use serde_json::{Value, json};

use super::ProviderKey;
use super::decisions::refused;
use super::describe::{origin, valid_id};
use super::shape::{MAX_INT, bytes_between, digit, lower, name};
use crate::browser::policy::{GATE_TTL_MS, PASSKEY, approval_ends, new_id};
use crate::store::{BrowserGate, Store, StoreError};

const INVALID: &str = "schema.invalid";

/// `passkey_request` of `HostToProvider`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(rename = "type")]
    _type: String,
    ceremony: Ceremony,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ceremony {
    operation_id: String,
    identity: String,
    lease_id: String,
    epoch: u64,
    browser_run: String,
    browser_request: u64,
    challenge: String,
    rp_id: String,
    origin: String,
    account: String,
    credential: String,
    #[serde(rename = "verification_required")]
    _verification_required: bool,
}

impl Ceremony {
    fn valid(&self) -> bool {
        let alnum = |c: u8| lower(c) || digit(c);
        let label = |l: &str| {
            name(l, 63, alnum, |c| alnum(c) || c == b'-') && l.bytes().last().is_some_and(alnum)
        };
        let ids = [
            &self.operation_id,
            &self.lease_id,
            &self.browser_run,
            &self.credential,
        ];
        ids.into_iter().all(|id| valid_id(id))
            && name(&self.identity, 63, alnum, |c| alnum(c) || c == b'-')
            && self.epoch <= MAX_INT
            && self.browser_request <= MAX_INT
            && bytes_between(&self.challenge, 16, 1024)
            && self.rp_id.len() <= 253
            && self.rp_id.split('.').all(label)
            && self.account.chars().count() <= 256
            && self.origin_in_rp()
    }

    /// Whether the origin is one that may use the RP ID: at or below it, and `https` unless it
    /// is on `localhost`.
    fn origin_in_rp(&self) -> bool {
        let Some((scheme, authority)) = self.origin.split_once("://") else {
            return false;
        };
        let host = authority.split(':').next().unwrap_or(authority);
        let below = |parent: &str| {
            host.strip_suffix(parent)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        };
        origin(&self.origin) && below(&self.rp_id) && (scheme == "https" || below("localhost"))
    }
}

/// Reads one `passkey_request`, whose JSON is `shape`, strictly.
fn decode(line: &[u8], shape: &Value) -> Result<Ceremony, &'static str> {
    // Serde would take a struct written as an array.
    if !shape["ceremony"].is_object() {
        return Err(INVALID);
    }
    let read: Request = serde_json::from_slice(line).map_err(|_| INVALID)?;
    read.ceremony
        .valid()
        .then_some(read.ceremony)
        .ok_or(INVALID)
}

/// Asks a person about the request `line` of the relay host `host_kid`, or says why not, as a
/// SEAM tag. Returns the ID of the item that asks, or that has asked already.
///
/// A relay host that lost the channel asks again with the same operation. It gets the same item,
/// whatever became of that: never a second question, and never another ceremony under one ID.
pub(super) fn ask(
    store: &Store,
    host_kid: &str,
    line: &[u8],
    shape: &Value,
    now_ms: i64,
) -> Result<Result<String, &'static str>, StoreError> {
    let asked = match decode(line, shape) {
        Ok(asked) => asked,
        Err(tag) => return Ok(Err(tag)),
    };
    let ceremony = &shape["ceremony"];
    let tx = store.browser_write()?;
    let lease = store.browser_lease(&asked.lease_id)?;
    if refused(store, lease.as_ref(), &asked.identity, false, now_ms)?.is_some() {
        return Ok(Err("auth.scope"));
    }
    let Some(lease) = lease else {
        return Ok(Err("auth.scope"));
    };
    if let Some(gate) = store.passkey_gate_of(host_kid, &asked.operation_id)? {
        return Ok(if shown(&gate).as_ref() != Some(ceremony) {
            Err("meaning.wrong_operation")
        } else if usable(&gate, now_ms) {
            Ok(gate.request_id)
        } else {
            Err("meaning.expired")
        });
    }
    // It ended before latch heard of it, so there is nothing left to approve.
    if store
        .browser_receipt(host_kid, &asked.operation_id)?
        .is_some()
    {
        return Ok(Err("meaning.expired"));
    }
    let id = new_id();
    let gate = BrowserGate {
        request_id: id.clone(),
        decision_id: id.clone(),
        operation_id: asked.operation_id,
        lease_id: asked.lease_id,
        agent: lease.agent,
        identity: asked.identity,
        origin: asked.origin,
        class: PASSKEY.to_owned(),
        epoch: i64::try_from(asked.epoch).unwrap_or(i64::MAX),
        ticket: String::new(),
        evidence: Some(ceremony.to_string()),
        kind: "ask".to_owned(),
        grants_standing: false,
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(GATE_TTL_MS).min(lease.expires_at_ms),
        outcome: None,
        approval_id: None,
        decided_at_ms: None,
    };
    store.insert_browser_gate(&gate)?;
    store.insert_passkey_gate(&id, host_kid, &gate.operation_id)?;
    tx.commit()?;
    Ok(Ok(id))
}

/// The ceremony the person was shown.
fn shown(gate: &BrowserGate) -> Option<Value> {
    serde_json::from_str(gate.evidence.as_deref()?).ok()
}

/// Whether a person can still answer it, or their answer can still be used.
fn usable(gate: &BrowserGate, now_ms: i64) -> bool {
    match gate.outcome.as_deref() {
        None => now_ms < gate.expires_at_ms,
        Some("revoked") => false,
        Some(_) => approval_ends(gate).is_some_and(|ends| now_ms < ends),
    }
}

/// The signed, single-use `passkey_approval` that carries a person's answer to `gate`, and
/// whether they passed Touch ID or a passkey as they gave it. `None` unless one was given.
pub(super) fn approval(key: &ProviderKey, gate: &BrowserGate, verified: bool) -> Option<Value> {
    let outcome = gate
        .outcome
        .as_deref()
        .filter(|o| ["approved", "denied"].contains(o))?;
    let payload = json!({
        "type": "passkey_approval",
        "approval_id": gate.approval_id.as_deref()?,
        "agent": gate.agent,
        "ceremony": shown(gate)?,
        "outcome": outcome,
        "user_verified": verified,
        "issued_at_ms": gate.decided_at_ms?,
        "expires_at_ms": approval_ends(gate)?,
    });
    Some(key.envelope("passkey_approval", &payload))
}

#[cfg(test)]
#[path = "passkey_tests.rs"]
mod tests;
