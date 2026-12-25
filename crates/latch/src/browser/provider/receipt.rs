//! Receipts (SEAM, Action lifecycle): how each operation ended. A relay host sends one again
//! until latch says it has it, so latch records the first and acknowledges every copy.

use serde::Deserialize;
use serde_json::{Value, json};

use super::describe::valid_id;
use super::shape::{MAX_INT, list, present};
use crate::store::{BrowserReceipt, Store, StoreError};

const INVALID: &str = "schema.invalid";

/// What a receipt is refused for when its approval was not issued for its operation.
const CONSUMED: &str = "meaning.approval_consumed";

/// The most receipts or operations one message names.
const MAX_LIST: usize = 256;

const REASONS: [&str; 11] = [
    "denied",
    "hidden",
    "approval_denied",
    "approval_expired",
    "revalidation_failed",
    "revoked",
    "epoch_changed",
    "takeover",
    "cap_exceeded",
    "provider_unreachable",
    "dispatch_not_acked",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sent {
    #[serde(rename = "type")]
    _type: String,
    receipt: Receipt,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    operation_id: String,
    epoch: u64,
    seq: u64,
    outcome: Outcome,
    #[serde(default, deserialize_with = "present")]
    approval_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    evidence: Option<super::describe::Evidence>,
    at_ms: u64,
    #[serde(default, deserialize_with = "present")]
    caller: Option<super::describe::Caller>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    r#type: String,
    #[serde(default, deserialize_with = "present")]
    reason: Option<String>,
}

/// `receipt_answer` of `HostToProvider`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    #[serde(rename = "type")]
    _type: String,
    query_id: String,
    receipts: Vec<Receipt>,
    pending: Vec<String>,
    missing: Vec<String>,
}

impl Receipt {
    fn valid(&self) -> bool {
        let reason = self.outcome.reason.as_deref();
        let outcome = match &*self.outcome.r#type {
            "done" | "unknown" => reason.is_none(),
            "refused" => reason.is_some_and(|r| REASONS.contains(&r)),
            _ => false,
        };
        outcome
            && valid_id(&self.operation_id)
            && self.approval_id.as_deref().is_none_or(valid_id)
            && [self.epoch, self.seq, self.at_ms]
                .iter()
                .all(|n| *n <= MAX_INT)
            && self
                .evidence
                .as_ref()
                .is_none_or(super::describe::Evidence::valid)
            && self
                .caller
                .as_ref()
                .is_none_or(super::describe::Caller::valid)
    }
}

/// Serde would take a struct written as an array.
fn objects(receipt: &Value) -> bool {
    let nested = ["outcome", "evidence", "caller"];
    receipt.is_object() && !nested.iter().any(|k| receipt[*k].is_array())
}

/// Reads one `receipt`, whose JSON is `shape`, strictly. It may name a caller only if `callers`,
/// which both sides agreed. The error is a SEAM tag.
fn decode(line: &[u8], shape: &Value, callers: bool) -> Result<Receipt, &'static str> {
    if !objects(&shape["receipt"]) {
        return Err(INVALID);
    }
    let sent: Sent = serde_json::from_slice(line).map_err(|_| INVALID)?;
    let receipt = sent.receipt;
    if !receipt.valid() {
        return Err(INVALID);
    }
    // latch does not offer `seam.money`.
    if receipt.evidence.is_some() || (receipt.caller.is_some() && !callers) {
        return Err("meaning.no_common_capability");
    }
    Ok(receipt)
}

/// Refuses a `receipt_answer`: latch acknowledges no dispatch intent, so it holds nothing to ask
/// about and has asked nothing.
pub(super) fn unasked(line: &[u8], shape: &Value) -> &'static str {
    let read = || {
        let receipts = shape["receipts"].as_array()?;
        let answer: Answer = serde_json::from_slice(line).ok()?;
        let ids = [&answer.pending, &answer.missing];
        (receipts.len() <= MAX_LIST
            && receipts.iter().all(objects)
            && answer.receipts.iter().all(Receipt::valid)
            && valid_id(&answer.query_id)
            && ids.iter().all(|ids| list(ids, 0, MAX_LIST, valid_id)))
        .then_some(())
    };
    if read().is_some() {
        "meaning.unknown_operation"
    } else {
        INVALID
    }
}

/// Records what the relay host `host_kid` reports, once for each operation, and answers it: the
/// acknowledgement, or a SEAM tag.
pub(super) fn take(
    store: &Store,
    host_kid: &str,
    line: &[u8],
    shape: &Value,
    callers: bool,
    now_ms: i64,
) -> Result<Result<Value, &'static str>, StoreError> {
    let receipt = match decode(line, shape, callers) {
        Ok(receipt) => receipt,
        Err(tag) => return Ok(Err(tag)),
    };
    let tx = store.browser_write()?;
    // A key removed since the last look records nothing more. The next look ends the channel.
    if store.relay_host(host_kid)?.is_none() {
        return Ok(Err("auth.unknown_key"));
    }
    if let Some(approval_id) = &receipt.approval_id
        && !store.approval_issued(host_kid, &receipt.operation_id, approval_id)?
    {
        eprintln!(
            "latch: relay host {host_kid} reported operation {} under an approval that was not for it",
            receipt.operation_id
        );
        return Ok(Err(CONSUMED));
    }
    let number = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let ack = json!({"type": "receipt_ack", "operation_id": receipt.operation_id,
        "seq": receipt.seq});
    let operation = &receipt.operation_id;
    store.record_browser_receipt(&BrowserReceipt {
        host_kid: host_kid.to_owned(),
        operation_id: operation.clone(),
        seq: number(receipt.seq),
        epoch: number(receipt.epoch),
        outcome: receipt.outcome.r#type,
        reason: receipt.outcome.reason,
        approval_id: receipt.approval_id,
        acp_session: receipt.caller.and_then(|c| c.session),
        at_ms: number(receipt.at_ms),
        received_at_ms: now_ms,
    })?;
    // Nothing is left to approve once the sign-in it asked about has ended.
    if let Some(gate) = store.passkey_gate_of(host_kid, operation)? {
        store.drop_browser_gate(&gate.request_id, now_ms)?;
    }
    tx.commit()?;
    Ok(Ok(ack))
}

#[cfg(test)]
#[path = "receipt_tests.rs"]
mod tests;
