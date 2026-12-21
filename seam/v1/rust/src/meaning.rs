//! The meaning stage: checks that need the receiver's own state.
//!
//! These are reference checks for the fields the contract binds. Each side
//! keeps its own state (the operation it holds, the epoch, consumed IDs);
//! the checks run in the order written here, so every implementation
//! returns the same tag for the same input.

use crate::types::{
    AdapterEvidence, Approval, Capability, ConsequenceClass, Decision, DispatchAck, ErrorTag,
    Heartbeat, Receipt, Revoke,
};

/// Version and capability negotiation for an `auth` frame against the
/// `hello` that preceded it. Returns the capabilities both sides use.
///
/// The generation must match the relay host's exactly
/// (`meaning.version_mismatch`); there is no fallback. The used set is the
/// intersection of both lists, in the relay host's order, and must not be
/// empty (`meaning.no_common_capability`).
pub fn negotiate(
    host_generation: &str,
    host_capabilities: &[Capability],
    client_generation: &str,
    client_capabilities: &[Capability],
) -> Result<Vec<Capability>, ErrorTag> {
    if host_generation != client_generation {
        return Err(ErrorTag::MeaningVersionMismatch);
    }
    let common: Vec<Capability> = host_capabilities
        .iter()
        .filter(|c| client_capabilities.contains(c))
        .cloned()
        .collect();
    if common.is_empty() {
        return Err(ErrorTag::MeaningNoCommonCapability);
    }
    Ok(common)
}

/// [`negotiate`] for a connection that needs one capability: the provider
/// channel needs `seam.provider` and pairing needs `seam.pairing`. Without
/// it in common the result is `meaning.no_common_capability`.
pub fn negotiate_for(
    required: &str,
    host_generation: &str,
    host_capabilities: &[Capability],
    client_generation: &str,
    client_capabilities: &[Capability],
) -> Result<Vec<Capability>, ErrorTag> {
    let common = negotiate(
        host_generation,
        host_capabilities,
        client_generation,
        client_capabilities,
    )?;
    if !common.iter().any(|c| c.as_str() == required) {
        return Err(ErrorTag::MeaningNoCommonCapability);
    }
    Ok(common)
}

/// The operation the relay host holds when a decision or approval arrives.
#[derive(Clone, Debug)]
pub struct Held<'a> {
    /// The operation's ID.
    pub operation_id: &'a str,
    /// Its origin.
    pub origin: &'a str,
    /// Its consequence class.
    pub class: ConsequenceClass,
    /// The current epoch.
    pub epoch: u64,
    /// The driver's current ticket, for operations that carry one.
    pub ticket: Option<&'a str>,
    /// The gate request the operation waits on, if any.
    pub request_id: Option<&'a str>,
    /// The decision that opened that gate, if any.
    pub decision_id: Option<&'a str>,
    /// Adapter evidence read immediately before dispatch, if any.
    pub evidence: Option<&'a AdapterEvidence>,
}

/// The receiver's clock and its record of single-use IDs.
#[derive(Clone, Debug)]
pub struct Clock<'a> {
    /// Unix milliseconds.
    pub now_ms: u64,
    /// Decision and approval IDs already used.
    pub consumed: &'a [&'a str],
}

/// Checks a verified decision against the held operation. Order: expired,
/// wrong operation (ID, origin, class), stale epoch, stale ticket, replay.
pub fn check_decision(d: &Decision, held: &Held<'_>, clock: &Clock<'_>) -> Result<(), ErrorTag> {
    if clock.now_ms >= *d.expires_at_ms {
        return Err(ErrorTag::MeaningExpired);
    }
    if *d.operation_id != held.operation_id || *d.origin != held.origin || d.class != held.class {
        return Err(ErrorTag::MeaningWrongOperation);
    }
    if *d.epoch != held.epoch {
        return Err(ErrorTag::MeaningStaleEpoch);
    }
    if d.ticket.as_ref().map(|t| t.as_str()) != held.ticket {
        return Err(ErrorTag::MeaningStaleTicket);
    }
    if clock.consumed.contains(&d.decision_id.as_str()) {
        return Err(ErrorTag::MeaningReplay);
    }
    Ok(())
}

/// Checks a verified approval against the held operation. Order: expired,
/// wrong operation (ID, origin, request, decision, adapter evidence), stale
/// epoch, stale ticket, replay.
pub fn check_approval(a: &Approval, held: &Held<'_>, clock: &Clock<'_>) -> Result<(), ErrorTag> {
    if clock.now_ms >= *a.expires_at_ms {
        return Err(ErrorTag::MeaningExpired);
    }
    if *a.operation_id != held.operation_id
        || *a.origin != held.origin
        || Some(a.request_id.as_str()) != held.request_id
        || Some(a.decision_id.as_str()) != held.decision_id
        || a.evidence.as_ref() != held.evidence
    {
        return Err(ErrorTag::MeaningWrongOperation);
    }
    if *a.epoch != held.epoch {
        return Err(ErrorTag::MeaningStaleEpoch);
    }
    if Some(a.ticket.as_str()) != held.ticket {
        return Err(ErrorTag::MeaningStaleTicket);
    }
    if clock.consumed.contains(&a.approval_id.as_str()) {
        return Err(ErrorTag::MeaningReplay);
    }
    Ok(())
}

/// The dispatch intent the relay host sent and is waiting on.
#[derive(Clone, Debug)]
pub struct Intent<'a> {
    /// The operation's ID.
    pub operation_id: &'a str,
    /// The epoch the intent carried.
    pub epoch: u64,
    /// The adapter evidence the intent carried.
    pub evidence: &'a AdapterEvidence,
}

/// The relay host's check of a verified `dispatch_ack` against the intent
/// it sent. Order: expired, wrong operation (ID, evidence), stale epoch.
/// Only an ack that passes and says `reserved` lets the operation dispatch.
pub fn check_dispatch_ack(
    ack: &DispatchAck,
    intent: &Intent<'_>,
    now_ms: u64,
) -> Result<(), ErrorTag> {
    if now_ms >= *ack.expires_at_ms {
        return Err(ErrorTag::MeaningExpired);
    }
    if *ack.operation_id != intent.operation_id || ack.evidence != *intent.evidence {
        return Err(ErrorTag::MeaningWrongOperation);
    }
    if *ack.epoch != intent.epoch {
        return Err(ErrorTag::MeaningStaleEpoch);
    }
    Ok(())
}

/// The relay host's state for one provider channel.
#[derive(Clone, Debug)]
pub struct Channel<'a> {
    /// The channel ID from `welcome`.
    pub channel_id: &'a str,
    /// The last heartbeat sequence number accepted on this channel, 0 before
    /// the first.
    pub heartbeat_seq: u64,
    /// The last revocation log entry applied.
    pub revocation_seq: u64,
}

/// The relay host's check of a verified heartbeat. Order: wrong channel,
/// a sequence number not above the last (`meaning.stale_sequence`), a
/// revocation log entry the relay host has not applied
/// (`meaning.sequence_gap`: it asks for the missing entries with
/// `revocation_sync`), and a revocation log behind the one already applied
/// (`meaning.stale_sequence`). A rejected heartbeat does not count as
/// liveness.
pub fn check_heartbeat(hb: &Heartbeat, channel: &Channel<'_>) -> Result<(), ErrorTag> {
    if *hb.channel_id != channel.channel_id {
        return Err(ErrorTag::MeaningWrongChannel);
    }
    if *hb.seq <= channel.heartbeat_seq {
        return Err(ErrorTag::MeaningStaleSequence);
    }
    if *hb.revocation_seq > channel.revocation_seq {
        return Err(ErrorTag::MeaningSequenceGap);
    }
    if *hb.revocation_seq < channel.revocation_seq {
        return Err(ErrorTag::MeaningStaleSequence);
    }
    Ok(())
}

/// The relay host's check of a verified revoke against the last entry it
/// applied: entries apply one at a time, in order. An entry already
/// applied is `meaning.stale_sequence`; a skipped one is
/// `meaning.sequence_gap`.
pub fn check_revoke(revoke: &Revoke, last_seq: u64) -> Result<(), ErrorTag> {
    if *revoke.seq <= last_seq {
        return Err(ErrorTag::MeaningStaleSequence);
    }
    if *revoke.seq != last_seq + 1 {
        return Err(ErrorTag::MeaningSequenceGap);
    }
    Ok(())
}

/// The relay host's check of a `revocations` answer: each verified entry in
/// order, as [`check_revoke`], then `latest_seq` against the last entry
/// applied (above it is `meaning.sequence_gap`, below it
/// `meaning.stale_sequence`). Returns the new last sequence number.
pub fn check_revocations(
    revokes: &[Revoke],
    latest_seq: u64,
    last_seq: u64,
) -> Result<u64, ErrorTag> {
    let mut last = last_seq;
    for revoke in revokes {
        check_revoke(revoke, last)?;
        last = *revoke.seq;
    }
    if latest_seq > last {
        return Err(ErrorTag::MeaningSequenceGap);
    }
    if latest_seq < last {
        return Err(ErrorTag::MeaningStaleSequence);
    }
    Ok(last)
}

/// What the provider remembers about the approvals it issued: each
/// approval ID and the operation it was issued for.
#[derive(Clone, Debug)]
pub struct Ledger<'a> {
    /// `(approval_id, operation_id)` for every approval issued.
    pub approvals: &'a [(&'a str, &'a str)],
}

/// The provider's check of a receipt. A receipt that names an approval
/// must name the operation that approval was issued for; an approval the
/// provider never issued, or issued for another operation, is
/// `meaning.approval_consumed`, and the provider settles nothing on it.
/// A repeated receipt for the same operation passes: the provider
/// de-duplicates by operation ID.
pub fn check_receipt(receipt: &Receipt, ledger: &Ledger<'_>) -> Result<(), ErrorTag> {
    if let Some(approval_id) = &receipt.approval_id {
        let bound = ledger
            .approvals
            .iter()
            .find(|(id, _)| *id == approval_id.as_str())
            .map(|(_, op)| *op);
        if bound != Some(receipt.operation_id.as_str()) {
            return Err(ErrorTag::MeaningApprovalConsumed);
        }
    }
    Ok(())
}

/// The relay host's check of a `receipt_ack`: it must name an operation
/// and receipt sequence number still being resent
/// (`meaning.unknown_operation`).
pub fn check_receipt_ack(
    operation_id: &str,
    seq: u64,
    pending: &[(&str, u64)],
) -> Result<(), ErrorTag> {
    if !pending.contains(&(operation_id, seq)) {
        return Err(ErrorTag::MeaningUnknownOperation);
    }
    Ok(())
}
