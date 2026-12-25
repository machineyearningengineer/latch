//! What latch answered relay hosts (SEAM C3): every decision, and the gates people answered.
//! And what they reported back: how each operation ended.

use rusqlite::{OptionalExtension, params};

use super::browser::{BrowserGate, gate_row};
use super::queries_browser as q;
use super::{Store, StoreError};

/// One entry of the decision log. It holds no URL, field name or page text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserDecision {
    pub decision_id: String,
    /// The relay host that asked, by its key ID.
    pub host_kid: String,
    pub operation_id: String,
    /// The lease the relay host named, whether or not latch issued it.
    pub lease_id: Option<String>,
    /// The agent latch issued that lease to.
    pub agent: Option<String>,
    pub identity: String,
    /// The page did it by itself.
    pub page: bool,
    pub op: String,
    pub class: String,
    pub origin: String,
    /// `allow`, `gate` or `deny`, or `reported` for what the relay host could not stop.
    pub verdict: String,
    /// The kind of gate, or why it was denied.
    pub detail: Option<String>,
    /// The gate it opened.
    pub request_id: Option<String>,
    /// The caller's ACP session tag, as the relay host reported it.
    pub acp_session: Option<String>,
    pub at_ms: i64,
}

/// How one operation of a relay host ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserReceipt {
    pub host_kid: String,
    pub operation_id: String,
    /// The relay host's own number for it.
    pub seq: i64,
    pub epoch: i64,
    /// `done`, `refused` or `unknown`.
    pub outcome: String,
    /// Why it was refused.
    pub reason: Option<String>,
    /// The approval the relay host used for it.
    pub approval_id: Option<String>,
    /// The caller's ACP session tag, as the relay host reported it.
    pub acp_session: Option<String>,
    /// When it ended, by the relay host's clock.
    pub at_ms: i64,
    pub received_at_ms: i64,
}

impl Store {
    /// Records a receipt. The first for an operation stays: a later one is a copy.
    pub(crate) fn record_browser_receipt(&self, r: &BrowserReceipt) -> Result<(), StoreError> {
        let row = params![
            r.host_kid,
            r.operation_id,
            r.seq,
            r.epoch,
            r.outcome,
            r.reason,
            r.approval_id,
            r.at_ms,
            r.received_at_ms,
            r.acp_session
        ];
        self.conn.execute(q::INSERT_BROWSER_RECEIPT, row)?;
        Ok(())
    }

    pub fn browser_receipt(
        &self,
        host_kid: &str,
        operation_id: &str,
    ) -> Result<Option<BrowserReceipt>, StoreError> {
        let key = params![host_kid, operation_id];
        Ok(self
            .conn
            .query_row(q::SELECT_BROWSER_RECEIPT, key, |r| {
                Ok(BrowserReceipt {
                    host_kid: r.get(0)?,
                    operation_id: r.get(1)?,
                    seq: r.get(2)?,
                    epoch: r.get(3)?,
                    outcome: r.get(4)?,
                    reason: r.get(5)?,
                    approval_id: r.get(6)?,
                    at_ms: r.get(7)?,
                    received_at_ms: r.get(8)?,
                    acp_session: r.get(9)?,
                })
            })
            .optional()?)
    }

    /// Whether latch issued `approval_id` for this operation of this relay host.
    pub(crate) fn approval_issued(
        &self,
        host_kid: &str,
        operation_id: &str,
        approval_id: &str,
    ) -> Result<bool, StoreError> {
        let key = params![host_kid, operation_id, approval_id];
        for sql in [q::SELECT_ISSUED_APPROVAL, q::SELECT_ISSUED_PASSKEY_APPROVAL] {
            if self.conn.prepare_cached(sql)?.exists(key)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Ties a gate just recorded to the passkey sign-in of `host_kid` it asks about.
    pub(crate) fn insert_passkey_gate(
        &self,
        request_id: &str,
        host_kid: &str,
        operation_id: &str,
    ) -> Result<(), StoreError> {
        let row = params![request_id, host_kid, operation_id];
        self.conn.execute(q::INSERT_PASSKEY_GATE, row)?;
        Ok(())
    }

    /// The gate this relay host's passkey sign-in opened, settled or not.
    pub(crate) fn passkey_gate_of(
        &self,
        host_kid: &str,
        operation_id: &str,
    ) -> Result<Option<BrowserGate>, StoreError> {
        let key = params![host_kid, operation_id];
        let mut stmt = self.conn.prepare_cached(q::SELECT_PASSKEY_GATE)?;
        Ok(stmt.query_row(key, gate_row).optional()?)
    }

    /// This relay host's unexpired passkey sign-ins that a person has answered and that have not
    /// ended, except those of a lease revoked since. Each with whether the person was verified.
    pub(crate) fn answered_passkeys(
        &self,
        host_kid: &str,
        now_ms: i64,
    ) -> Result<Vec<(BrowserGate, bool)>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_ANSWERED_PASSKEYS)?;
        let rows = stmt.query_map(params![host_kid, now_ms], |r| {
            Ok((gate_row(r)?, r.get(18)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub(crate) fn log_browser_decision(&self, d: &BrowserDecision) -> Result<(), StoreError> {
        self.conn.execute(
            q::INSERT_BROWSER_DECISION,
            params![
                d.decision_id,
                d.host_kid,
                d.operation_id,
                d.lease_id,
                d.agent,
                d.identity,
                d.page,
                d.op,
                d.class,
                d.origin,
                d.verdict,
                d.detail,
                d.request_id,
                d.at_ms,
                d.acp_session
            ],
        )?;
        Ok(())
    }

    pub fn browser_decision(&self, id: &str) -> Result<Option<BrowserDecision>, StoreError> {
        Ok(self
            .conn
            .query_row(q::SELECT_BROWSER_DECISION, params![id], |r| {
                Ok(BrowserDecision {
                    decision_id: r.get(0)?,
                    host_kid: r.get(1)?,
                    operation_id: r.get(2)?,
                    lease_id: r.get(3)?,
                    agent: r.get(4)?,
                    identity: r.get(5)?,
                    page: r.get(6)?,
                    op: r.get(7)?,
                    class: r.get(8)?,
                    origin: r.get(9)?,
                    verdict: r.get(10)?,
                    detail: r.get(11)?,
                    request_id: r.get(12)?,
                    at_ms: r.get(13)?,
                    acp_session: r.get(14)?,
                })
            })
            .optional()?)
    }

    /// The newest gate this relay host's operation opened, settled or not.
    pub(crate) fn browser_gate_of(
        &self,
        host_kid: &str,
        operation_id: &str,
    ) -> Result<Option<BrowserGate>, StoreError> {
        let key = params![host_kid, operation_id];
        Ok(self
            .conn
            .query_row(q::SELECT_OPERATION_GATE, key, gate_row)
            .optional()?)
    }

    /// This relay host's unexpired gates that a person has answered, except those of a lease
    /// revoked since.
    pub(crate) fn answered_browser_gates(
        &self,
        host_kid: &str,
        now_ms: i64,
    ) -> Result<Vec<BrowserGate>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_ANSWERED_GATES)?;
        let rows = stmt.query_map(params![host_kid, now_ms], gate_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Ends a gate that still waits, because its operation is asked about anew.
    pub(crate) fn drop_browser_gate(
        &self,
        request_id: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let row = params![request_id, now_ms];
        self.conn.execute(q::DROP_BROWSER_GATE, row)?;
        Ok(())
    }
}
