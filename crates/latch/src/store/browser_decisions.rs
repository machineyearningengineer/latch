//! What latch answered relay hosts (SEAM C3): every decision, and the gates people answered.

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
    pub at_ms: i64,
}

impl Store {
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
                d.at_ms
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
