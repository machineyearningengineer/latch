//! Durable MCP Tasks: a gated `tools/call` the daemon finishes after the operator decides.

use rusqlite::{OptionalExtension, params};

use crate::store::{Store, StoreError, decode_uuid, queries, schema};

/// One `mcp_tasks` row. `status` holds the wire name (`working`, `completed`, ...).
/// `legacy` marks a working task stored by a daemon that did not claim before it dispatched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRow {
    pub id: [u8; 16],
    pub route: String,
    pub tool: String,
    pub arguments: String,
    pub acp_session: Option<String>,
    pub lease_expires_at_ms: i64,
    pub status: String,
    /// The unknown result a claimed task reports if the daemon stops; result JSON when
    /// `completed`, JSON-RPC error JSON when `failed`. Empty while the task is unclaimed.
    pub outcome: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    /// The agent that started the task. It may not approve the task's gate.
    pub agent_pid: Option<u32>,
    pub legacy: bool,
    /// The tool selection digest the task was started under, rechecked when it dispatches.
    pub selection: Option<String>,
}

fn map_task_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<TaskRow, StoreError>> {
    let id: Vec<u8> = row.get(0)?;
    let stored: String = row.get(6)?;
    let legacy = stored == "working";
    let status = if stored == "open" {
        "working".to_owned()
    } else {
        stored
    };
    let task = TaskRow {
        id: [0; 16],
        route: row.get(1)?,
        tool: row.get(2)?,
        arguments: row.get(3)?,
        acp_session: row.get(4)?,
        lease_expires_at_ms: row.get(5)?,
        status,
        outcome: row.get(7)?,
        created_at_ms: row.get(8)?,
        updated_at_ms: row.get(9)?,
        agent_pid: row.get(10)?,
        legacy,
        selection: row.get(11)?,
    };
    Ok(decode_uuid(&id, "mcp_tasks.id").map(|id| TaskRow { id, ..task }))
}

impl Store {
    /// Stores a new working task. Its stored status hides it from a daemon that does not claim.
    pub(crate) fn insert_task(&self, task: &TaskRow) -> Result<(), StoreError> {
        self.conn.execute(
            queries::INSERT_TASK,
            params![
                task.id.as_slice(),
                task.route,
                task.tool,
                task.arguments,
                task.acp_session,
                task.lease_expires_at_ms,
                task.created_at_ms,
                task.agent_pid,
                task.selection,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn get_task(&self, id: [u8; 16]) -> Result<Option<TaskRow>, StoreError> {
        self.conn
            .query_row(queries::SELECT_TASK, params![id.as_slice()], map_task_row)
            .optional()?
            .transpose()
    }

    pub(crate) fn list_working_tasks(&self) -> Result<Vec<TaskRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_WORKING_TASKS)?;
        let rows = stmt.query_map([], map_task_row)?;
        rows.map(|r| r?).collect()
    }

    /// Settles a working task; returns false if it was already settled or cancelled.
    pub(crate) fn finish_task(
        &self,
        id: [u8; 16],
        status: &str,
        outcome: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let n = self.conn.execute(
            queries::FINISH_TASK,
            params![id.as_slice(), status, outcome, now_ms],
        )?;
        Ok(n == 1)
    }

    pub(crate) fn delete_tasks_before(&self, cutoff_ms: i64) -> Result<(), StoreError> {
        self.conn
            .execute(queries::DELETE_TASKS_BEFORE, params![cutoff_ms])?;
        Ok(())
    }

    /// Whether a gate of this lease still waits for the operator.
    pub(crate) fn lease_has_pending_gate(
        &self,
        lease: [u8; 16],
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let n: i64 = self.conn.query_row(
            queries::COUNT_PENDING_LEASE_GATES,
            params![lease.as_slice(), now_ms],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Settles a working task with `status` and `outcome` and ends any gate of it still
    /// pending, in one transaction, so no later approval can run it.
    pub(crate) fn settle_task_closing_gates(
        &self,
        id: [u8; 16],
        status: &str,
        outcome: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(queries::EXPIRE_LEASE_GATES, params![id.as_slice(), now_ms])?;
        tx.execute(
            queries::FINISH_TASK,
            params![id.as_slice(), status, outcome, now_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Cancels a working task whose gate is still pending, and ends that gate, in one
    /// transaction. Returns false once the operator has decided: the decision stands.
    pub(crate) fn cancel_task(&self, id: [u8; 16], now_ms: i64) -> Result<bool, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let expired = tx.execute(queries::EXPIRE_LEASE_GATES, params![id.as_slice(), now_ms])?;
        let cancelled =
            expired > 0 && tx.execute(queries::CANCEL_TASK, params![id.as_slice(), now_ms])? == 1;
        if cancelled {
            tx.commit()?;
        }
        Ok(cancelled)
    }

    /// Cancels every task on `route` that still waits for the operator, and ends its gate. Returns
    /// how many.
    pub(crate) fn cancel_route_tasks(&self, route: &str, now_ms: i64) -> Result<usize, StoreError> {
        // No daemon may have started on this store yet.
        schema::add_tasks_table(&self.conn)?;
        let mut cancelled = 0;
        for task in self.list_working_tasks()? {
            if task.route == route && self.cancel_task(task.id, now_ms)? {
                cancelled += 1;
            }
        }
        Ok(cancelled)
    }

    /// Claims a working task for its one dispatch and ends any gate of it still pending, in one
    /// transaction. `unknown_outcome` is what the task reports if the daemon stops before the
    /// reply. Returns false if the task was settled, cancelled or already claimed.
    pub(crate) fn claim_task(
        &self,
        id: [u8; 16],
        unknown_outcome: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        // Durable before the call leaves: a power loss after the upstream acts must not bring
        // back an unclaimed task next to its approved gate.
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = self.conn.unchecked_transaction()?;
        let claimed =
            tx.execute(queries::CLAIM_TASK, params![id.as_slice(), unknown_outcome])? == 1;
        if claimed {
            tx.execute(queries::EXPIRE_LEASE_GATES, params![id.as_slice(), now_ms])?;
            tx.commit()?;
        }
        Ok(claimed)
    }

    /// Whether the lease has an audit event with `decision`.
    pub(crate) fn has_lease_event(
        &self,
        lease_id: [u8; 16],
        decision: i64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row(
                queries::HAS_LEASE_EVENT,
                params![lease_id.as_slice(), decision],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }
}
