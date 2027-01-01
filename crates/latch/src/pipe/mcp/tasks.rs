//! Durable MCP Tasks (`io.modelcontextprotocol/tasks`, protocol `2026-07-28`).
//!
//! The daemon turns a gated `tools/call` into a task: it opens the gate, records the task and
//! starts one waiter that finishes the call after the operator decides. Polls only read the row,
//! so the upstream call runs at most once. A client never answers or settles a task.

use std::sync::Arc;

use serde_json::{Value, json};

use super::call::{MCP_LEASE_MS, OnGate, TaskLease};
use super::protocol::McpCallResult;
use super::{McpError, McpRouter};
use crate::custody::oauth::now_unix_ms;
use crate::gate::GateBroker;
use crate::store::Store;
use crate::store::tasks::TaskRow;

/// How long a task's row is kept after it is created.
pub const TASK_TTL_MS: i64 = 86_400_000;
const POLL_INTERVAL_MS: u64 = 1_000;

/// What `tools/call` became: a finished result, or a task (`CreateTaskResult` fields).
#[derive(Debug)]
pub enum CallOrTask {
    Result(McpCallResult),
    Task(Value),
}

impl McpRouter {
    /// Runs an ungated call to completion, or opens its gate and returns the new task.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_selected_task(
        self: &Arc<Self>,
        route: &str,
        tool: &str,
        arguments: Value,
        acp_session: Option<String>,
        caller: Option<u32>,
        selection: Option<String>,
        listed_as: Option<&str>,
        session: Option<&super::session::SessionGrant>,
    ) -> Result<CallOrTask, McpError> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| McpError::Config(format!("task id: {e}")))?;
        let now = now_unix_ms();
        let lease = TaskLease {
            id,
            expires_at_ms: u64::try_from(now).unwrap_or(0) + MCP_LEASE_MS,
        };
        let revokes = super::http::route_revokes(route);
        let open = OnGate::Open(lease);
        let gated = self
            .call_gated(
                route,
                tool,
                arguments.clone(),
                acp_session.as_deref(),
                selection.as_deref(),
                listed_as,
                session,
                open,
            )
            .await?;
        if let Some(result) = gated {
            return Ok(CallOrTask::Result(result));
        }
        let agent_pid = caller.and_then(GateBroker::agent_of);
        if let Some(pid) = agent_pid {
            self.gates.note_task_agent(pid);
        }
        let task = TaskRow {
            id,
            route: route.to_owned(),
            tool: tool.to_owned(),
            arguments: arguments.to_string(),
            acp_session,
            lease_expires_at_ms: i64::try_from(lease.expires_at_ms).unwrap_or(i64::MAX),
            status: "working".to_owned(),
            outcome: None,
            created_at_ms: now,
            updated_at_ms: now,
            agent_pid,
            legacy: false,
            selection,
        };
        let store = Store::open(&self.paths.db_file)?;
        store.delete_tasks_before(now - TASK_TTL_MS)?;
        store.insert_task(&task)?;
        if super::http::route_revokes(route) != revokes {
            // The revoke may have come before there was a task to cancel.
            let error = McpError::RouteRevoked;
            store.settle_task_closing_gates(id, "failed", &rpc_error(&error.to_string()), now)?;
            self.gates.notify_update();
            return Err(error);
        }
        self.spawn_task(task.clone(), session.cloned());
        Ok(CallOrTask::Task(task_json(&task)))
    }

    /// Restarts the waiter of each working task whose gate still waits for the operator.
    /// A claimed task (its call may have run) reports an unknown outcome. A task an older daemon
    /// created reports an unknown outcome too: that daemon did not claim before it dispatched.
    /// A task whose gate was approved before this daemon started fails: no daemon may have
    /// checked who approved it (an older daemon after a downgrade does not stop a task's agent
    /// approving its own gate). Any other fails. A task never runs twice. Each unknown outcome
    /// is audited before the task settles, so a second interruption or a failed audit cannot
    /// lose it, and retention deletes only settled tasks, however long the daemon was stopped.
    pub fn resume_tasks(self: &Arc<Self>) -> Result<(), McpError> {
        let store = Store::open(&self.paths.db_file)?;
        let now = now_unix_ms();
        store.delete_tasks_before(now - TASK_TTL_MS)?;
        for task in store.list_working_tasks()? {
            // First: an older daemon's `working` row may hold anything in `outcome` (one kept
            // its tool selection there), never a result to report.
            if task.legacy {
                // An older daemon may have sent the call (an ungated allowance, an approval it
                // spent) and left no trace: report it as possibly run, and close its gates.
                self.audit_recovered_unknown(&store, &task)?;
                let unknown = settled_unknown("an older daemon may have run the call");
                store.settle_task_closing_gates(task.id, "completed", &unknown, now)?;
                self.gates.notify_update();
            } else if let Some(unknown) = &task.outcome {
                self.audit_recovered_unknown(&store, &task)?;
                store.finish_task(task.id, "completed", Some(unknown), now)?;
            } else if store.lease_has_pending_gate(task.id, now)? {
                if let Some(pid) = task.agent_pid {
                    self.gates.note_task_agent(pid);
                }
                self.spawn_task(task, None);
            } else {
                let error = rpc_error("interrupted when the daemon stopped; start the call again");
                store.settle_task_closing_gates(task.id, "failed", &error, now)?;
                self.gates.notify_update();
            }
        }
        Ok(())
    }

    /// Audits a recovered task that may have run as an unknown outcome, unless the stopped
    /// daemon audited its dispatch first.
    /// An error leaves the task unsettled, so the next start audits it again.
    fn audit_recovered_unknown(&self, store: &Store, task: &TaskRow) -> Result<(), McpError> {
        if !store.has_lease_event(task.id, latch_kernel::Verdict::Allow as i64)? {
            super::audit_event(
                store,
                self.owner_id,
                task.id,
                &task.route,
                latch_kernel::Verdict::Allow as i64,
                super::call::OUTCOME_UNKNOWN_STATUS,
                std::time::Instant::now(),
            )?;
        }
        Ok(())
    }

    /// The task as `tasks/get` reports it.
    pub fn get_task(&self, task_id: &str) -> Result<Value, McpError> {
        let id = parse_task_id(task_id)?;
        Store::open(&self.paths.db_file)?
            .get_task(id)?
            .filter(|t| t.created_at_ms > now_unix_ms() - TASK_TTL_MS)
            .map(|t| task_json(&t))
            .ok_or_else(|| McpError::UnknownTask(task_id.to_owned()))
    }

    /// Cancels a task still waiting for the operator and ends its gate. After a decision the
    /// task runs on and the cancel changes nothing.
    pub fn cancel_task(&self, task_id: &str) -> Result<Value, McpError> {
        let id = parse_task_id(task_id)?;
        if Store::open(&self.paths.db_file)?.cancel_task(id, now_unix_ms())? {
            self.gates.notify_update();
        }
        self.get_task(task_id)
    }

    /// Claims a task for its one dispatch. False if it was settled, cancelled or already run.
    pub(crate) fn claim_task(&self, id: [u8; 16]) -> Result<bool, McpError> {
        let unknown = settled_unknown("the daemon stopped before the reply");
        let claimed = Store::open(&self.paths.db_file)?.claim_task(id, &unknown, now_unix_ms())?;
        if claimed {
            self.gates.notify_update();
        }
        Ok(claimed)
    }

    /// Runs a gated task's call once approved. A task its session started runs as the session
    /// (its upstream connection, and refused once the session is revoked), holding the session's
    /// upstream connections open while it waits.
    fn spawn_task(self: &Arc<Self>, task: TaskRow, session: Option<super::session::SessionGrant>) {
        let router = Arc::clone(self);
        // Once approved it holds no gate and no request: this alone shows that it runs.
        let running = Arc::clone(&self.tasks);
        tokio::spawn(async move {
            let _running = running;
            let _attached = match &session {
                Some(grant) => Some(router.attach_session(grant.lease_id()).await),
                None => None,
            };
            let lease = TaskLease {
                id: task.id,
                expires_at_ms: u64::try_from(task.lease_expires_at_ms).unwrap_or(0),
            };
            let arguments = serde_json::from_str(&task.arguments).unwrap_or(Value::Null);
            let acp = task.acp_session.as_deref();
            let resume = OnGate::Resume(lease);
            let outcome = router
                .call_gated(
                    &task.route,
                    &task.tool,
                    arguments,
                    acp,
                    task.selection.as_deref(),
                    None,
                    session.as_ref(),
                    resume,
                )
                .await;
            router.settle_spawned(&task, outcome);
        });
    }

    /// Settles a resumed task with its call's outcome. An unknown outcome settles only once
    /// audited: if the audit failed with the call, the claimed task waits for the next start,
    /// which audits it, then settles it.
    fn settle_spawned(&self, task: &TaskRow, outcome: Result<Option<McpCallResult>, McpError>) {
        if let Ok(Some(result)) = &outcome
            && let Ok(value) = serde_json::to_value(result)
            && McpCallResult::is_outcome_unknown(&value)
        {
            let audited = Store::open(&self.paths.db_file)
                .map_err(McpError::from)
                .and_then(|store| self.audit_recovered_unknown(&store, task));
            if let Err(error) = audited {
                tracing::warn!(%error, "MCP task left for the next start to audit");
                return;
            }
        }
        let (status, body) = match outcome {
            Ok(Some(result)) => {
                let mut result = serde_json::to_value(result).unwrap_or_default();
                result["resultType"] = "complete".into();
                ("completed", result.to_string())
            }
            Ok(None) => ("failed", rpc_error("gate left open")),
            Err(e) => ("failed", rpc_error(&e.to_string())),
        };
        // A task that failed before its claim (a changed tool, a denial) closes its gates.
        let finished = Store::open(&self.paths.db_file)
            .and_then(|s| s.settle_task_closing_gates(task.id, status, &body, now_unix_ms()));
        self.gates.notify_update();
        if let Err(error) = finished {
            tracing::warn!(%error, "could not record MCP task outcome");
        }
    }
}

fn parse_task_id(task_id: &str) -> Result<[u8; 16], McpError> {
    uuid::Uuid::parse_str(task_id)
        .map(|u| *u.as_bytes())
        .map_err(|_| McpError::UnknownTask(task_id.to_owned()))
}

/// A completed task's stored result saying the call may have run.
fn settled_unknown(reason: &str) -> String {
    let mut unknown =
        serde_json::to_value(McpCallResult::outcome_unknown(reason)).unwrap_or_default();
    unknown["resultType"] = "complete".into();
    unknown.to_string()
}

fn rpc_error(message: &str) -> String {
    json!({ "code": -32000, "message": message }).to_string()
}

/// A stored task in the wire shape of `Task` plus `result` or `error` once settled.
fn task_json(task: &TaskRow) -> Value {
    let mut out = json!({
        "taskId": uuid::Uuid::from_bytes(task.id).to_string(),
        "status": task.status,
        "createdAt": iso8601(task.created_at_ms),
        "lastUpdatedAt": iso8601(task.updated_at_ms),
        "ttlMs": TASK_TTL_MS,
        "pollIntervalMs": POLL_INTERVAL_MS,
    });
    let outcome = task
        .outcome
        .as_deref()
        .and_then(|o| serde_json::from_str(o).ok());
    match (task.status.as_str(), outcome) {
        ("completed", Some(result)) => out["result"] = result,
        ("failed", Some(error)) => out["error"] = error,
        _ => {}
    }
    out
}

/// Formats Unix milliseconds as an RFC 3339 UTC timestamp.
fn iso8601(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Days to civil date, after Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        sod / 3_600,
        sod % 3_600 / 60,
        sod % 60,
        ms.rem_euclid(1000)
    )
}

#[cfg(test)]
mod tests {
    use super::iso8601;

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso8601(1_797_465_599_999), "2026-12-16T23:59:59.999Z");
    }
}

#[cfg(test)]
mod claim_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::config::StatePaths;
    use crate::custody::crypto::MasterKey;

    /// A task claimed for dispatch never dispatches again, and a restart reports it unknown.
    #[tokio::test]
    async fn claimed_task_runs_once_and_resumes_as_unknown() {
        let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        let paths = StatePaths::from_root(root.clone(), None);
        paths.ensure_dirs().unwrap();
        let router = McpRouter::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
        let now = now_unix_ms();
        let id = *uuid::Uuid::now_v7().as_bytes();
        let task = TaskRow {
            id,
            route: "demo".into(),
            tool: "send".into(),
            arguments: "{}".into(),
            acp_session: None,
            lease_expires_at_ms: now + 60_000,
            status: "working".into(),
            outcome: None,
            created_at_ms: now,
            updated_at_ms: now,
            agent_pid: None,
            legacy: false,
            selection: None,
        };
        Store::open_at_daemon_start(&paths.db_file)
            .unwrap()
            .insert_task(&task)
            .unwrap();

        assert!(router.claim_task(id).unwrap());
        assert!(
            !router.claim_task(id).unwrap(),
            "a second dispatch is refused"
        );
        let task_id = uuid::Uuid::from_bytes(id).to_string();
        assert_eq!(router.get_task(&task_id).unwrap()["status"], "working");

        // A second task was claimed too, and an earlier recovery audited it but stopped
        // before settling it.
        let other = *uuid::Uuid::now_v7().as_bytes();
        let store = Store::open_at_daemon_start(&paths.db_file).unwrap();
        store.insert_task(&TaskRow { id: other, ..task }).unwrap();
        assert!(router.claim_task(other).unwrap());
        router
            .record_audit(
                other,
                "demo",
                latch_kernel::Verdict::Allow as i64,
                crate::pipe::mcp::call::OUTCOME_UNKNOWN_STATUS,
                std::time::Instant::now(),
            )
            .await;

        // The daemon stopped after the dispatch, before the reply.
        router.resume_tasks().unwrap();
        let got = router.get_task(&task_id).unwrap();
        assert_eq!(got["status"], "completed", "{got}");
        assert!(McpCallResult::is_outcome_unknown(&got["result"]), "{got}");
        assert!(!router.claim_task(id).unwrap());
        // Each may have run: one 504 audit each, never two.
        let events = store.list_recent_events(50).unwrap();
        for lease in [id, other] {
            let unknown = events
                .iter()
                .filter(|e| e.lease_id == lease && e.status == 504)
                .count();
            assert_eq!(unknown, 1);
        }

        router.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    /// A claimed task whose audit fails stays claimed for the next start, and retention never
    /// deletes it unaudited, however long the daemon was stopped.
    #[tokio::test]
    async fn an_unaudited_claim_outlives_a_failed_audit_and_retention() {
        let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        let paths = StatePaths::from_root(root.clone(), None);
        paths.ensure_dirs().unwrap();
        let router = McpRouter::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
        let old = now_unix_ms() - 2 * TASK_TTL_MS;
        let id = *uuid::Uuid::now_v7().as_bytes();
        let store = Store::open_at_daemon_start(&paths.db_file).unwrap();
        store
            .insert_task(&TaskRow {
                id,
                route: "demo".into(),
                tool: "send".into(),
                arguments: "{}".into(),
                acp_session: None,
                lease_expires_at_ms: old + 60_000,
                status: "working".into(),
                outcome: None,
                created_at_ms: old,
                updated_at_ms: old,
                agent_pid: None,
                legacy: false,
                selection: None,
            })
            .unwrap();
        assert!(router.claim_task(id).unwrap());

        let db = rusqlite::Connection::open(&paths.db_file).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no_events BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
        assert!(router.resume_tasks().is_err(), "a failed audit is an error");
        let kept = store.get_task(id).unwrap().expect("the task was deleted");
        assert_eq!(kept.status, "working", "the task settled unaudited");

        db.execute_batch("DROP TRIGGER no_events;").unwrap();
        router.resume_tasks().unwrap();
        let settled = store.get_task(id).unwrap().unwrap();
        assert_eq!(settled.status, "completed");
        let unknown = store
            .list_recent_events(50)
            .unwrap()
            .iter()
            .filter(|e| e.lease_id == id && e.status == 504)
            .count();
        assert_eq!(unknown, 1);

        router.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    /// A live call's unknown outcome whose audit failed leaves its task claimed: the next start
    /// audits it once, then settles it.
    #[tokio::test]
    async fn a_live_unknown_outcome_settles_only_once_audited() {
        let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        let paths = StatePaths::from_root(root.clone(), None);
        paths.ensure_dirs().unwrap();
        let router = McpRouter::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
        let now = now_unix_ms();
        let id = *uuid::Uuid::now_v7().as_bytes();
        let task = TaskRow {
            id,
            route: "demo".into(),
            tool: "send".into(),
            arguments: "{}".into(),
            acp_session: None,
            lease_expires_at_ms: now + 60_000,
            status: "working".into(),
            outcome: None,
            created_at_ms: now,
            updated_at_ms: now,
            agent_pid: None,
            legacy: false,
            selection: None,
        };
        let store = Store::open_at_daemon_start(&paths.db_file).unwrap();
        store.insert_task(&task).unwrap();
        assert!(router.claim_task(id).unwrap());

        let db = rusqlite::Connection::open(&paths.db_file).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no_events BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
        let lost = McpCallResult::outcome_unknown("the reply was lost");
        router.settle_spawned(&task, Ok(Some(lost)));
        let kept = store.get_task(id).unwrap().unwrap();
        assert_eq!(kept.status, "working", "settled unaudited");

        db.execute_batch("DROP TRIGGER no_events;").unwrap();
        router.resume_tasks().unwrap();
        assert_eq!(store.get_task(id).unwrap().unwrap().status, "completed");
        let unknown = store
            .list_recent_events(50)
            .unwrap()
            .iter()
            .filter(|e| e.lease_id == id && e.status == 504)
            .count();
        assert_eq!(unknown, 1);

        router.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }
}
