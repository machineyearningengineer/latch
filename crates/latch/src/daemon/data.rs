//! Answers one data-plane request (`~/.latch/data.sock`), alone or on an agent session.

use std::path::PathBuf;
use std::sync::Arc;

use latch_kernel::brand;

use super::ipc::{
    DataRequest, DataResponse, PendingGateSummary, TopEventRow, TopSnapshot, map_mcp_err,
    task_reply,
};
use super::remote::{pong, refused};
use crate::custody::oauth::now_unix_ms;
use crate::gate::format_gate_id;
use crate::pipe::http_proxy::HttpProxyState;
use crate::pipe::mcp::McpRouter;
use crate::pipe::mcp::session::{Caller, SessionGrant};
use crate::pipe::mcp::tasks::CallOrTask;
use crate::store::Store;

/// What every request on one data connection shares.
pub(super) struct DataCtx {
    pub router: Arc<McpRouter>,
    pub http_state: Arc<HttpProxyState>,
    pub db_path: PathBuf,
    pub http_addr: Option<String>,
    /// The connecting process, for the gate broker.
    pub peer: Option<u32>,
    /// It is for an agent on another machine.
    pub remote: bool,
}

/// The reply to `request`. Calls on a session run under its lease (`session`).
pub(super) async fn answer(
    request: Result<DataRequest, serde_json::Error>,
    ctx: &DataCtx,
    session: Option<&SessionGrant>,
) -> DataResponse {
    let DataCtx {
        router,
        http_state,
        db_path,
        http_addr,
        peer,
        remote,
    } = ctx;
    let peer = *peer;
    if let Ok(request) = &request
        && let Some(refusal) = refused(db_path, request, session.map(|s| s.own), *remote)
    {
        return refusal;
    }
    let http_addr = http_addr.clone();
    if let (
        Ok(
            DataRequest::CallTool { .. }
            | DataRequest::EvalLuau { .. }
            | DataRequest::StartTask { .. }
            | DataRequest::GetTask { .. }
            | DataRequest::CancelTask { .. },
        ),
        Some(pid),
    ) = (&request, peer)
    {
        http_state.gates.note_tool_caller(pid);
    }
    let session_id = session.map(SessionGrant::lease_id);
    match request {
        Ok(DataRequest::Ping) => pong(),
        Ok(DataRequest::ListRoutes) => match router.list_routes().await {
            Ok(routes) => DataResponse::Routes { routes },
            Err(e) => map_mcp_err(e),
        },
        Ok(DataRequest::ListTools { route, refresh }) => {
            if refresh {
                router.refresh_catalog(&route).await;
            }
            match router.list_tools(&route).await {
                Ok(tools) => DataResponse::Tools {
                    tools,
                    unavailable: None,
                },
                Err(e) => map_mcp_err(e),
            }
        }
        Ok(DataRequest::SearchTools { query, route }) => {
            let (tools, unavailable) = router
                .discover(&query, route.as_deref(), None, session_id)
                .await;
            DataResponse::Tools {
                tools,
                unavailable: Some(unavailable),
            }
        }
        Ok(DataRequest::CallTool {
            route,
            tool,
            arguments,
            selection,
            listed_as,
            acp_session,
        }) => match router
            .call_as(
                &route,
                &tool,
                arguments,
                acp_session.as_deref(),
                selection.as_deref(),
                listed_as.as_deref(),
                session,
            )
            .await
        {
            Ok(result) => DataResponse::CallResult { result },
            Err(e) => map_mcp_err(e),
        },
        Ok(DataRequest::StartTask {
            route,
            tool,
            arguments,
            selection,
            listed_as,
            acp_session,
        }) => match router
            .call_selected_task(
                &route,
                &tool,
                arguments,
                acp_session,
                peer,
                selection,
                listed_as.as_deref(),
                session,
            )
            .await
        {
            Ok(CallOrTask::Result(result)) => DataResponse::CallResult { result },
            Ok(CallOrTask::Task(task)) => DataResponse::Task { task },
            Err(e) => map_mcp_err(e),
        },
        Ok(DataRequest::GetTask { task_id }) => task_reply(router.get_task(&task_id)),
        Ok(DataRequest::CancelTask { task_id }) => task_reply(router.cancel_task(&task_id)),
        Ok(DataRequest::EvalLuau {
            script,
            allowed_routes,
            blocked_tools,
            seen,
            acp_session,
        }) => match router
            .eval_luau_as(
                &script,
                allowed_routes,
                blocked_tools,
                Caller {
                    acp_session,
                    session: session.cloned(),
                },
                seen,
            )
            .await
        {
            Ok((value, shown)) => DataResponse::EvalResult { value, shown },
            Err(e) => map_mcp_err(e),
        },
        Ok(DataRequest::Logs { route, limit }) => DataResponse::Logs {
            lines: router.recent_logs(&route, limit).await,
        },
        Ok(DataRequest::Top) => {
            let routes = router.list_routes().await.unwrap_or_default();
            let store = Store::open(db_path).ok();
            let pending_gates = store
                .as_ref()
                .and_then(|s| s.list_pending_gates(now_unix_ms(), 20).ok())
                .unwrap_or_default()
                .into_iter()
                .map(|g| PendingGateSummary {
                    id: format_gate_id(g.id),
                    route: g.route,
                    summary: crate::action_card::ActionCard::decode_storage(&g.display_summary)
                        .headline,
                })
                .collect();
            let recent_events = store
                .as_ref()
                .and_then(|s| s.list_recent_events(20).ok())
                .unwrap_or_default()
                .into_iter()
                .map(|ev| TopEventRow {
                    route: ev.route,
                    decision: ev.decision,
                    status: ev.status,
                    latency_us: ev.latency_us,
                })
                .collect();
            let active_leases = http_state.active_lease_summaries();
            let hourly_spend_micros = http_state.budgets.total_worktree_spend_micros();
            DataResponse::Top {
                snapshot: TopSnapshot {
                    pid: std::process::id(),
                    version: Some(crate::compat::current_version().to_owned()),
                    ipc_protocol: Some(crate::compat::IPC_PROTOCOL_VERSION),
                    active_keepalive: router.active_keepalive_count().await,
                    parked_eval_vms: router.parked_eval_vms(),
                    http_addr,
                    routes,
                    active_leases,
                    hourly_spend_micros,
                    pending_gates,
                    recent_events,
                },
            }
        }
        Ok(DataRequest::ListEvents { route }) => DataResponse::Events {
            result: serde_json::json!({ "events": router.list_events(&route, session_id).await }),
        },
        Ok(DataRequest::PollEvents {
            route,
            event,
            params,
        }) => match session {
            Some(session) => match router.poll_events(&route, &event, &params, session).await {
                Ok(result) => DataResponse::Events { result },
                Err(error) => DataResponse::EventsRefused { error },
            },
            None => events_need_a_session(),
        },
        // A session's connection answers its streams itself (`daemon::session`).
        Ok(DataRequest::StreamEvents { .. }) => events_need_a_session(),
        Err(e) => DataResponse::Error {
            code: "bad_request".to_owned(),
            message: format!(
                "daemon {} could not decode data request ({e}); if CLI and daemon versions differ, run: {} up --restart",
                crate::compat::current_version(),
                brand::APP_NAME
            ),
        },
        Ok(DataRequest::OpenSession(_) | DataRequest::Remote) => DataResponse::Error {
            code: "bad_request".to_owned(),
            message: "this opens a connection, and comes first".to_owned(),
        },
    }
}

fn events_need_a_session() -> DataResponse {
    DataResponse::Error {
        code: "bad_request".to_owned(),
        message: "events are heard only on an agent session".to_owned(),
    }
}
