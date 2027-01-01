//! Where a served session's calls run: in this process under a local session lease, or in
//! the daemon over the session's own connection (PLAN L3).

use std::sync::Arc;

use latch_kernel::{RouteScope, ToolId};
use serde_json::Value;

use super::modern;
use crate::config::StatePaths;
use crate::daemon::ipc::{DataRequest, DataResponse, IpcError, OUTCOME_UNKNOWN_CODE, send_data};
use crate::daemon::session_client::{DaemonSession, HeldSession};
use crate::pipe::mcp::definition::Seen;
use crate::pipe::mcp::protocol::McpCallResult;
use crate::pipe::mcp::session::{Attachment, Caller, SessionGrant, SessionKey};
use crate::pipe::mcp::{McpError, McpRouter};

/// Where a route's calls go: home, or this machine for its own routes.
#[derive(Clone, Copy)]
pub(super) struct Side<'a> {
    pub(super) paths: &'a StatePaths,
    /// This process's router, if no daemon runs there.
    pub(super) router: Option<&'a Arc<McpRouter>>,
    pub(super) link: &'a SessionLink,
}

/// A served session's principal: its lease, held here or by the daemon connection.
pub(super) enum SessionLink {
    /// No daemon: this process's router issued the lease to a key generated here, which this
    /// process keeps for the session's life.
    Local {
        grant: SessionGrant,
        _key: SessionKey,
        _attached: Attachment,
    },
    /// The daemon issued the lease to a key generated here, proven on the connection.
    Daemon(DaemonSession),
}

impl SessionLink {
    /// Opens the session for `agent`, limited to `routes` (`scope` as a lease scope).
    pub(super) async fn open(
        paths: &StatePaths,
        local_router: Option<&Arc<McpRouter>>,
        routes: Option<&Vec<String>>,
        scope: &RouteScope,
        agent: Option<String>,
    ) -> Result<Self, String> {
        match local_router {
            Some(router) => {
                let key = SessionKey::generate().map_err(|e| e.to_string())?;
                let grant = router
                    .open_session(key.public(), scope.clone(), agent.as_deref())
                    .map_err(|e| e.to_string())?;
                let _attached = router.attach_session(grant.lease_id()).await;
                Ok(Self::Local {
                    grant,
                    _key: key,
                    _attached,
                })
            }
            None => DaemonSession::open(paths.data_sock.clone(), routes.cloned(), agent)
                .await
                .map(Self::Daemon)
                .map_err(|e| e.to_string()),
        }
    }

    /// A session with a daemon that the first request opens. `own` is for this machine's own routes.
    pub(super) fn later(
        paths: &StatePaths,
        routes: Option<&Vec<String>>,
        agent: Option<String>,
        own: bool,
    ) -> Result<Self, String> {
        DaemonSession::later(paths.data_sock.clone(), routes.cloned(), agent, own).map(Self::Daemon)
    }

    /// Limits a session held here to this machine's own routes.
    pub(super) fn for_own(mut self) -> Self {
        if let Self::Local { grant, .. } = &mut self {
            grant.own = true;
        }
        self
    }

    /// Goes on with the session the last build of this process had.
    pub(super) async fn resume(
        paths: &StatePaths,
        routes: Option<&Vec<String>>,
        agent: Option<String>,
        held: HeldSession,
    ) -> Result<Self, String> {
        DaemonSession::resume(paths.data_sock.clone(), routes.cloned(), agent, held)
            .await
            .map(Self::Daemon)
    }

    /// Whether the session could be handed over now.
    pub(super) async fn may_hand_over(&self) -> Result<(), String> {
        match self {
            Self::Daemon(session) => session.may_hand_over().await,
            Self::Local { .. } => Err("no daemon".to_owned()),
        }
    }

    /// The session for the next build. This process owns its upstream servers when there is no
    /// daemon, so it does not switch.
    pub(super) async fn hand_over(&self) -> Result<Option<HeldSession>, String> {
        match self {
            Self::Daemon(session) => session.hand_over(std::time::Duration::from_secs(2)).await,
            Self::Local { .. } => Err("no daemon".to_owned()),
        }
    }

    /// Lets the daemon read the cancels of requests just dropped before this process exits.
    pub(super) async fn flush(&self) {
        if let Self::Daemon(session) = self {
            session.flush(std::time::Duration::from_secs(2)).await;
        }
    }

    /// Lets go of what the session has open upstream, when this process holds it. Dropping the
    /// link does so on a task the exit may not wait for.
    pub(super) async fn end(&self, router: &McpRouter) {
        if let Self::Local { grant, .. } = self {
            router.detach_session(grant.lease_id()).await;
        }
    }

    /// The session's lease, when this process holds it.
    pub(super) fn grant(&self) -> Option<&SessionGrant> {
        match self {
            Self::Local { grant, .. } => Some(grant),
            Self::Daemon(_) => None,
        }
    }

    pub(super) async fn data(
        &self,
        paths: &StatePaths,
        req: DataRequest,
    ) -> Result<DataResponse, IpcError> {
        match self {
            Self::Daemon(session) => session.request(req).await,
            Self::Local { .. } => send_data(&paths.data_sock, &req).await,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn call_tool(
    Side {
        paths,
        router: local_router,
        link,
    }: Side<'_>,
    target: &ToolId,
    arguments: Value,
    selection: String,
    listed_as: Option<String>,
    acp_session: Option<String>,
    tasks: bool,
) -> Result<Value, String> {
    let route = target.route().as_str();
    let tool = target.tool().as_str();
    if let Some(router) = local_router {
        let result = router
            .call_as(
                route,
                tool,
                arguments,
                acp_session.as_deref(),
                Some(&selection),
                listed_as.as_deref(),
                link.grant(),
            )
            .await
            .map_err(|e| e.to_string())?;
        return serde_json::to_value(result).map_err(|e| e.to_string());
    }
    if tasks {
        let request = DataRequest::StartTask {
            selection: Some(selection.clone()),
            listed_as: listed_as.clone(),
            acp_session: acp_session.clone(),
            route: route.to_owned(),
            tool: tool.to_owned(),
            arguments: arguments.clone(),
        };
        // On the session's connection, so the call is refused once the session is revoked.
        if let Some(result) = modern::task_started(link.data(paths, request).await)? {
            return Ok(result);
        }
    }
    let reply = link
        .data(
            paths,
            DataRequest::CallTool {
                selection: Some(selection),
                listed_as,
                acp_session,
                route: route.to_owned(),
                tool: tool.to_owned(),
                arguments,
            },
        )
        .await;
    let reply = match reply {
        Ok(reply) => reply,
        // The daemon got the call and may have run it. Never send it again.
        Err(e) if e.after_send() => {
            let unknown = McpCallResult::outcome_unknown(&e.to_string());
            return serde_json::to_value(unknown).map_err(|e| e.to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    match reply {
        DataResponse::CallResult { result } => {
            serde_json::to_value(result).map_err(|e| e.to_string())
        }
        DataResponse::Error { message, .. } => Err(message),
        _ => Err("unexpected daemon response".to_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_eval_luau(
    Side {
        paths,
        router: local_router,
        link,
    }: Side<'_>,
    script: &str,
    allowed_slice: Option<&[String]>,
    blocked_tools: &[String],
    acp_session: Option<String>,
    seen: &Seen,
) -> Result<(Value, Seen), EvalFailed> {
    let allowed_routes = allowed_slice.map(<[String]>::to_vec);
    let blocked_vec = blocked_tools.to_vec();
    if let Some(router) = local_router {
        return router
            .eval_luau_as(
                script,
                allowed_routes,
                blocked_vec,
                Caller {
                    acp_session,
                    session: link.grant().cloned(),
                },
                seen.clone(),
            )
            .await
            .map_err(|e| match e {
                McpError::OutcomeUnknown(reason) => EvalFailed::Unknown(reason),
                other => EvalFailed::Error(other.to_string()),
            });
    }
    let reply = link
        .data(
            paths,
            DataRequest::EvalLuau {
                script: script.to_owned(),
                allowed_routes,
                blocked_tools: blocked_vec,
                seen: seen.clone(),
                acp_session,
            },
        )
        .await;
    match reply {
        Ok(DataResponse::EvalResult { value, shown }) => Ok((value, shown)),
        Ok(DataResponse::Error { code, message }) if code == OUTCOME_UNKNOWN_CODE => {
            Err(EvalFailed::Unknown(message))
        }
        Ok(DataResponse::Error { message, .. }) => Err(EvalFailed::Error(message)),
        Ok(_) => Err(EvalFailed::Error("unexpected daemon response".to_owned())),
        // The script may have made calls before its reply was lost.
        Err(e) if e.after_send() => Err(EvalFailed::Unknown(e.to_string())),
        Err(e) => Err(EvalFailed::Error(e.to_string())),
    }
}

/// Why a compact `eval` has no value: a call in it may have run, or it failed.
pub(super) enum EvalFailed {
    Unknown(String),
    Error(String),
}
