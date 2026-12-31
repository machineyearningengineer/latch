//! Split control-plane (`ctl.sock`) and data-plane (`data.sock`) Unix socket IPC.

use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use super::session::Working;
use super::session_client::SILENCE;
use crate::custody::CustodyError;
use crate::daemon::session::Opening;
use crate::pipe::mcp::events::Refused;
use crate::pipe::mcp::protocol::McpCallResult;
use crate::pipe::mcp::{McpError, NamespacedTool, RouteSummary};
use crate::process::ensure_not_inside_lease;

/// Outlives a gated tool call, so the caller hears the gate's outcome instead of timing out first.
pub(crate) const IPC_TIMEOUT: Duration = Duration::from_secs(crate::gate::GATE_WAIT.as_secs() + 30);
const _: () = assert!(IPC_TIMEOUT.as_secs() > crate::gate::GATE_WAIT.as_secs());

/// IPC errors.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("operator command refused: {0}")]
    LeaseRefused(String),
    #[error(
        "daemon is not running (start with `{} up`)",
        latch_kernel::brand::APP_NAME
    )]
    DaemonUnavailable,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("IPC request timed out")]
    Timeout,
    /// The request was written and the daemon gave no reply: it may have acted on it.
    #[error("daemon reply lost: {0}")]
    ReplyLost(String),
}

impl IpcError {
    /// Whether the daemon received the request and may have acted on it.
    #[must_use]
    pub fn after_send(&self) -> bool {
        matches!(self, Self::Timeout | Self::ReplyLost(_))
    }
}

/// Control-plane requests accepted exclusively on `~/.latch/ctl.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CtlRequest {
    CheckOperator,
    Ping,
    Reload,
    Revoke {
        target: String,
    },
    MintLease {
        routes: Vec<String>,
        #[serde(default)]
        hub_alias: Option<String>,
        budget_micros: Option<u64>,
        ttl_ms: u64,
        needs: Vec<String>,
        gate_paths: Vec<String>,
        #[serde(default)]
        blocked_tools: Vec<String>,
        allow_unpriced: bool,
        repo_scope: Option<String>,
        repo_budget_micros: Option<u64>,
    },
    DecideGate {
        gate_id: String,
        approve: bool,
    },
    /// A person's answer to a browser request.
    AnswerBrowser {
        request_id: String,
        approve: bool,
        /// Also allow this agent the same action there for 30 days.
        remember: bool,
    },
    /// Manages this machine's approval inbox.
    Inbox {
        request: crate::hub::inbox::InboxCtl,
    },
    Shutdown,
}

/// Control-plane responses from `~/.latch/ctl.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CtlResponse {
    Pong {
        pid: u32,
        active_keepalive: usize,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        ipc_protocol: Option<u16>,
    },
    LeaseMinted {
        lease_id: String,
        token: String,
        http_addr: String,
    },
    Ok {
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

impl CtlResponse {
    /// The operator's answer to a gate was recorded.
    pub(super) fn answered(id: &str, approve: bool) -> Self {
        let answer = if approve { "approved" } else { "denied" };
        Self::Ok {
            message: format!("{answer} gate {id}"),
        }
    }

    pub(super) fn gate_error(error: &dyn std::fmt::Display) -> Self {
        Self::Error {
            code: "gate_error".to_owned(),
            message: error.to_string(),
        }
    }
}

pub(super) fn task_reply(task: Result<serde_json::Value, McpError>) -> DataResponse {
    task.map_or_else(map_mcp_err, |task| DataResponse::Task { task })
}

pub(super) fn map_mcp_err(err: McpError) -> DataResponse {
    let code = match &err {
        McpError::Unauthorized | McpError::Custody(CustodyError::AuthRequired { .. }) => {
            "auth_required"
        }
        McpError::UnknownRoute(_) => "unknown_route",
        McpError::UnknownTask(_) => "unknown_task",
        McpError::Authorize(_) => "denied",
        McpError::OutcomeUnknown(_) => OUTCOME_UNKNOWN_CODE,
        _ => "error",
    };
    DataResponse::Error {
        code: code.to_owned(),
        message: err.to_string(),
    }
}

/// Data-plane requests accepted on `~/.latch/data.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DataRequest {
    Ping,
    /// Opens an agent session on this connection (`daemon::session`).
    OpenSession(Opening),
    /// The events `route`'s server offers (`events/list`), under their own names.
    ListEvents {
        route: String,
    },
    /// `events/poll` for one event of a route, on an agent session.
    PollEvents {
        route: String,
        event: String,
        params: Value,
    },
    /// `events/stream` for one event of a route, on an agent session. Its reply ends it.
    StreamEvents {
        route: String,
        event: String,
        params: Value,
    },
    ListRoutes,
    ListTools {
        route: String,
        #[serde(default)]
        refresh: bool,
    },
    SearchTools {
        query: String,
        route: Option<String>,
    },
    CallTool {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selection: Option<String>,
        /// The virtual tool the agent called, for the audit log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listed_as: Option<String>,
        /// Untrusted display context. Never part of the request sent upstream.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acp_session: Option<String>,
        route: String,
        tool: String,
        arguments: Value,
    },
    /// `tools/call` that returns a durable task instead of waiting on a gate.
    StartTask {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selection: Option<String>,
        /// The virtual tool the agent called, for the audit log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listed_as: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acp_session: Option<String>,
        route: String,
        tool: String,
        arguments: Value,
    },
    GetTask {
        task_id: String,
    },
    CancelTask {
        task_id: String,
    },
    EvalLuau {
        script: String,
        #[serde(default)]
        allowed_routes: Option<Vec<String>>,
        #[serde(default)]
        blocked_tools: Vec<String>,
        /// The definition of each tool the caller last received, as a fingerprint by tool ID. A
        /// script's call to one that has changed is refused.
        #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
        seen: std::collections::BTreeMap<String, String>,
        /// The caller's ACP session tag, carried by each `latch.call` in the script.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acp_session: Option<String>,
    },
    Logs {
        route: String,
        limit: usize,
    },
    Top,
}

/// Pending approval gate summary shown in `latch top`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingGateSummary {
    pub id: String,
    pub route: String,
    pub summary: String,
}

/// Live active lease entry shown in `latch top`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveLeaseSummary {
    pub id: String,
    pub routes: Vec<String>,
    pub budget_micros: Option<u64>,
    pub spent_micros: u64,
    pub expires_at_ms: i64,
}

/// Snapshot of daemon status and recent audit entries for `latch top`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopSnapshot {
    pub pid: u32,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub ipc_protocol: Option<u16>,
    pub active_keepalive: usize,
    pub parked_eval_vms: usize,
    pub http_addr: Option<String>,
    pub routes: Vec<RouteSummary>,
    #[serde(default)]
    pub active_leases: Vec<ActiveLeaseSummary>,
    #[serde(default)]
    pub hourly_spend_micros: u64,
    pub pending_gates: Vec<PendingGateSummary>,
    pub recent_events: Vec<TopEventRow>,
}

/// Compact audit row for `latch top`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopEventRow {
    pub route: String,
    pub decision: i64,
    pub status: i64,
    pub latency_us: i64,
}

/// Data-plane responses from `~/.latch/data.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DataResponse {
    Pong {
        #[serde(default)]
        schema: Option<i64>,
        pid: u32,
        #[serde(default)]
        version: Option<String>,
        #[serde(default)]
        ipc_protocol: Option<u16>,
    },
    Routes {
        routes: Vec<RouteSummary>,
    },
    Tools {
        tools: Vec<NamespacedTool>,
        /// Searched routes that could not list their tools. A daemon older than this field
        /// leaves it out, and also leaves out tool annotations.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unavailable: Option<Vec<String>>,
    },
    CallResult {
        result: McpCallResult,
    },
    /// A task in its `tasks/get` wire shape.
    Task {
        task: Value,
    },
    EvalResult {
        value: Value,
        /// The definition of each tool the value shows, as a fingerprint by tool ID.
        #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
        shown: std::collections::BTreeMap<String, String>,
    },
    Logs {
        lines: Vec<String>,
    },
    Top {
        snapshot: TopSnapshot,
    },
    Error {
        code: String,
        message: String,
    },
    /// The nonce a session signs to prove it holds its key.
    SessionChallenge {
        nonce: String,
    },
    /// The session is open under `lease`, which it presents again after a reconnect.
    SessionOpened {
        lease: String,
        lease_id: String,
        expires_at_ms: u64,
        /// The agent the session was opened for, as the daemon stored it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// The daemon will send heartbeats, as the session asked.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        heartbeats: bool,
        /// The daemon reads cancels, as the session asked.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cancels: bool,
        /// The daemon sends progress, as the session asked.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        progress: bool,
        /// The daemon reads that the session is about to reconnect.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        returns: bool,
        /// The daemon answers `*_events` requests and sends events, as the session asked.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        events: bool,
    },
    /// The result of an `events/*` request; a stream's says only that it is over.
    Events {
        result: Value,
    },
    /// The JSON-RPC error of an `events/*` request.
    EventsRefused {
        error: Refused,
    },
}

/// `DataResponse::Error` code for a call that may have run with its reply lost.
pub const OUTCOME_UNKNOWN_CODE: &str = "outcome_unknown";

/// Sends a control-plane request to `ctl_sock`, hard-refusing if `LATCH_LEASE` is set.
pub async fn send_ctl(ctl_sock: &Path, req: &CtlRequest) -> Result<CtlResponse, IpcError> {
    ensure_not_inside_lease().map_err(|e| IpcError::LeaseRefused(e.to_string()))?;
    send_to_running(ctl_sock, req).await
}

/// Sends a data-plane request to `data_sock`.
pub async fn send_data(data_sock: &Path, req: &DataRequest) -> Result<DataResponse, IpcError> {
    match send_to_running(data_sock, req).await? {
        // An older daemon passed any upstream result through: one with no list of content
        // blocks says nothing about the call, which may still have run.
        DataResponse::CallResult { result } if !McpCallResult::is_content(&result.content) => Err(
            IpcError::ReplyLost("the daemon relayed an unusable call result".to_owned()),
        ),
        reply => Ok(reply),
    }
}

/// Sends `req`, again if the daemon was restarting and did not run it. A daemon switching builds
/// leaves its socket in place. Where none runs, the error is immediate.
async fn send_to_running<Req: Serialize, Resp: Reply>(
    sock: &Path,
    req: &Req,
) -> Result<Resp, IpcError> {
    let mut returning = Returning::new();
    loop {
        let reply = send_json_line::<_, Resp>(sock, req).await;
        match &reply {
            Ok(reply) if reply.code() == Some(DAEMON_RESTARTING_CODE) => returning.told(),
            // Nothing was sent, or no whole line.
            Err(IpcError::DaemonUnavailable | IpcError::Io(_)) if returning.may_be_back(sock) => {}
            _ => return reply,
        }
        if !returning.wait(sock).await {
            return reply;
        }
    }
}

trait Reply: for<'de> Deserialize<'de> {
    /// The error code, if it is an error.
    fn code(&self) -> Option<&str>;
}

impl Reply for DataResponse {
    fn code(&self) -> Option<&str> {
        match self {
            Self::Error { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl Reply for CtlResponse {
    fn code(&self) -> Option<&str> {
        match self {
            Self::Error { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// `DataResponse::Error` code from a daemon that is stopping, usually to switch to a new build.
/// The request did not run, so it is safe to send again. A connection that drops without this
/// reply says nothing of the kind.
pub const DAEMON_RESTARTING_CODE: &str = "daemon_restarting";

const RESTARTING: &str = "the daemon is restarting; the request did not run";

pub(super) fn restarting() -> DataResponse {
    DataResponse::Error {
        code: DAEMON_RESTARTING_CODE.to_owned(),
        message: RESTARTING.to_owned(),
    }
}

pub(super) fn ctl_restarting() -> CtlResponse {
    CtlResponse::Error {
        code: DAEMON_RESTARTING_CODE.to_owned(),
        message: RESTARTING.to_owned(),
    }
}

pub(super) fn is_restarting(reply: &DataResponse) -> bool {
    reply.code() == Some(DAEMON_RESTARTING_CODE)
}

/// Longest a daemon that said it is restarting takes to come back: it first finishes credential
/// refreshes and upstream cancels.
pub(super) const RESTART_WAIT: Duration = Duration::from_secs(90);

/// Longest a daemon is away without having said so.
const RESTART_GAP: Duration = Duration::from_secs(5);

/// Whether the process that last held the daemon's lock is running. It keeps its PID through a
/// switch. This does not try the lock, which could stop a daemon that is just taking it.
fn daemon_process_lives(sock: &Path) -> bool {
    std::fs::read_to_string(sock.with_file_name(super::DAEMON_LOCK))
        .ok()
        .and_then(|pid| pid.trim().parse().ok())
        .is_some_and(process_lives)
}

pub(super) fn process_lives(pid: u32) -> bool {
    let pid = i32::try_from(pid).ok();
    pid.and_then(rustix::process::Pid::from_raw)
        .is_some_and(|pid| rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH))
}

/// How long to keep looking for a daemon that went away.
pub(super) struct Returning {
    since: Instant,
    told: bool,
    /// When its socket or its process was first found gone.
    gone: Option<Instant>,
}

impl Returning {
    pub(super) fn new() -> Self {
        Self {
            since: Instant::now(),
            told: false,
            gone: None,
        }
    }

    /// The daemon said that it is restarting.
    pub(super) fn told(&mut self) {
        self.told = true;
    }

    /// Whether a daemon that did not answer is there, between two builds. A crashed one leaves
    /// its socket too, but its process is gone.
    pub(super) fn may_be_back(&self, sock: &Path) -> bool {
        self.told || self.gone.is_some() || (sock.exists() && daemon_process_lives(sock))
    }

    /// Pauses before another try. False once the daemon should have been back.
    pub(super) async fn wait(&mut self, sock: &Path) -> bool {
        if sock.exists() && daemon_process_lives(sock) {
            self.gone = None;
        } else {
            self.gone.get_or_insert_with(Instant::now);
        }
        let limit = if self.told { RESTART_WAIT } else { RESTART_GAP };
        if self.since.elapsed() >= limit
            || self.gone.is_some_and(|gone| gone.elapsed() >= RESTART_GAP)
        {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        true
    }
}

/// Returns `(pid, version, ipc_protocol)` if a live daemon responds on `data_sock`.
pub async fn ping_daemon(data_sock: &Path) -> Option<(u32, Option<String>, Option<u16>)> {
    match send_data(data_sock, &DataRequest::Ping).await {
        Ok(DataResponse::Pong {
            pid,
            version,
            ipc_protocol,
            ..
        }) => Some((pid, version, ipc_protocol)),
        _ => None,
    }
}

/// Returns `true` if a live daemon responds on `data_sock`.
pub async fn is_daemon_alive(data_sock: &Path) -> bool {
    ping_daemon(data_sock).await.is_some()
}

/// A request on a connection of its own, asking to hear that the daemon is still working on it.
/// A daemon that predates this ignores the field.
#[derive(Serialize)]
struct Asked<'a, Req> {
    beats: bool,
    #[serde(flatten)]
    req: &'a Req,
}

/// Whether the request on `line` asked to hear that the daemon is still working on it.
pub(super) fn asked_for_beats(line: &str) -> bool {
    #[derive(Deserialize)]
    struct Asks {
        #[serde(default)]
        beats: bool,
    }
    serde_json::from_str::<Asks>(line).is_ok_and(|asks| asks.beats)
}

/// The reply on `reader`. A daemon that says it is working is waited for until it is quiet for
/// `silence`; one that never does, as an older one, only for `limit`.
async fn reply_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    limit: Duration,
    silence: Duration,
) -> Result<String, IpcError> {
    let mut patience = limit;
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(patience, reader.read_line(&mut line))
            .await
            .map_err(|_| IpcError::Timeout)?
            .map_err(|e| IpcError::ReplyLost(e.to_string()))?;
        if n == 0 {
            return Err(IpcError::ReplyLost(
                "daemon closed the connection".to_owned(),
            ));
        }
        if serde_json::from_str::<Working>(&line).is_err() {
            return Ok(line);
        }
        patience = silence;
    }
}

async fn send_json_line<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    sock_path: &Path,
    req: &Req,
) -> Result<Resp, IpcError> {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .map_err(|_| IpcError::DaemonUnavailable)?;
    let mut line = serde_json::to_string(&Asked { beats: true, req })?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let resp_line = reply_line(&mut reader, IPC_TIMEOUT, SILENCE).await?;
    // A cut-short or unreadable reply came after the request was sent.
    serde_json::from_str(resp_line.trim())
        .map_err(|e| IpcError::ReplyLost(format!("unreadable daemon reply: {e}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tokio::net::UnixListener;

    /// A daemon that reads the call and closes without a reply leaves its outcome unknown.
    #[tokio::test]
    async fn reply_lost_after_send_is_distinct_from_no_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("data.sock");
        assert!(matches!(
            send_data(&sock, &DataRequest::Ping).await,
            Err(IpcError::DaemonUnavailable)
        ));

        let listener = UnixListener::bind(&sock).unwrap();
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).await.unwrap();
            line
        });
        let err = send_data(&sock, &DataRequest::Ping).await.unwrap_err();
        assert!(matches!(err, IpcError::ReplyLost(_)), "{err}");
        assert!(err.after_send());
        assert!(daemon.await.unwrap().contains("\"ping\""));
        assert!(!IpcError::DaemonUnavailable.after_send());
    }

    /// A daemon that keeps saying it is working is waited for past the fixed limit, until it is
    /// quiet; one that never says so gets only the limit.
    // The simulated daemon and its timeouts must advance together even on a busy runner.
    #[tokio::test(start_paused = true)]
    async fn a_working_daemon_is_waited_for_past_the_fixed_limit() {
        let ms = Duration::from_millis;
        for (beats, replies) in [(true, true), (true, false), (false, true)] {
            let (near, mut far) = tokio::io::duplex(1024);
            let daemon = tokio::spawn(async move {
                for _ in 0..12 {
                    tokio::time::sleep(ms(50)).await;
                    if beats {
                        far.write_all(b"{\"working\":1}\n").await.unwrap();
                    }
                }
                if replies {
                    let _ = far.write_all(b"{\"status\":\"pong\"}\n").await;
                }
                std::future::pending::<()>().await;
            });
            let start = tokio::time::Instant::now();
            let got = reply_line(&mut BufReader::new(near), ms(300), ms(400)).await;
            let elapsed = start.elapsed();
            if beats && replies {
                assert!(elapsed >= ms(600));
                assert_eq!(got.unwrap(), "{\"status\":\"pong\"}\n");
            } else {
                assert!(matches!(got, Err(IpcError::Timeout)), "{got:?}");
                let expected = if beats { 1_000 } else { 300 };
                assert!((expected..expected + 50).contains(&elapsed.as_millis()));
            }
            daemon.abort();
        }
    }

    /// Requests ask for beats in a field an older daemon ignores.
    #[test]
    fn an_older_daemon_reads_a_request_that_asks_for_beats() {
        let req = DataRequest::ListRoutes;
        let line = serde_json::to_string(&Asked {
            beats: true,
            req: &req,
        })
        .unwrap();
        assert!(asked_for_beats(&line), "{line}");
        assert!(serde_json::from_str::<DataRequest>(&line).is_ok(), "{line}");
        assert!(!asked_for_beats(&serde_json::to_string(&req).unwrap()));
    }

    /// A reply cut off mid-line is lost too, not a plain decode error.
    #[tokio::test]
    async fn truncated_reply_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("data.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            reader
                .get_mut()
                .write_all(br#"{"status":"call_result","result":{"con"#)
                .await
                .unwrap();
        });
        let call = DataRequest::CallTool {
            listed_as: None,
            route: "demo".into(),
            tool: "write".into(),
            arguments: serde_json::json!({}),
            acp_session: None,
            selection: None,
        };
        let err = send_data(&sock, &call).await.unwrap_err();
        assert!(matches!(err, IpcError::ReplyLost(_)), "{err}");
        assert!(err.after_send());
    }

    /// An older daemon's result with no `content` list is no answer, whatever its `isError`.
    #[tokio::test]
    async fn an_unusable_relayed_result_is_lost() {
        for result in [
            r#"{}"#,
            r#"{"content":null}"#,
            r#"{"content":{},"isError":false}"#,
            r#"{"content":[null]}"#,
            r#"{"content":[{"text":"no type"}]}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("data.sock");
            let listener = UnixListener::bind(&sock).unwrap();
            let reply = format!("{{\"status\":\"call_result\",\"result\":{result}}}\n");
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
            });
            let call = DataRequest::CallTool {
                listed_as: None,
                route: "demo".into(),
                tool: "write".into(),
                arguments: serde_json::json!({}),
                acp_session: None,
                selection: None,
            };
            let err = send_data(&sock, &call).await.unwrap_err();
            assert!(matches!(err, IpcError::ReplyLost(_)), "{result}: {err}");
        }
    }

    /// A daemon between two builds refuses connections for a while: its process lives and its
    /// socket stays. Requests wait for it. One that crashed is reported missing at once.
    #[tokio::test]
    async fn a_request_waits_for_a_daemon_between_builds() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("data.sock");
        // Leave a stale socket without listening. A concurrently spawned child can
        // otherwise keep a listener alive after we drop it (see #108).
        tokio::net::UnixSocket::new_stream()
            .unwrap()
            .bind(&sock)
            .unwrap();
        let start = Instant::now();
        let crashed = send_data(&sock, &DataRequest::Ping).await;
        assert!(matches!(crashed, Err(IpcError::DaemonUnavailable)));
        assert!(start.elapsed() < Duration::from_millis(90));

        let lock = dir.path().join(super::super::DAEMON_LOCK);
        std::fs::write(lock, std::process::id().to_string()).unwrap();
        let at = sock.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            std::fs::remove_file(&at).unwrap();
            let listener = UnixListener::bind(&at).unwrap();
            for reply in [restarting(), DataResponse::Routes { routes: Vec::new() }] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader.read_line(&mut String::new()).await.unwrap();
                let line = serde_json::to_string(&reply).unwrap() + "\n";
                reader.get_mut().write_all(line.as_bytes()).await.unwrap();
            }
        });
        let reply = send_data(&sock, &DataRequest::Ping).await.unwrap();
        assert!(matches!(reply, DataResponse::Routes { .. }), "{reply:?}");

        // Told that it restarts, clients wait long, but not for one that died on the way.
        let mut returning = Returning::new();
        returning.told();
        returning.since -= RESTART_GAP * 2;
        assert!(returning.wait(&sock).await);
        std::fs::write(dir.path().join(super::super::DAEMON_LOCK), "").unwrap();
        let start = Instant::now();
        while returning.wait(&sock).await {}
        assert!(start.elapsed() < RESTART_GAP * 2);
    }
}
