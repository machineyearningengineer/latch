//! Local `stdio` MCP child pool with scrubbed env, stderr ring buffer, and keep-alive management.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdout};
use tokio::sync::Mutex;

use crate::browser::provider::{lease_wire::Asker, leases::LeaseIssuer};
use crate::config::{RouteConfig, UserConfig};
use crate::pipe::mcp::McpError;
use crate::pipe::mcp::listing::ToolPages;
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, JsonRpcNotification, JsonRpcRequest, McpCallResult, McpToolDef,
    fail_closed_server_request_reply, initialize_params,
};
use crate::process::disclaimed_command;

mod aside;
mod cache;
mod events;
pub(crate) mod io;
mod lease;
#[cfg(test)]
mod tests;
use aside::{Aside, Owned, Proc};
pub(crate) use aside::{Asked, Heard, SUBSCRIPTION_KEY};
use cache::{launch_fingerprint, read_tool_cache, write_tool_cache};

const STDERR_RING_CAPACITY: usize = 200;

struct StdioProcess {
    last_used: std::time::Instant,
    child: Child,
    stdin: io::Stdin,
    stdout: BufReader<ChildStdout>,
    /// What was read of a line whose reader was dropped before its newline.
    partial: Vec<u8>,
    next_id: Arc<AtomicU64>,
    /// Requests answered beside its calls, all ended once the process is let go.
    aside: Owned,
    /// Its lease channel, if its route has one: closed with it.
    _lease: Option<lease::LeaseChannel>,
    protocol_version: String,
    /// Set once it has been sent a `tools/call`; until then it holds no caller's state.
    called: bool,
    /// How long a request may hear nothing from it.
    silence: Duration,
}

impl StdioProcess {
    async fn spawn_and_init(
        route_key: &str,
        cfg: &RouteConfig,
        leases: Asker,
        stderr_ring: Arc<Mutex<VecDeque<String>>>,
    ) -> Result<Self, McpError> {
        let program = cfg.command.as_deref().ok_or_else(|| {
            McpError::Config(format!("stdio route '{route_key}' missing 'command'"))
        })?;

        let mut std_cmd =
            disclaimed_command(program, &cfg.args).map_err(|e| McpError::Process(e.to_string()))?;
        if let Some(cwd) = cfg.cwd.as_deref() {
            std_cmd.current_dir(cwd);
        }
        std_cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let _lease = match cfg.lease_channel {
            true => Some(lease::LeaseChannel::give(&mut std_cmd, leases)?),
            false => None,
        };

        let mut tokio_cmd = tokio::process::Command::from(std_cmd);
        tokio_cmd.kill_on_drop(true);

        let mut child = tokio_cmd
            .spawn()
            .map_err(|e| McpError::Process(format!("failed spawning '{program}': {e}")))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpError::Process("child stdin unavailable".to_owned()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpError::Process("child stdout unavailable".to_owned()))?;

        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut ring = stderr_ring.lock().await;
                    if ring.len() >= STDERR_RING_CAPACITY {
                        ring.pop_front();
                    }
                    ring.push_back(line);
                }
            });
        }

        let stdin = io::Stdin::spawn(stdin);
        let next_id = Arc::new(AtomicU64::new(1));
        let mut proc = Self {
            last_used: std::time::Instant::now(),
            child,
            _lease,
            aside: Owned(Aside::new(stdin.clone(), Arc::clone(&next_id))),
            stdin,
            stdout: BufReader::new(stdout),
            partial: Vec::new(),
            next_id,
            called: false,
            silence: cfg.silence(),
            protocol_version: DEFAULT_INIT_PROTOCOL_VERSION.to_owned(),
        };

        // Handshake: initialize -> notifications/initialized.
        let init_res = proc
            .rpc(
                "initialize",
                Some(initialize_params(DEFAULT_INIT_PROTOCOL_VERSION)),
            )
            .await?;
        if let Some(ver) = init_res.get("protocolVersion").and_then(Value::as_str) {
            proc.protocol_version = ver.to_owned();
        }
        proc.notify("notifications/initialized", Some(json!({})))
            .await?;

        Ok(proc)
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn notify(&mut self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        let msg = JsonRpcNotification::new(method, params);
        let mut line = serde_json::to_vec(&msg).map_err(|e| McpError::Protocol(e.to_string()))?;
        line.push(b'\n');
        // A child that stops reading, a refusal it never took ahead of this, fails its start.
        let write = tokio::time::timeout(self.silence, self.stdin.write(line, None, None));
        match write.await {
            Err(_) => Err(McpError::Process(format!(
                "stdio MCP server stopped reading before '{method}'"
            ))),
            Ok(Err(McpError::OutcomeUnknown(e))) => Err(McpError::Process(e)),
            Ok(other) => other,
        }
    }

    async fn rpc(&mut self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        // Nothing here acts: any lost exchange, a cut write included, may be tried again.
        let (id, line) = self.frame(method, params)?;
        let replied = self.exchange(id, line, method, None, None).await;
        match replied {
            Err(McpError::OutcomeUnknown(detail)) => Err(McpError::Process(detail)),
            other => other,
        }
    }

    /// Sends a request that may act upstream. Only a failed write is `Process`: the server
    /// never saw a whole line. Once it is written, a lost reply is `OutcomeUnknown`.
    async fn call_once(
        &mut self,
        method: &str,
        params: Option<Value>,
        recheck: Option<io::Recheck>,
    ) -> Result<Value, McpError> {
        let (id, line) = self.frame(method, params)?;
        self.exchange(id, line, method, recheck, None).await
    }

    /// Writes request `id` and reads its reply. Its stdout is read while the line is written,
    /// so a child blocked writing a reply nobody waits for any more, as a cancelled call's, never
    /// holds up the write; and the silence window bounds a child that stops reading. `recheck`
    /// runs again just before the line starts out; `started` is set once it has.
    ///
    /// A reply under `id` before a byte of the request went out answers nothing this call asked,
    /// and is passed over. A read that fails first stops a line that has not started.
    async fn exchange(
        &mut self,
        id: u64,
        line: Vec<u8>,
        method: &str,
        recheck: Option<io::Recheck>,
        started: Option<io::Started>,
    ) -> Result<Value, McpError> {
        let silence = self.silence;
        let started = started.unwrap_or_default();
        let stdin = self.stdin.clone();
        let write = stdin.write(line, recheck, Some(started.clone()));
        tokio::pin!(write);
        let mut written = false;
        // The whole request is in within the silence window, whatever the child says meanwhile:
        // one that read part of it and stopped cannot hold the call open with progress or an
        // early answer.
        let write_by = tokio::time::Instant::now() + silence;
        let stopped =
            || McpError::OutcomeUnknown(format!("stdio MCP call '{method}' stopped being written"));
        // Kept across replies passed over: they are not being heard from.
        let mut heard = tokio::time::Instant::now();
        // Progress on this request, under a name no other request shares.
        let source = super::progress::source();
        loop {
            let read = self.read_response(id, method, &mut heard, &started, source);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    sent = &mut write, if !written => {
                        sent?;
                        written = true;
                    }
                    () = tokio::time::sleep_until(write_by), if !written => {
                        return Err(stopped());
                    }
                    reply = &mut read => {
                        let answered = matches!(reply, Ok(_) | Err(McpError::Upstream(_)));
                        if written || !answered {
                            return reply;
                        }
                        if !started.get() {
                            break;
                        }
                        // Going out: the answer is the call's once the line is whole.
                        tokio::time::timeout_at(write_by, &mut write)
                            .await
                            .map_err(|_| stopped())??;
                        return reply;
                    }
                }
            }
        }
    }

    /// A request line under the next id.
    fn frame(&self, method: &str, params: Option<Value>) -> Result<(u64, Vec<u8>), McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = JsonRpcRequest::new(id, method, super::ask_progress(method, params, id));
        let mut line = serde_json::to_vec(&req).map_err(|e| McpError::Protocol(e.to_string()))?;
        line.push(b'\n');
        Ok((id, line))
    }

    /// Reads until the reply to `id`. A lost reply is `OutcomeUnknown`, and so is silence: the
    /// route's silence window passing with neither the reply nor progress on this request.
    /// Other output, noise or notifications, does not count as being heard from. `heard` is when
    /// the call was last heard from.
    async fn read_response(
        &mut self,
        id: u64,
        method: &str,
        heard: &mut tokio::time::Instant,
        started: &io::Started,
        source: u64,
    ) -> Result<Value, McpError> {
        let silence = self.silence;
        let silent = || {
            McpError::OutcomeUnknown(format!(
                "stdio MCP call '{method}' went silent for {}s",
                silence.as_secs()
            ))
        };
        loop {
            // A read dropped before its newline, as when the agent cancels, keeps its half line.
            let read = io::read_line(
                &mut self.stdout,
                &mut self.partial,
                super::MAX_UPSTREAM_MESSAGE,
            );
            let line = match tokio::time::timeout_at(*heard + silence, read)
                .await
                .map_err(|_| silent())?
                .map_err(|e| McpError::OutcomeUnknown(format!("stdout read failed: {e}")))?
            {
                io::Line::Whole(line) => line,
                io::Line::Closed => {
                    return Err(McpError::OutcomeUnknown(
                        "stdio MCP server closed stdout unexpectedly".to_owned(),
                    ));
                }
                io::Line::TooLong => {
                    return Err(McpError::OutcomeUnknown(
                        "stdio MCP server wrote a line too long to read".to_owned(),
                    ));
                }
            };
            if line.trim_ascii().is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_slice::<Value>(&line) else {
                // Ignore stray non-JSON stdout noise emitted by buggy MCP servers.
                continue;
            };
            if super::reports_progress(&msg, id) {
                // Progress on a request not yet sent reports nothing this call asked.
                if started.get() {
                    if method == "tools/call" {
                        super::progress::upstream(&msg, source);
                    }
                    *heard = tokio::time::Instant::now();
                }
                continue;
            }

            if self.not_for_calls(&msg) {
                continue;
            }

            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                return match super::reply_error(&msg) {
                    super::ReplyError::Error(emsg) => Err(McpError::Upstream(emsg.to_owned())),
                    // An error that is no JSON-RPC error answers nothing; the call may have run.
                    super::ReplyError::Malformed => Err(McpError::OutcomeUnknown(
                        "the reply carried a malformed error".to_owned(),
                    )),
                    super::ReplyError::None => {
                        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
                    }
                };
            }
        }
    }
}

impl StdioProcess {
    /// Deals with a message no call waits for: one for a request beside the calls, or one the
    /// server asks of latch, which is refused.
    fn not_for_calls(&self, msg: &Value) -> bool {
        if self.aside.0.take(msg) {
            return true;
        }
        // Fail-closed on upstream server-initiated requests (`sampling/createMessage`, `roots/list`).
        if let (Some(srv_id), Some(srv_method)) =
            (msg.get("id"), msg.get("method").and_then(Value::as_str))
            && msg.get("result").is_none()
            && msg.get("error").is_none()
        {
            let deny = fail_closed_server_request_reply(srv_id, srv_method);
            if let Ok(mut deny_line) = serde_json::to_vec(&deny) {
                deny_line.push(b'\n');
                // Queued, not awaited: stdout is read on while it waits behind the request.
                self.stdin.queue(deny_line);
            }
            return true;
        }
        false
    }

    /// Reads while no call runs, until the server closes stdout or can no longer be read.
    async fn listen(&mut self) {
        while let Ok(io::Line::Whole(line)) = io::read_line(
            &mut self.stdout,
            &mut self.partial,
            super::MAX_UPSTREAM_MESSAGE,
        )
        .await
        {
            // The rest is noise, or answers a call that was cancelled.
            if let Ok(msg) = serde_json::from_slice::<Value>(&line) {
                self.not_for_calls(&msg);
            }
        }
    }
}

/// Armed from before a `tools/call` is written on a pooled process until its answer. Dropped
/// armed, as when the agent cancels the call, it queues `notifications/cancelled` for the
/// request on that process's stdin, behind the request itself and ahead of any later line. The
/// call may still have run.
struct Abandoned {
    stdin: io::Stdin,
    id: u64,
    armed: bool,
    /// Set once a byte of the request went out: a request that never did needs no cancel.
    started: io::Started,
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let note = JsonRpcNotification::new(
            "notifications/cancelled",
            Some(json!({"requestId": self.id, "reason": "cancelled by the client"})),
        );
        if let Ok(mut line) = serde_json::to_vec(&note) {
            line.push(b'\n');
            self.stdin.queue_cancel(line, self.started.clone());
        }
    }
}

struct Slot {
    config: RouteConfig,
    process: Arc<Proc>,
}

impl Slot {
    fn matches(&self, cfg: &RouteConfig) -> bool {
        same_launch(&self.config, cfg)
    }
}

/// Whether two settings of a route run the same server the same way.
pub(super) fn same_launch(a: &RouteConfig, b: &RouteConfig) -> bool {
    a.kind == b.kind
        && a.command == b.command
        && a.cwd == b.cwd
        && a.args == b.args
        && a.lifecycle == b.lifecycle
        && a.silence_secs == b.silence_secs
        && a.lease_channel == b.lease_channel
}

/// A pooled process: its route, and the agent session it serves (`None`: shared by callers
/// outside a session, and by listing).
type SlotKey = (String, Option<[u8; 16]>);

/// Manages local `stdio` MCP processes (`keep-alive` pooled vs `on-demand` ephemeral) and stderr logs.
/// A session's calls go to a process of its own, never shared with another session.
pub struct StdioMcpPool {
    processes: Mutex<HashMap<SlotKey, Slot>>,
    stderr_logs: Mutex<HashMap<String, Arc<Mutex<VecDeque<String>>>>>,
    /// Where `on-demand` tool lists are cached so listing never launches the server.
    tool_cache_dir: PathBuf,
    /// Answers the lease channels.
    issuer: Arc<LeaseIssuer>,
}

impl StdioMcpPool {
    #[must_use]
    pub fn new(tool_cache_dir: PathBuf, issuer: LeaseIssuer) -> Self {
        Self {
            processes: Mutex::default(),
            stderr_logs: Mutex::default(),
            tool_cache_dir,
            issuer: Arc::new(issuer),
        }
    }

    /// Starts a route's server for `session`.
    async fn start(
        &self,
        route_key: &str,
        session: Option<[u8; 16]>,
        cfg: &RouteConfig,
        ring: &Arc<Mutex<VecDeque<String>>>,
    ) -> Result<StdioProcess, McpError> {
        let asker = Asker::Fronted(Arc::clone(&self.issuer), session);
        StdioProcess::spawn_and_init(route_key, cfg, asker, Arc::clone(ring)).await
    }

    async fn ring_for(&self, route_key: &str) -> Arc<Mutex<VecDeque<String>>> {
        let mut map = self.stderr_logs.lock().await;
        map.entry(route_key.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_RING_CAPACITY))))
            .clone()
    }

    async fn slot_for(
        &self,
        route_key: &str,
        session: Option<[u8; 16]>,
        cfg: &RouteConfig,
    ) -> Arc<Proc> {
        let key = (route_key.to_owned(), session);
        let mut map = self.processes.lock().await;
        if let Some(slot) = map.get(&key)
            && slot.matches(cfg)
        {
            return slot.process.clone();
        }
        let process = Arc::new(Proc::default());
        map.insert(
            key,
            Slot {
                config: cfg.clone(),
                process: process.clone(),
            },
        );
        process
    }

    /// Detach changed launches without waiting on an RPC. Busy callers own an
    /// Arc until they finish, then kill_on_drop reaps the retired process.
    pub(super) async fn retain_unchanged(&self, cfg: &UserConfig) {
        self.processes
            .lock()
            .await
            .retain(|(key, _), slot| cfg.routes.get(key).is_some_and(|route| slot.matches(route)));
    }

    /// The shared process when it has only been listed, never called, so a session's first call
    /// need not start another. A busy one is left alone.
    async fn take_unused(&self, route_key: &str, cfg: &RouteConfig) -> Option<StdioProcess> {
        // Its lease channel stands for the session it was started for: listing's stands for none.
        if cfg.lease_channel {
            return None;
        }
        let shared = {
            let map = self.processes.lock().await;
            let slot = map.get(&(route_key.to_owned(), None))?;
            if !slot.matches(cfg) {
                return None;
            }
            slot.process.clone()
        };
        let mut guard = shared.try_lock()?;
        if guard
            .as_mut()
            .is_some_and(|p| !p.called && p.aside.0.idle() && p.is_alive())
        {
            shared.take_away(&mut guard)
        } else {
            None
        }
    }

    /// Lets go of a session's processes once it has ended. A call still running keeps its process
    /// until it finishes; `kill_on_drop` then reaps it.
    pub(super) async fn end_session(&self, session: [u8; 16]) {
        self.processes
            .lock()
            .await
            .retain(|(_, owner), _| *owner != Some(session));
    }

    /// Lists all tools exposed by a `stdio` MCP server (follows `nextCursor` pagination), by the
    /// process of `session` if one is given.
    pub async fn list_tools(
        &self,
        route_key: &str,
        session: Option<[u8; 16]>,
        cfg: &RouteConfig,
    ) -> Result<Vec<McpToolDef>, McpError> {
        let ring = self.ring_for(route_key).await;
        if cfg.is_keep_alive() {
            let slot = self.slot_for(route_key, session, cfg).await;
            // A session's process may be in a call that lasts minutes, as a wait for a person.
            if session.is_some()
                && let Some(listed) = slot.list_beside(cfg.silence()).await
            {
                return listed;
            }
            let mut guard = slot.lock().await;
            for attempt in 0..2 {
                let need_spawn = match guard.as_mut() {
                    Some(p) => !p.is_alive(),
                    None => true,
                };
                if need_spawn {
                    let fresh = self.start(route_key, session, cfg, &ring).await?;
                    slot.put(&mut guard, fresh);
                }
                let Some(proc) = guard.as_mut() else {
                    return Err(McpError::Process("stdio process slot empty".to_owned()));
                };
                let result = fetch_all_tools(proc).await;
                proc.last_used = std::time::Instant::now();
                match result {
                    Ok(tools) => return Ok(tools),
                    Err(McpError::Process(_)) if attempt == 0 => {
                        if let Some(mut dead) = guard.take() {
                            let _ = dead.child.kill().await;
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(McpError::Process(format!(
                "stdio route '{route_key}' failed after reconnect"
            )))
        } else {
            // `on-demand` servers only launch for a real `tools/call`: listing is served from a
            // cache keyed on the launch spec + program binary, refreshed after `TOOL_CACHE_TTL`.
            let cache_file = self.tool_cache_dir.join(format!("{route_key}.json"));
            let fingerprint = launch_fingerprint(cfg);
            if let Some(tools) = read_tool_cache(&cache_file, &fingerprint) {
                return Ok(tools);
            }
            let mut proc = self.start(route_key, None, cfg, &ring).await?;
            let tools = fetch_all_tools(&mut proc).await;
            let _ = proc.child.kill().await;
            let tools = tools?;
            write_tool_cache(&cache_file, &fingerprint, &tools);
            Ok(tools)
        }
    }

    /// Invokes `tools/call` on a `stdio` MCP server.
    pub async fn call_tool(
        &self,
        route_key: &str,
        cfg: &RouteConfig,
        tool_name: &str,
        arguments: Value,
    ) -> Result<McpCallResult, McpError> {
        self.call_tool_with_meta(route_key, None, cfg, tool_name, arguments, None)
            .await
    }

    /// [`Self::call_tool`] for an agent session, if any, with the caller's allowlisted `_meta`.
    pub(crate) async fn call_tool_with_meta(
        &self,
        route_key: &str,
        session: Option<[u8; 16]>,
        cfg: &RouteConfig,
        tool_name: &str,
        arguments: Value,
        meta: Option<&super::caller_meta::UpstreamMeta>,
    ) -> Result<McpCallResult, McpError> {
        let ring = self.ring_for(route_key).await;
        let mut params = json!({
            "name": tool_name,
            "arguments": arguments,
        });
        super::caller_meta::UpstreamMeta::attach(meta, &mut params);
        let recheck = super::dispatch_recheck;

        let raw = if cfg.is_keep_alive() {
            let slot = self.slot_for(route_key, session, cfg).await;
            let mut guard = slot.lock().await;
            let mut respawned = false;
            loop {
                let need_spawn = match guard.as_mut() {
                    Some(p) => !p.is_alive(),
                    None => true,
                };
                if need_spawn {
                    let unused = match session {
                        Some(_) if !respawned => self.take_unused(route_key, cfg).await,
                        _ => None,
                    };
                    let process = match unused {
                        Some(process) => process,
                        None => self.start(route_key, session, cfg, &ring).await?,
                    };
                    slot.put(&mut guard, process);
                }
                let Some(proc) = guard.as_mut() else {
                    return Err(McpError::Process("stdio process slot empty".to_owned()));
                };
                proc.called = true;
                // Marked under the process lock: a call queued behind a sibling's write checks
                // again here whether its script may still send it.
                super::mark_dispatch()?;
                let (id, line) = proc.frame("tools/call", Some(params.clone()))?;
                let started = io::Started::default();
                let mut abandoned = Abandoned {
                    stdin: proc.stdin.clone(),
                    id,
                    armed: true,
                    started: started.clone(),
                };
                // A call queued behind a sibling's write checks its session once more when its line
                // can start, not only when it took the lock.
                let recheck = recheck();
                let result = proc
                    .exchange(id, line, "tools/call", recheck, Some(started))
                    .await;
                abandoned.armed = false;
                proc.last_used = std::time::Instant::now();
                match result {
                    Ok(v) => break v,
                    // The child closed stdin before the request was written: send it to a new one.
                    Err(McpError::Process(_)) if !respawned => {
                        respawned = true;
                        if let Some(mut dead) = guard.take() {
                            let _ = dead.child.kill().await;
                        }
                    }
                    // The child may have acted. Never resend; drop it so a late reply is not read.
                    Err(err @ McpError::OutcomeUnknown(_)) => {
                        if let Some(mut stale) = guard.take() {
                            let _ = stale.child.kill().await;
                        }
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                }
            }
        } else {
            let mut proc = self.start(route_key, None, cfg, &ring).await?;
            if let Err(err) = super::mark_dispatch() {
                let _ = proc.child.kill().await;
                return Err(err);
            }
            let res = proc.call_once("tools/call", Some(params), recheck()).await;
            let _ = proc.child.kill().await;
            res?
        };

        // The server answered, so it may have acted: an unusable answer is still not resent.
        McpCallResult::from_reply(raw)
    }

    /// Returns recent stderr lines captured from `route_key`.
    pub async fn recent_stderr(&self, route_key: &str, limit: usize) -> Vec<String> {
        let ring = self.ring_for(route_key).await;
        let guard = ring.lock().await;
        let skip = guard.len().saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    /// Returns the number of currently alive `keep-alive` stdio child processes.
    pub async fn active_keepalive_count(&self) -> usize {
        let slots: Vec<Arc<Proc>> = {
            let map = self.processes.lock().await;
            map.values().map(|slot| slot.process.clone()).collect()
        };
        let mut count = 0;
        for slot in slots {
            let mut guard = slot.lock().await;
            if let Some(proc) = guard.as_mut()
                && proc.is_alive()
            {
                count += 1;
            }
        }
        count
    }

    /// Busy slots are skipped, never interrupted or waited on by the sweeper.
    pub(super) async fn evict_idle(&self, idle: Duration) {
        let slots: Vec<_> = self
            .processes
            .lock()
            .await
            .values()
            .filter(|slot| slot.config.lifecycle == "idle")
            .map(|slot| slot.process.clone())
            .collect();
        for slot in slots {
            if let Some(mut guard) = slot.try_lock()
                && guard
                    .as_ref()
                    .is_some_and(|p| p.last_used.elapsed() >= idle)
                && let Some(mut process) = guard.take()
            {
                let _ = process.child.kill().await;
            }
        }
    }

    /// Terminates a route's pooled `stdio` processes, every session's (used by `latch revoke`).
    pub async fn kill_route(&self, route_key: &str) -> bool {
        let slots: Vec<_> = {
            let map = self.processes.lock().await;
            map.iter()
                .filter(|((route, _), _)| route == route_key)
                .map(|(_, slot)| slot.process.clone())
                .collect()
        };
        let mut killed = false;
        for slot in slots {
            let mut guard = slot.lock().await;
            if let Some(mut proc) = guard.take() {
                let _ = proc.child.kill().await;
                killed = true;
            }
        }
        killed
    }

    /// Reaps all pooled child processes cleanly on daemon shutdown.
    pub async fn shutdown_all(&self) {
        let slots: Vec<Arc<Proc>> = {
            let mut map = self.processes.lock().await;
            map.drain().map(|(_, v)| v.process).collect()
        };
        for slot in slots {
            let mut guard = slot.lock().await;
            if let Some(mut proc) = guard.take() {
                let _ = proc.child.kill().await;
            }
        }
    }
}

async fn fetch_all_tools(proc: &mut StdioProcess) -> Result<Vec<McpToolDef>, McpError> {
    let mut pages = ToolPages::default();
    while let Some(params) = pages.next()? {
        pages.add(&proc.rpc("tools/list", Some(params)).await?)?;
    }
    Ok(pages.into_tools())
}
