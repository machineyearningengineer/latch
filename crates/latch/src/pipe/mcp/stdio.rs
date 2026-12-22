//! Local `stdio` MCP child pool with scrubbed env, stderr ring buffer, and keep-alive management.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

use crate::config::{RouteConfig, UserConfig};
use crate::pipe::mcp::McpError;
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, JsonRpcNotification, JsonRpcRequest, McpCallResult, McpToolDef,
    fail_closed_server_request_reply, initialize_params,
};
use crate::process::disclaimed_command;

const STDERR_RING_CAPACITY: usize = 200;

struct StdioProcess {
    last_used: std::time::Instant,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicU64,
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

        let mut proc = Self {
            last_used: std::time::Instant::now(),
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: AtomicU64::new(1),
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
        let mut line =
            serde_json::to_string(&msg).map_err(|e| McpError::Protocol(e.to_string()))?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| McpError::Process(format!("stdin write failed: {e}")))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| McpError::Process(format!("stdin flush failed: {e}")))?;
        Ok(())
    }

    async fn rpc(&mut self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        // Nothing here acts: any lost exchange, a cut write included, may be tried again.
        let replied = match self.write_request(method, params).await {
            Ok(id) => self.read_response(id, method).await,
            Err(err) => Err(err),
        };
        match replied {
            Err(McpError::OutcomeUnknown(detail)) => Err(McpError::Process(detail)),
            other => other,
        }
    }

    /// Sends a request that may act upstream. Only a failed write is `Process`: the server
    /// never saw a whole line. Once it is written, a lost reply is `OutcomeUnknown`.
    async fn call_once(&mut self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let id = self.write_request(method, params).await?;
        self.read_response(id, method).await
    }

    async fn write_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<u64, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = JsonRpcRequest::new(id, method, super::ask_progress(method, params, id));
        let mut line =
            serde_json::to_string(&req).map_err(|e| McpError::Protocol(e.to_string()))?;
        line.push('\n');

        write_line(&mut self.stdin, line.as_bytes()).await?;
        Ok(id)
    }

    /// Reads until the reply to `id`. A lost reply is `OutcomeUnknown`, and so is silence: the
    /// route's silence window passing with neither the reply nor progress on this request.
    /// Other output, noise or notifications, does not count as being heard from.
    async fn read_response(&mut self, id: u64, method: &str) -> Result<Value, McpError> {
        use tokio::io::AsyncReadExt as _;
        let silence = self.silence;
        let silent = || {
            McpError::OutcomeUnknown(format!(
                "stdio MCP call '{method}' went silent for {}s",
                silence.as_secs()
            ))
        };
        let mut heard = tokio::time::Instant::now();
        let mut buf = String::new();
        loop {
            buf.clear();
            let limit = super::MAX_UPSTREAM_MESSAGE as u64 + 1;
            let mut limited = (&mut self.stdout).take(limit);
            let read = limited.read_line(&mut buf);
            let n = tokio::time::timeout_at(heard + silence, read)
                .await
                .map_err(|_| silent())?
                .map_err(|e| McpError::OutcomeUnknown(format!("stdout read failed: {e}")))?;
            if n == 0 {
                return Err(McpError::OutcomeUnknown(
                    "stdio MCP server closed stdout unexpectedly".to_owned(),
                ));
            }
            if n > super::MAX_UPSTREAM_MESSAGE {
                return Err(McpError::OutcomeUnknown(
                    "stdio MCP server wrote a line too long to read".to_owned(),
                ));
            }
            let trimmed = buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                // Ignore stray non-JSON stdout noise emitted by buggy MCP servers.
                continue;
            };
            if super::reports_progress(&msg, id) {
                heard = tokio::time::Instant::now();
                continue;
            }

            // Fail-closed on upstream server-initiated requests (`sampling/createMessage`, `roots/list`).
            if let (Some(srv_id), Some(srv_method)) =
                (msg.get("id"), msg.get("method").and_then(Value::as_str))
                && msg.get("result").is_none()
                && msg.get("error").is_none()
            {
                let deny = fail_closed_server_request_reply(srv_id, srv_method);
                if let Ok(mut deny_line) = serde_json::to_string(&deny) {
                    deny_line.push('\n');
                    // A child that stops reading cannot hold the call past its silence window.
                    let write = async {
                        let _ = self.stdin.write_all(deny_line.as_bytes()).await;
                        let _ = self.stdin.flush().await;
                    };
                    tokio::time::timeout_at(heard + silence, write)
                        .await
                        .map_err(|_| silent())?;
                }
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

struct Slot {
    config: RouteConfig,
    process: Arc<Mutex<Option<StdioProcess>>>,
}

impl Slot {
    fn matches(&self, cfg: &RouteConfig) -> bool {
        self.config.kind == cfg.kind
            && self.config.command == cfg.command
            && self.config.cwd == cfg.cwd
            && self.config.args == cfg.args
            && self.config.lifecycle == cfg.lifecycle
            && self.config.silence_secs == cfg.silence_secs
    }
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
}

impl StdioMcpPool {
    #[must_use]
    pub fn new(tool_cache_dir: PathBuf) -> Self {
        Self {
            processes: Mutex::default(),
            stderr_logs: Mutex::default(),
            tool_cache_dir,
        }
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
    ) -> Arc<Mutex<Option<StdioProcess>>> {
        let key = (route_key.to_owned(), session);
        let mut map = self.processes.lock().await;
        if let Some(slot) = map.get(&key)
            && slot.matches(cfg)
        {
            return slot.process.clone();
        }
        let process = Arc::new(Mutex::new(None));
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
        let shared = {
            let map = self.processes.lock().await;
            let slot = map.get(&(route_key.to_owned(), None))?;
            if !slot.matches(cfg) {
                return None;
            }
            slot.process.clone()
        };
        let mut guard = shared.try_lock().ok()?;
        if guard.as_mut().is_some_and(|p| !p.called && p.is_alive()) {
            guard.take()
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

    /// Lists all tools exposed by a `stdio` MCP server (follows `nextCursor` pagination).
    pub async fn list_tools(
        &self,
        route_key: &str,
        cfg: &RouteConfig,
    ) -> Result<Vec<McpToolDef>, McpError> {
        let ring = self.ring_for(route_key).await;
        if cfg.is_keep_alive() {
            let slot = self.slot_for(route_key, None, cfg).await;
            let mut guard = slot.lock().await;
            for attempt in 0..2 {
                let need_spawn = match guard.as_mut() {
                    Some(p) => !p.is_alive(),
                    None => true,
                };
                if need_spawn {
                    *guard = Some(
                        StdioProcess::spawn_and_init(route_key, cfg, Arc::clone(&ring)).await?,
                    );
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
            let mut proc = StdioProcess::spawn_and_init(route_key, cfg, ring).await?;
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
                    *guard = Some(match unused {
                        Some(process) => process,
                        None => {
                            StdioProcess::spawn_and_init(route_key, cfg, Arc::clone(&ring)).await?
                        }
                    });
                }
                let Some(proc) = guard.as_mut() else {
                    return Err(McpError::Process("stdio process slot empty".to_owned()));
                };
                proc.called = true;
                // Marked under the process lock: a call queued behind a sibling's write checks
                // again here whether its script may still send it.
                super::mark_dispatch()?;
                let result = proc.call_once("tools/call", Some(params.clone())).await;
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
            let mut proc = StdioProcess::spawn_and_init(route_key, cfg, ring).await?;
            if let Err(err) = super::mark_dispatch() {
                let _ = proc.child.kill().await;
                return Err(err);
            }
            let res = proc.call_once("tools/call", Some(params)).await;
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
        let slots: Vec<Arc<Mutex<Option<StdioProcess>>>> = {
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
            if let Ok(mut guard) = slot.try_lock()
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
        let slots: Vec<Arc<Mutex<Option<StdioProcess>>>> = {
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

const TOOL_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Serialize, Deserialize)]
struct ToolCache {
    fingerprint: String,
    tools: Vec<McpToolDef>,
}

/// Identifies what an `on-demand` server would launch: version, command, args, cwd, and the
/// resolved program's size + mtime (so upgrading the server binary invalidates the cache).
/// Writes a request line. Only a write that took no byte is `Process`: the server saw nothing.
/// Once any byte is in, a server decoding as it reads may have the whole request before the
/// newline, act on it and close stdin, so a later failure is `OutcomeUnknown`.
async fn write_line<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    line: &[u8],
) -> Result<(), McpError> {
    let mut written = 0;
    let failed = |written: usize, what: String| {
        if written == 0 {
            McpError::Process(what)
        } else {
            McpError::OutcomeUnknown(what)
        }
    };
    while written < line.len() {
        match w.write(&line[written..]).await {
            Ok(0) => return Err(failed(written, "stdin closed".to_owned())),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(failed(written, format!("stdin write failed: {e}"))),
        }
    }
    w.flush()
        .await
        .map_err(|e| McpError::OutcomeUnknown(format!("stdin flush failed: {e}")))
}

fn launch_fingerprint(cfg: &RouteConfig) -> String {
    let program = cfg.command.as_deref().unwrap_or_default();
    let resolved = if program.contains('/') {
        Some(PathBuf::from(program))
    } else {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(program))
                .find(|p| p.is_file())
        })
    };
    let binary = resolved
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| (m.len(), m.modified().ok()));
    let spec = format!(
        "{}\0{program}\0{:?}\0{:?}\0{binary:?}",
        env!("CARGO_PKG_VERSION"),
        cfg.args,
        cfg.cwd
    );
    blake3::hash(spec.as_bytes()).to_hex().to_string()
}

fn read_tool_cache(path: &Path, fingerprint: &str) -> Option<Vec<McpToolDef>> {
    let age = std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()?;
    if age > TOOL_CACHE_TTL {
        return None;
    }
    let cache: ToolCache = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (cache.fingerprint == fingerprint).then_some(cache.tools)
}

/// Best-effort atomic write; a failed write only means the next list launches the server again.
fn write_tool_cache(path: &Path, fingerprint: &str, tools: &[McpToolDef]) {
    let Some(dir) = path.parent() else { return };
    let Ok(bytes) = serde_json::to_vec(&ToolCache {
        fingerprint: fingerprint.to_owned(),
        tools: tools.to_vec(),
    }) else {
        return;
    };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    if std::fs::create_dir_all(dir).is_ok() && std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

async fn fetch_all_tools(proc: &mut StdioProcess) -> Result<Vec<McpToolDef>, McpError> {
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..32 {
        let params = match &cursor {
            Some(c) => Some(json!({ "cursor": c })),
            None => Some(json!({})),
        };
        let result = proc.rpc("tools/list", params).await?;
        let tools_val = result.get("tools").cloned().unwrap_or_else(|| json!([]));
        let page: Vec<McpToolDef> = serde_json::from_value(tools_val)
            .map_err(|e| McpError::Protocol(format!("invalid tools/list response: {e}")))?;
        all.extend(page);

        cursor = result
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }

    Ok(all)
}

#[cfg(test)]
mod write_tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    /// Accepts up to `room` bytes, then fails like a pipe whose reader closed.
    struct Closing {
        room: usize,
        took: usize,
    }

    impl tokio::io::AsyncWrite for Closing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.room - self.took);
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            self.took += n;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The server took the whole request but not its newline: it may have acted, so the call is
    /// never sent to a new process. Only a write that took nothing may be.
    #[tokio::test]
    async fn a_request_cut_before_its_newline_is_unknown() {
        let line = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\"}\n";
        let mut cut = Closing {
            room: line.len() - 1,
            took: 0,
        };
        let res = write_line(&mut cut, line).await;
        assert!(matches!(res, Err(McpError::OutcomeUnknown(_))), "{res:?}");

        let mut closed = Closing { room: 0, took: 0 };
        let res = write_line(&mut closed, line).await;
        assert!(matches!(res, Err(McpError::Process(_))), "{res:?}");

        let mut open = Closing {
            room: line.len(),
            took: 0,
        };
        assert!(write_line(&mut open, line).await.is_ok());
    }
}
