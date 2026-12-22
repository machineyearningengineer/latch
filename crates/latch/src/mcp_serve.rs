//! Aggregated stdio MCP server (`latch mcp serve [--compact] [--servers a,b,c]`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use latch_kernel::{RouteKey, RouteScope, ToolId, brand};
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;

use crate::config::{StatePaths, UserConfig};
use crate::custody::crypto::load_or_create_master_key;
use crate::daemon::ipc::{
    DataRequest, DataResponse, OUTCOME_UNKNOWN_CODE, is_daemon_alive, send_data,
};
use crate::pipe::mcp::extensions::{McpExtensions, load_lease_filtered_skills};
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, McpCallResult, SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::pipe::mcp::{McpError, McpRouter};
use crate::store::Store;
use crate::trust::{RepoManifest, compose_narrowing_scopes, verify_repo_if_present};

mod admission;
pub(crate) mod catalog;
mod limit;
mod modern;
pub(crate) mod schema;
mod skills;
use catalog::{Catalog, Dispatch};

use admission::{Admission, Refusal, Ticket};

/// Serves an aggregated MCP JSON-RPC 2.0 server over stdio.
///
/// Routes requests through the local daemon (`data.sock`) when running, or falls back
/// to an in-process [`McpRouter`] otherwise. Monotonically composes matching user `[scopes]`
/// in `~/.latch/config.toml`, optional `--profile <name>`, trusted repo `.config/latch.toml`
/// (or `latch.toml`), and `--servers`.
pub async fn run_mcp_stdio_server(
    paths: StatePaths,
    compact: bool,
    servers: Option<Vec<String>>,
    profile: Option<String>,
) -> Result<(), String> {
    serve(paths, compact, servers, profile, false).await
}

pub(crate) async fn serve(
    paths: StatePaths,
    compact: bool,
    servers: Option<Vec<String>>,
    profile: Option<String>,
    read_only: bool,
) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let trusted_repo = {
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        verify_repo_if_present(&store, &cwd).map_err(|e| e.to_string())?
    };

    let user_cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let mut scope_layers: Vec<&RepoManifest> = user_cfg.matching_scopes(&cwd);
    if let Some(profile_name) = profile.as_deref() {
        scope_layers.push(user_cfg.require_profile(profile_name)?);
    }
    if let Some(repo) = &trusted_repo {
        scope_layers.push(&repo.manifest);
    }
    let composed = compose_narrowing_scopes(&scope_layers, None)?;

    let repo_blocked: BTreeSet<String> = composed.blocked_tools;
    let repo_blocked_vec: Vec<String> = repo_blocked.iter().cloned().collect();

    // Intersect `--servers` with composed `[scopes]` ∩ `--profile` ∩ repo manifest routes.
    let effective_servers: Option<Vec<String>> = match (servers, composed.routes) {
        (Some(cli), Some(scoped)) => Some(cli.into_iter().filter(|r| scoped.contains(r)).collect()),
        (Some(cli), None) => Some(cli),
        (None, Some(scoped)) => Some(scoped),
        (None, None) => None,
    };

    let use_daemon = is_daemon_alive(&paths.data_sock).await;
    let local_router: Option<Arc<McpRouter>> = if use_daemon {
        None
    } else {
        let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
            .map_err(|e| e.to_string())?;
        Some(McpRouter::new(paths.clone(), key).map_err(|e| e.to_string())?)
    };
    let local_ext = McpExtensions::new();
    let allowed_set: Option<BTreeSet<String>> = effective_servers
        .as_ref()
        .map(|v| v.iter().cloned().collect());
    let lease_scope = match &effective_servers {
        Some(list) => RouteScope::Only(
            list.iter()
                .filter_map(|r| RouteKey::parse(r).ok())
                .collect(),
        ),
        None => RouteScope::All,
    };

    let serve = Arc::new(Serve {
        paths,
        read_only,
        published: std::sync::Mutex::default(),
        refresh: tokio::sync::Mutex::default(),
        waiting: Notify::default(),
        local_router,
        local_ext,
        compact,
        allowed_set,
        effective_servers,
        repo_blocked,
        repo_blocked_vec,
        lease_scope,
    });
    // Replies leave in the order they finish. Each carries its ticket, so its id stays taken
    // until the reply is written: a repeated request under it is refused, and a cancel still
    // finds it. A reply whose request was cancelled while it waited is dropped.
    let (out_tx, out_rx) = mpsc::channel::<(Value, Option<Ticket>)>(MAX_IN_FLIGHT);
    let mut writer = admission::spawn_writer(out_rx);

    let late = tokio::spawn(Arc::clone(&serve).announce_late_routes(out_tx.clone()));

    let admission = Admission::new(MAX_IN_FLIGHT);
    let mut handlers = JoinSet::new();
    let mut stdin = admission::stdin_lines();
    let mut legacy_session = false;
    let mut writer_done = false;

    loop {
        // Nobody can read a reply once stdout fails: take on no more work. Checked first, so a
        // line already waiting never wins over a failed writer.
        let line = tokio::select! {
            biased;
            _ = &mut writer => {
                writer_done = true;
                break;
            }
            line = stdin.recv() => line,
        };
        let Some(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // A notification gets no reply. Only `notifications/cancelled` changes anything.
        let Some(id) = msg.get("id").cloned() else {
            if method == "notifications/cancelled" {
                admission.cancel(&params["requestId"]);
            }
            continue;
        };
        // Every reply echoes the id. A long one could push a call's reply, an unknown outcome
        // included, past the reply bound, so nothing runs under it.
        if serde_json::to_string(&id).map_or(true, |text| text.len() > MAX_ID_BYTES) {
            let refusal = rpc_error(&Value::Null, -32600, "Request id too long.");
            if out_tx.send((refusal, None)).await.is_err() {
                break;
            }
            continue;
        }
        let ticket = match admission.admit_after_write(&id).await {
            Ok(ticket) => ticket,
            Err(refusal) => {
                let (code, message) = match refusal {
                    Refusal::Full => (-32000, "too many requests in flight; retry later"),
                    _ => (-32600, "request id already in flight"),
                };
                if out_tx
                    .send((rpc_error(&id, code, message), None))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
        };
        // Negotiation depends on the order of admitted messages, so it stays in this loop.
        // The writer may have failed while this line was read.
        if writer.is_finished() {
            writer_done = true;
            break;
        }
        let negotiated = modern::negotiate(&id, &method, &params, legacy_session);
        legacy_session |= method == "initialize";
        let shown = serve.published();

        let serve = Arc::clone(&serve);
        let out = out_tx.clone();
        handlers.spawn(async move {
            let (reply, announce) = serve
                .answer(&id, &method, &params, negotiated, shown, legacy_session)
                .await;
            if !ticket.cancelled() {
                let _ = out.send((reply, Some(ticket))).await;
            }
            if announce && legacy_session {
                let _ = out.send((list_changed(), None)).await;
            }
        });
        while handlers.try_join_next().is_some() {}
    }

    // The client closed stdin, or stdout failed. Finish what was already asked, then stop.
    while handlers.join_next().await.is_some() {}
    // It holds a sender, and the writer ends once every sender is gone.
    late.abort();
    let _ = late.await;
    drop(out_tx);
    if !writer_done {
        let _ = writer.await;
    }
    if let Some(router) = &serve.local_router {
        // A hung server must not keep the session alive after its client has gone.
        let _ = tokio::time::timeout(Duration::from_secs(5), router.shutdown()).await;
    }
    Ok(())
}

/// Most requests one client may have in flight; past it, a request is refused at once so the
/// loop keeps reading cancellations.
const MAX_IN_FLIGHT: usize = 64;

/// One client's view: its routes, its blocked tools, and where calls run.
struct Serve {
    paths: StatePaths,
    read_only: bool,
    /// The tools this client was last shown. A request takes it when admitted, so a call is
    /// checked against the catalog as it stood when the call arrived.
    published: std::sync::Mutex<Published>,
    /// Serializes fetching the catalog; reading `published` never waits on it. Holds whether
    /// the operator was told that the daemon is older than this client.
    refresh: tokio::sync::Mutex<bool>,
    /// Woken when a catalog is published with a route missing.
    waiting: Notify,
    local_router: Option<Arc<McpRouter>>,
    local_ext: McpExtensions,
    compact: bool,
    allowed_set: Option<BTreeSet<String>>,
    effective_servers: Option<Vec<String>>,
    repo_blocked: BTreeSet<String>,
    repo_blocked_vec: Vec<String>,
    lease_scope: RouteScope,
}

#[derive(Default)]
struct Published {
    catalog: Option<Arc<Catalog>>,
    /// `None` once a call shows the catalog is out of date, or while a route is missing from it.
    loaded_at: Option<Instant>,
}

/// A catalog, and the tools in it that the client has not seen since they changed. Taken
/// together, so a search still running never clears a tool for a call admitted before it.
#[derive(Clone)]
struct Shown {
    catalog: Arc<Catalog>,
    changed: Arc<BTreeSet<String>>,
}

impl Serve {
    fn state(&self) -> std::sync::MutexGuard<'_, Published> {
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn published(&self) -> Option<Shown> {
        let catalog = self.state().catalog.clone()?;
        let changed = catalog.changed();
        Some(Shown { catalog, changed })
    }

    async fn fetch(&self) -> Result<Found, String> {
        fetch_all_visible_tools(
            &self.paths,
            self.local_router.as_ref(),
            self.allowed_set.as_ref(),
            &self.repo_blocked,
        )
        .await
    }

    /// Fetches and publishes the catalog. Returns whether what it lists changed. On failure the
    /// last one stays: a call checked against it is checked again where it runs.
    async fn renew(&self, compact: bool, warned_old_daemon: &mut bool) -> Result<bool, String> {
        let (tools, unavailable) = self.fetch().await.inspect_err(|_| {
            self.state().loaded_at = None;
        })?;
        let unavailable = unavailable.unwrap_or_else(|| {
            if !std::mem::replace(warned_old_daemon, true) {
                eprintln!(
                    "latch: the running daemon is older than this client and does not pass on read-only or destructive hints. Run latch up --restart when idle."
                );
            }
            Vec::new()
        });
        let old = self.published().map(|shown| shown.catalog);
        let fresh = Catalog::renew(old.as_deref(), tools, unavailable, compact, self.read_only);
        report(old.as_deref(), &fresh);
        let relisted = old.is_some_and(|old| old.listed != fresh.listed);
        let mut state = self.state();
        state.loaded_at = fresh.unavailable.is_empty().then(Instant::now);
        state.catalog = Some(Arc::new(fresh));
        Ok(relisted)
    }

    /// Looks for routes that were still starting, and tells the client when one changes what
    /// is listed. It only looks: the client's next `tools/list` or search renews the catalog.
    async fn announce_late_routes(self: Arc<Self>, out: mpsc::Sender<(Value, Option<Ticket>)>) {
        loop {
            self.waiting.notified().await;
            for _ in 0..LATE_CHECKS {
                tokio::time::sleep(LATE_CHECK_EVERY).await;
                if self
                    .published()
                    .is_none_or(|s| s.catalog.unavailable.is_empty())
                {
                    break;
                }
                let Ok((tools, Some(missing))) = self.fetch().await else {
                    continue;
                };
                let Some(Shown { catalog: old, .. }) = self.published() else {
                    break;
                };
                let now = Catalog::renew(Some(&old), tools, missing, old.compact, self.read_only);
                if now.listed != old.listed {
                    if out.send((list_changed(), None)).await.is_err() {
                        return;
                    }
                    break;
                }
            }
        }
    }

    /// The reply, and whether the client should be told that the tool list changed.
    /// `admitted` is the catalog published when the request was admitted.
    async fn answer(
        &self,
        id: &Value,
        method: &str,
        params: &Value,
        negotiated: Result<Option<modern::Modern>, Value>,
        admitted: Option<Shown>,
        legacy_session: bool,
    ) -> (Value, bool) {
        let paths = &self.paths;
        let local_router = &self.local_router;
        let compact = self.compact;
        let read_only = self.read_only;
        let allowed_set = &self.allowed_set;
        let effective_servers = &self.effective_servers;
        let repo_blocked = &self.repo_blocked;
        let repo_blocked_vec = &self.repo_blocked_vec;
        let lease_scope = &self.lease_scope;
        let task_sock = local_router.is_none().then_some(paths.data_sock.as_path());
        let ext_ref = local_router
            .as_ref()
            .map_or(&self.local_ext, |r| r.extensions());
        let id = id.clone();
        let params = params.clone();

        let (era, mut early) = match negotiated {
            Ok(Some(era)) => {
                let early = modern::handle(&id, method, &params, task_sock).await;
                (Some(era), early)
            }
            Ok(None) => (None, None),
            Err(reply) => (None, Some(reply)),
        };
        let tasks = era.as_ref().is_some_and(|era| era.tasks);

        // One catalog per connection: fetched once, renewed by `tools/list`. A call uses the
        // catalog as it stood when the call was admitted, whatever a later `tools/list` renews.
        let mut view = admitted;
        if compact
            && method == "tools/call"
            && view.is_none()
            && early.is_none()
            && let Err(why) = catalog::check_wrapper(&params, read_only)
        {
            early = Some(rpc_error(&id, -32602, &why));
        }
        // A model can search but cannot ask for `tools/list`, so searching renews an old view.
        let searching = method == "tools/call"
            && view.as_ref().is_some_and(|shown| shown.catalog.compact)
            && catalog::starts_search(&params);
        let outdated = || searching && stale(self.state().loaded_at);
        let mut announce = false;
        if early.as_ref().is_none_or(|r| r.get("error").is_none())
            && matches!(
                method,
                "initialize" | "server/discover" | "tools/list" | "tools/call"
            )
            && (view.is_none() || method == "tools/list" || outdated())
        {
            let mut warned_old_daemon = self.refresh.lock().await;
            // Another request may have fetched it while this one waited.
            if self.published().is_none() || method == "tools/list" || outdated() {
                match self
                    .renew(compact || searching, &mut warned_old_daemon)
                    .await
                {
                    Ok(relisted) => announce = searching && relisted,
                    Err(e) => early = Some(rpc_error(&id, -32000, &e)),
                }
            }
            view = self.published();
            if legacy_session
                && let Some(shown) = &view
                && !shown.catalog.unavailable.is_empty()
            {
                self.waiting.notify_one();
            }
        }
        let view = view.unwrap_or_else(|| Shown {
            catalog: Arc::default(),
            changed: Arc::default(),
        });
        let changed = &view.changed;
        let view = view.catalog.as_ref();
        let reply = if let Some(reply) = early {
            reply
        } else {
            match method {
                "initialize" => {
                    let requested_ver = params
                        .get("protocolVersion")
                        .and_then(Value::as_str)
                        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                        .unwrap_or(DEFAULT_INIT_PROTOCOL_VERSION);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": requested_ver,
                            "capabilities": McpExtensions::capabilities_json(),
                            "serverInfo": {
                                "name": brand::APP_NAME,
                                "version": env!("CARGO_PKG_VERSION")
                            }
                        }
                    })
                }
                "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                "tools/list" => json!({"jsonrpc":"2.0","id":id,"result":{"tools":view.listed}}),
                "tools/call" => {
                    handle_tools_call(
                        paths,
                        local_router.as_ref(),
                        compact,
                        read_only,
                        view,
                        changed,
                        allowed_set.as_ref(),
                        effective_servers.as_deref(),
                        repo_blocked,
                        repo_blocked_vec,
                        &id,
                        &params,
                        tasks,
                    )
                    .await
                }
                "io.modelcontextprotocol/events/list" | "events/list" => {
                    let route = params.get("route").and_then(Value::as_str);
                    let topic = params.get("topic").and_then(Value::as_str);
                    let limit = params
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(50);
                    let events = ext_ref.list_events(route, topic, limit).await;
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "events": events } })
                }
                "io.modelcontextprotocol/events/poll" | "events/poll" => {
                    let cursor = params.get("cursor").and_then(Value::as_u64).unwrap_or(0);
                    let route = params.get("route").and_then(Value::as_str);
                    let wait_ms = params.get("waitMs").and_then(Value::as_u64).unwrap_or(0);
                    let events = ext_ref
                        .poll_events(cursor, route, Duration::from_millis(wait_ms))
                        .await;
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "events": events } })
                }
                "io.modelcontextprotocol/events/subscriptions/listen"
                | "events/subscriptions/listen" => {
                    let topic = params
                        .get("topic")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let route = params
                        .get("route")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let sub = ext_ref.subscribe(topic, route).await;
                    json!({ "jsonrpc": "2.0", "id": id, "result": sub })
                }
                "skills/list" | "skills/get" | "resources/list" | "resources/read" => {
                    let mut skills = match &local_router {
                        Some(r) => r.list_skills(lease_scope).await,
                        None => {
                            let cfg = UserConfig::load(&paths.config_file).unwrap_or_default();
                            load_lease_filtered_skills(
                                &paths.root.join("skills"),
                                &cfg,
                                lease_scope,
                            )
                        }
                    };
                    if !repo_blocked.is_empty() {
                        skills.retain(|sk| {
                            !sk.required_tools
                                .iter()
                                .any(|t| is_repo_blocked_tool(repo_blocked, t, t))
                        });
                    }
                    if method == "skills/list" && era.is_none() {
                        json!({ "jsonrpc": "2.0", "id": id, "result": { "skills": skills } })
                    } else {
                        skills::reply(&id, method, &params, &paths.root.join("skills"), skills)
                    }
                }
                other => rpc_error(&id, -32601, &format!("unsupported method '{other}'")),
            }
        };
        let mut reply = reply;
        if matches!(method, "initialize" | "server/discover") && reply["result"].is_object() {
            reply["result"]["instructions"] = json!(view.instructions());
        }
        if method == "initialize" && reply["result"].is_object() {
            reply["result"]["capabilities"]["tools"] = json!({ "listChanged": true });
        }
        if reply["error"]["message"]
            .as_str()
            .is_some_and(|why| why.contains("Tool definition changed"))
        {
            self.state().loaded_at = None;
            announce |= !view.compact;
        }
        if matches!(method, "tools/call" | "tasks/get") {
            limit::bound(&mut reply);
        }
        let reply = if era.is_some() {
            modern::decorate(reply)
        } else {
            reply
        };
        (reply, announce)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tools_call(
    paths: &StatePaths,
    local_router: Option<&Arc<McpRouter>>,
    compact: bool,
    read_only: bool,
    catalog: &Catalog,
    changed: &BTreeSet<String>,
    allowed_set: Option<&BTreeSet<String>>,
    allowed_slice: Option<&[String]>,
    repo_blocked: &BTreeSet<String>,
    repo_blocked_vec: &[String],
    id: &Value,
    params: &Value,
    tasks: bool,
) -> Value {
    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if compact
        && !read_only
        && tool_name == "eval"
        && args.as_object().is_some_and(|o| o.len() == 1)
    {
        let Some(script) = args.get("script").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "eval requires string argument 'script'");
        };
        return match run_eval_luau(paths, local_router, script, allowed_slice, repo_blocked_vec)
            .await
        {
            Ok(val) => {
                let text = serde_json::to_string(&val).unwrap_or_else(|_| "null".to_owned());
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": val,
                        "isError": false
                    }
                })
            }
            Err(EvalFailed::Unknown(reason)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": McpCallResult::outcome_unknown(&reason)
            }),
            Err(EvalFailed::Error(e)) => rpc_error(id, -32000, &e),
        };
    }

    let (wire_target, call_args, selection) =
        match catalog.resolve(tool_name, args, compact, changed) {
            Ok(Dispatch::Call(target, args, selection)) => (target, args, selection),
            Err(why) => return rpc_error(id, -32602, &why),
            Ok(Dispatch::Search(result)) => return json!({"jsonrpc":"2.0","id":id,"result":result}),
        };
    let Ok(tool_id) = ToolId::parse_wire(&wire_target) else {
        return rpc_error(
            id,
            -32602,
            &format!("expected '<route>__<tool>', got '{wire_target}'"),
        );
    };

    if let Some(allow) = allowed_set
        && !allow.contains(tool_id.route().as_str())
    {
        return rpc_error(
            id,
            -32602,
            &format!(
                "route '{}' is not enabled in this server session",
                tool_id.route()
            ),
        );
    }

    if is_repo_blocked_tool(repo_blocked, &tool_id.wire_name(), tool_id.tool().as_str()) {
        return rpc_error(
            id,
            -32000,
            &format!(
                "tool '{}' is hidden/blocked by repository policy",
                tool_id.wire_name()
            ),
        );
    }

    match call_tool(
        paths,
        local_router,
        &tool_id,
        call_args,
        selection,
        std::env::var("ACP_SESSION_TAG").ok().or_else(|| {
            params["_meta"]["org.job-harness/acp-session"]
                .as_str()
                .map(str::to_owned)
        }),
        tasks,
    )
    .await
    {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err(e) => rpc_error(id, -32000, &e),
    }
}

fn is_repo_blocked_tool(blocked: &BTreeSet<String>, wire_name: &str, bare_tool: &str) -> bool {
    blocked.contains(wire_name)
        || blocked.contains(bare_tool)
        || ToolId::parse_wire(wire_name).is_ok_and(|id| blocked.contains(id.tool().as_str()))
}

fn list_changed() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})
}

/// A route that was still starting is looked for this often, for a minute, so the client
/// hears when it arrives.
const LATE_CHECK_EVERY: Duration = Duration::from_secs(5);
const LATE_CHECKS: u8 = 12;

/// How long a search trusts the last discovery. The router keeps its own cache as long.
const CATALOG_AGE: Duration = Duration::from_secs(60);

fn stale(loaded_at: Option<Instant>) -> bool {
    loaded_at.is_none_or(|at| at.elapsed() > CATALOG_AGE)
}

/// Tells the operator what this session leaves out, once per change.
fn report(old: Option<&Catalog>, fresh: &Catalog) {
    if old.is_none_or(|old| old.hidden != fresh.hidden) {
        for (tool, why) in &fresh.hidden {
            eprintln!("latch: {tool} is hidden: {why}");
        }
    }
    if old.is_none_or(|old| old.unavailable != fresh.unavailable) {
        for route in &fresh.unavailable {
            eprintln!("latch: {route} did not list its tools");
        }
    }
}

type Found = (
    Vec<crate::pipe::mcp::NamespacedTool>,
    // Routes that did not answer. `None` from a daemon too old to say.
    Option<Vec<String>>,
);

async fn fetch_all_visible_tools(
    paths: &StatePaths,
    local_router: Option<&Arc<McpRouter>>,
    allowed_set: Option<&BTreeSet<String>>,
    repo_blocked: &BTreeSet<String>,
) -> Result<Found, String> {
    let (mut tools, unavailable) = if let Some(router) = local_router {
        let (tools, unavailable) = router.discover("", None, allowed_set).await;
        (tools, Some(unavailable))
    } else {
        // Use existing single-route IPC even with an older daemon. An empty scope
        // performs no discovery at all.
        let routes = match allowed_set {
            Some(allowed) => allowed.iter().cloned().map(Some).collect::<Vec<_>>(),
            None => vec![None],
        };
        let replies = futures_util::future::try_join_all(routes.into_iter().map(|route| async {
            let request = DataRequest::SearchTools {
                query: String::new(),
                route,
            };
            match send_data(&paths.data_sock, &request).await {
                Ok(DataResponse::Tools { tools, unavailable }) => Ok((tools, unavailable)),
                Ok(DataResponse::Error { message, .. }) => Err(message),
                Ok(_) => Err("unexpected daemon response".to_owned()),
                Err(e) => Err(e.to_string()),
            }
        }))
        .await?;
        let mut tools = Vec::new();
        let mut unavailable = Some(Vec::new());
        for (found, missing) in replies {
            tools.extend(found);
            unavailable = unavailable.zip(missing).map(|(mut all, more)| {
                all.extend(more);
                all
            });
        }
        (tools, unavailable)
    };
    if let Some(allow) = allowed_set {
        tools.retain(|t| allow.contains(&t.route));
    }
    if !repo_blocked.is_empty() {
        tools.retain(|t| !is_repo_blocked_tool(repo_blocked, &t.wire_name, &t.tool));
    }
    Ok((tools, unavailable))
}

async fn call_tool(
    paths: &StatePaths,
    local_router: Option<&Arc<McpRouter>>,
    target: &ToolId,
    arguments: Value,
    selection: String,
    acp_session: Option<String>,
    tasks: bool,
) -> Result<Value, String> {
    let route = target.route().as_str();
    let tool = target.tool().as_str();
    if let Some(router) = local_router {
        let result = router
            .call_with_context(
                route,
                tool,
                arguments,
                acp_session.as_deref(),
                Some(&selection),
            )
            .await
            .map_err(|e| e.to_string())?;
        return serde_json::to_value(result).map_err(|e| e.to_string());
    }
    if tasks {
        let request = DataRequest::StartTask {
            selection: Some(selection.clone()),
            acp_session: acp_session.clone(),
            route: route.to_owned(),
            tool: tool.to_owned(),
            arguments: arguments.clone(),
        };
        if let Some(result) = modern::start_task(&paths.data_sock, request).await? {
            return Ok(result);
        }
    }
    let reply = send_data(
        &paths.data_sock,
        &DataRequest::CallTool {
            selection: Some(selection),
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

async fn run_eval_luau(
    paths: &StatePaths,
    local_router: Option<&Arc<McpRouter>>,
    script: &str,
    allowed_slice: Option<&[String]>,
    blocked_tools: &[String],
) -> Result<Value, EvalFailed> {
    let allowed_routes = allowed_slice.map(<[String]>::to_vec);
    let blocked_vec = blocked_tools.to_vec();
    if let Some(router) = local_router {
        return router
            .eval_luau(script, allowed_routes, blocked_vec)
            .await
            .map_err(|e| match e {
                McpError::OutcomeUnknown(reason) => EvalFailed::Unknown(reason),
                other => EvalFailed::Error(other.to_string()),
            });
    }
    let reply = send_data(
        &paths.data_sock,
        &DataRequest::EvalLuau {
            script: script.to_owned(),
            allowed_routes,
            blocked_tools: blocked_vec,
        },
    )
    .await;
    match reply {
        Ok(DataResponse::EvalResult { value }) => Ok(value),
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
enum EvalFailed {
    Unknown(String),
    Error(String),
}

/// Longest request id, as JSON, a request may carry.
const MAX_ID_BYTES: usize = 256;

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_repo_block_covers_a_route_ending_in_an_underscore() {
        let blocked = BTreeSet::from(["b".to_owned()]);
        for wire in ["a__b", "a___b"] {
            assert!(is_repo_blocked_tool(&blocked, wire, wire), "{wire}");
        }
        assert!(!is_repo_blocked_tool(&blocked, "a___c", "a___c"));
    }
}
