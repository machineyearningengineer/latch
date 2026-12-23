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
use crate::daemon::ipc::{DataRequest, DataResponse, is_daemon_alive, send_data};
use crate::pipe::mcp::McpRouter;
use crate::pipe::mcp::events::Refused;
use crate::pipe::mcp::extensions::{McpExtensions, load_lease_filtered_skills};
use crate::pipe::mcp::progress;
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, McpCallResult, SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::store::Store;
use crate::trust::{RepoManifest, compose_narrowing_scopes, verify_repo_if_present};

mod admission;
mod backend;
use backend::{EvalFailed, SessionLink};
pub(crate) mod catalog;
mod discovery;
mod events;
pub(crate) mod handover;
mod input;
mod limit;
mod modern;
mod output;
pub(crate) mod schema;
mod skills;
use catalog::{Catalog, Dispatch, Seen};

use admission::{Admission, Carried, Out, Refusal};
use discovery::{Published, Shown, list_changed, stale};
use handover::{Handover, State};
use input::Input;
use output::{Output, progress_to};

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
    // Set when this process ran an older build until now, for the same client.
    let resumed = State::take()?;
    let (effective_servers, repo_blocked) = match &resumed {
        Some(state) => (
            state.servers.clone(),
            state.blocked.iter().cloned().collect(),
        ),
        None => compose_scope(&paths, servers, profile)?,
    };
    let repo_blocked_vec: Vec<String> = repo_blocked.iter().cloned().collect();
    // Resumed, this session is the daemon's, even if the daemon is itself switching builds.
    let use_daemon = resumed.is_some() || is_daemon_alive(&paths.data_sock).await;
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

    let (held, mut legacy_session, shown_compact, seen) = match resumed {
        Some(state) => (
            state.session,
            state.legacy_session,
            state.compact,
            state.seen,
        ),
        None => (None, false, None, Seen::new()),
    };
    let link = match held {
        Some(held) => SessionLink::resume(&paths, effective_servers.as_ref(), held).await?,
        None => {
            SessionLink::open(
                &paths,
                local_router.as_ref(),
                effective_servers.as_ref(),
                &lease_scope,
            )
            .await?
        }
    };
    // The new build may list the tools this client was shown differently.
    let relist = legacy_session && shown_compact.is_some();
    let serve = Arc::new(Serve {
        paths,
        read_only,
        link,
        published: std::sync::Mutex::new(Published::resumed(seen)),
        refresh: tokio::sync::Mutex::default(),
        waiting: Notify::default(),
        local_router,
        local_ext,
        compact,
        shown_compact,
        allowed_set,
        effective_servers,
        repo_blocked,
        repo_blocked_vec,
        lease_scope,
    });
    let mut output = Output::start(&serve);
    if relist {
        let _ = output.replies.send((list_changed(), None)).await;
    }
    let admission = Admission::new(MAX_IN_FLIGHT);
    let mut handlers = JoinSet::new();
    let mut streams = JoinSet::new();
    // Set while this process switches builds, to end the open streams.
    let end_streams = tokio::sync::watch::Sender::new(false);
    let mut stdin = Input::start().map_err(|e| e.to_string())?;
    let mut handover = Handover::watch(serve.local_router.is_none() && stdin.pausable());

    loop {
        // Nobody can read a reply once stdout fails: take on no more work. Checked first, so a
        // line already waiting never wins over a failed writer.
        let line = tokio::select! {
            biased;
            _ = &mut output.writer => break,
            build = handover.ready(&admission) => {
                handover.postpone(Duration::from_secs(1));
                if let Err(why) = serve.link.may_hand_over().await {
                    handover.failed(&why);
                    continue;
                }
                // Anything the client has just sent is handled first.
                if !stdin.pause().await.map_err(|e| e.to_string())? {
                    continue;
                }
                while handlers.join_next().await.is_some() {}
                // Each ends as if its server had closed it. The client opens it again, on the
                // new build, from its last cursor.
                end_streams.send_replace(true);
                let written = tokio::time::timeout(STREAMS_END, admission.quiet(false)).await;
                end_streams.send_replace(false);
                // A client that has stopped reading may be waiting to be read itself.
                if written.is_err() {
                    handover.failed("the client is not reading its messages");
                    stdin.resume().map_err(|e| e.to_string())?;
                    continue;
                }
                while streams.join_next().await.is_some() {}
                if !output.finish().await {
                    return Ok(());
                }
                let Err(why) = serve.switch(&build, legacy_session).await;
                handover.failed(&why);
                output = Output::start(&serve);
                stdin.resume().map_err(|e| e.to_string())?;
                continue;
            }
            line = stdin.next() => line,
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
            if output.replies.send((refusal, None)).await.is_err() {
                break;
            }
            continue;
        }
        let stream = events::is_stream(&method);
        let mut ticket = match admission.admit_after_write(&id, stream).await {
            Ok(ticket) => ticket,
            Err(refusal) => {
                let refused = match refusal {
                    Refusal::Full if stream => events::refused(&id, Refused::too_many_streams()),
                    Refusal::Full => {
                        rpc_error(&id, -32000, "too many requests in flight; retry later")
                    }
                    _ => rpc_error(&id, -32600, "request id already in flight"),
                };
                if output.replies.send((refused, None)).await.is_err() {
                    break;
                }
                continue;
            }
        };
        // Negotiation depends on the order of admitted messages, so it stays in this loop.
        // The writer may have failed while this line was read.
        if output.writer.is_finished() {
            break;
        }
        let negotiated = modern::negotiate(&id, &method, &params, legacy_session);
        legacy_session |= method == "initialize";
        let shown = serve.published();

        let serve = Arc::clone(&serve);
        let out = output.replies.clone();
        let tracked = id.clone();
        if stream {
            let work = streams.spawn(events::answer_stream(
                serve,
                id,
                params,
                negotiated,
                out,
                ticket,
                end_streams.subscribe(),
            ));
            admission.track(&tracked, work);
            while streams.try_join_next().is_some() {}
            continue;
        }
        let reporter = progress_to(&params, &output.notes);
        let work = handlers.spawn(async move {
            // Answered or cancelled, the request reports nothing more, queued reports included.
            let ending = reporter.as_ref().map(progress::Reporter::ending);
            let answering = serve.answer(&id, &method, &params, negotiated, shown, legacy_session);
            let (reply, announce, received) = progress::scope(reporter, answering).await;
            drop(ending);
            if !received.is_empty() {
                ticket.on_delivery(serve.deliver(received));
            }
            if !ticket.cancelled() {
                let _ = out.send((reply, Some(Carried::Reply(ticket)))).await;
            }
            if announce && legacy_session {
                let _ = out.send((list_changed(), None)).await;
            }
        });
        admission.track(&tracked, work);
        while handlers.try_join_next().is_some() {}
    }

    // The client closed stdin, or stdout failed. Finish what was already asked, then stop.
    // A stream ends only when its client closes it, so its client leaving does.
    streams.shutdown().await;
    while handlers.join_next().await.is_some() {}
    serve.link.flush().await;
    output.finish().await;
    if let Some(router) = &serve.local_router {
        // A hung server must not keep the session alive after its client has gone.
        // A credential refresh the client's cancel left running still stores its result.
        use crate::custody::refresh::{REFRESH_DRAIN, close_refreshes};
        // A cancel the client sent just before it left still goes out.
        crate::pipe::mcp::http::drain_cancels(crate::pipe::mcp::http::CANCEL_WAIT).await;
        if !close_refreshes(REFRESH_DRAIN).await {
            eprintln!("warning: a token refresh was still running when latch stopped");
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            serve.link.end(router).await;
            router.shutdown().await;
        })
        .await;
    }
    Ok(())
}

/// The routes a new client may use (all if `None`), and the tools its repo and scopes block.
fn compose_scope(
    paths: &StatePaths,
    servers: Option<Vec<String>>,
    profile: Option<String>,
) -> Result<(Option<Vec<String>>, BTreeSet<String>), String> {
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

    // Intersect `--servers` with composed `[scopes]` ∩ `--profile` ∩ repo manifest routes.
    let effective_servers = match (servers, composed.routes) {
        (Some(cli), Some(scoped)) => Some(cli.into_iter().filter(|r| scoped.contains(r)).collect()),
        (Some(cli), None) => Some(cli),
        (None, Some(scoped)) => Some(scoped),
        (None, None) => None,
    };
    Ok((effective_servers, composed.blocked_tools))
}

/// Most requests one client may have in flight; past it, a request is refused at once so the
/// loop keeps reading cancellations.
const MAX_IN_FLIGHT: usize = 64;

/// How long the client has to take what its event streams still send before a switch.
const STREAMS_END: Duration = Duration::from_secs(5);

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
    /// This session's principal: its own key and the lease delegated to it.
    link: SessionLink,
    local_ext: McpExtensions,
    compact: bool,
    /// How the last build of this process showed its catalog, if it did.
    shown_compact: Option<bool>,
    allowed_set: Option<BTreeSet<String>>,
    effective_servers: Option<Vec<String>>,
    repo_blocked: BTreeSet<String>,
    repo_blocked_vec: Vec<String>,
    lease_scope: RouteScope,
}

impl Serve {
    /// Runs the installed build in this process, for the same client and session. Returns only
    /// if it could not. Nothing may be in flight, and every reply written.
    async fn switch(
        &self,
        build: &crate::daemon::update::Approved,
        legacy_session: bool,
    ) -> Result<std::convert::Infallible, String> {
        let session = self.link.hand_over().await?;
        let state = State {
            session,
            legacy_session,
            servers: self.effective_servers.clone(),
            blocked: self.repo_blocked_vec.clone(),
            compact: self
                .published()
                .map(|shown| shown.catalog.compact)
                .or(self.shown_compact),
            seen: self.state().seen(),
        };
        state.exec(build)
    }

    /// The reply, whether the client should be told that the tool list changed, and the tool
    /// definitions the client has once it reads the reply.
    /// `admitted` is the catalog published when the request was admitted.
    async fn answer(
        &self,
        id: &Value,
        method: &str,
        params: &Value,
        negotiated: Result<Option<modern::Modern>, Value>,
        admitted: Option<Shown>,
        legacy_session: bool,
    ) -> (Value, bool, Seen) {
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
        // The first call to a new build names tools as the last one listed them.
        let shown_compact = self
            .shown_compact
            .filter(|_| method == "tools/call" && view.is_none());
        if compact
            && shown_compact != Some(false)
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
                let layout = match shown_compact {
                    Some(true) => catalog::Layout::Compact,
                    Some(false) => catalog::Layout::Direct,
                    None => (compact || searching).into(),
                };
                match self.renew(layout, &mut warned_old_daemon).await {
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
        let mut view = view.unwrap_or_else(Shown::empty);
        if method == "tools/call" {
            view.arrived().await;
        }
        let seen = &view.seen;
        let mut received = Seen::new();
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
                "tools/list" => {
                    received = view.listing();
                    json!({"jsonrpc":"2.0","id":id,"result":{"tools":view.listed}})
                }
                "tools/call" => {
                    handle_tools_call(
                        paths,
                        local_router.as_ref(),
                        &self.link,
                        compact,
                        read_only,
                        view,
                        seen,
                        &mut received,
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
                "events/list" if era.is_some() => self.list_events(&id).await,
                "events/poll" if params["name"].is_string() => self.poll_events(&id, &params).await,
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
        if matches!(method, "tools/call" | "tasks/get") && !limit::bound(&mut reply) {
            received.clear();
        }
        let reply = if era.is_some() {
            modern::decorate(reply)
        } else {
            reply
        };
        (reply, announce, received)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tools_call(
    paths: &StatePaths,
    local_router: Option<&Arc<McpRouter>>,
    link: &SessionLink,
    compact: bool,
    read_only: bool,
    catalog: &Catalog,
    seen: &Seen,
    received: &mut Seen,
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
        let acp = crate::pipe::mcp::caller_meta::acp_session(params);
        let blocked = repo_blocked_vec;
        return match backend::run_eval_luau(
            paths,
            local_router,
            link,
            script,
            allowed_slice,
            blocked,
            acp,
            seen,
        )
        .await
        {
            Ok((val, shown)) => {
                *received = shown;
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

    let (wire_target, call_args, selection) = match catalog.resolve(tool_name, args, compact, seen)
    {
        Ok(Dispatch::Call(target, args, selection)) => (target, args, selection),
        Err(why) => return rpc_error(id, -32602, &why),
        Ok(Dispatch::Search(result, shown)) => {
            *received = shown;
            return json!({"jsonrpc":"2.0","id":id,"result":result});
        }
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

    match backend::call_tool(
        paths,
        local_router,
        link,
        &tool_id,
        call_args,
        selection,
        crate::pipe::mcp::caller_meta::acp_session(params),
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
