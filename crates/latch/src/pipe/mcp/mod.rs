//! Unified multi-version MCP router enforcing `AuthorizedHop`, `hide` filtering, and compact mode.

mod call;
pub(crate) mod caller_meta;
#[cfg(test)]
mod catalog_tests;
mod discovery;
pub mod eval;
mod eval_host;
pub mod events;
pub mod extensions;
pub mod http;
mod listing;
pub mod progress;
pub mod protocol;
#[cfg(test)]
mod revoke_tests;
pub mod session;
pub mod stdio;
pub mod tasks;
mod ungated;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use latch_kernel::{
    AuthorizeError, AuthorizedHop, EvalContext, RequestTarget, RouteKey, RouteScope, ToolId,
    ToolName, Verdict,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use thiserror::Error;
use tokio::sync::RwLock;

use crate::browser::provider::{ProviderKey, leases::LeaseIssuer};
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::CustodyError;
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::RefreshCoordinator;
use crate::gate::GateBroker;
use crate::pipe::mcp::call::current_env_context;
use crate::pipe::mcp::eval::EvalPool;
use crate::pipe::mcp::extensions::{McpExtensions, SkillEntry, load_lease_filtered_skills};
use crate::pipe::mcp::http::HttpMcpClient;
use crate::pipe::mcp::protocol::{McpCallResult, McpToolDef};
use crate::pipe::mcp::stdio::StdioMcpPool;
use crate::store::{NewEvent, Store, StoreError, UpsertAccount};

/// Errors produced by the MCP router and transports.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("route '{0}' not found")]
    UnknownRoute(String),
    #[error("unknown task '{0}'")]
    UnknownTask(String),
    #[error("config error: {0}")]
    Config(String),
    #[error("authorization denied: {0}")]
    Authorize(#[from] AuthorizeError),
    #[error("{0}")]
    Custody(#[from] CustodyError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("authentication required")]
    Unauthorized,
    #[error("upstream MCP session expired")]
    SessionExpired,
    #[error("process error: {0}")]
    Process(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// An upstream's tool list that no call may be checked against.
    #[error("tool list refused: {0}")]
    CatalogRefused(String),
    #[error("upstream error: {0}")]
    Upstream(String),
    /// A `tools/call` reached the upstream and its reply was lost. It is never sent again.
    #[error("outcome unknown: {0}")]
    OutcomeUnknown(String),
    /// The call was never sent.
    #[error("config error: route revoked or reloaded during request")]
    RouteRevoked,
}

/// Summary row for a configured route (`latch mcp list` / `latch top`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteSummary {
    pub route: String,
    pub kind: String,
    pub lifecycle: String,
    pub description: Option<String>,
    pub has_token: bool,
    pub blocked_tools: usize,
}

/// Tool entry returned in search or aggregated listings (always namespaced `<route>__<tool>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespacedTool {
    pub route: String,
    pub tool: String,
    pub wire_name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<protocol::McpToolAnnotationsWire>,
}

type CatalogSlot = Arc<tokio::sync::Mutex<Option<(Instant, Arc<Vec<McpToolDef>>)>>>;
/// A route, and the session its tools are listed for ([`RouteConfig::listed_for`]).
type CatalogKey = (String, Option<[u8; 16]>);
/// Changes once a route is revoked after it was taken.
type Revoked = tokio::sync::watch::Receiver<u64>;
const CATALOG_TTL: Duration = Duration::from_secs(60);

/// Core local MCP router holding pooled `stdio` servers, HTTP client, and kernel lease key.
pub struct McpRouter {
    paths: StatePaths,
    master_key: MasterKey,
    owner_id: [u8; 16],
    local_root_key: SigningKey,
    config: RwLock<UserConfig>,
    /// Held by a reload from reading the file on: a later one must not be undone by an earlier.
    reloading: tokio::sync::Mutex<()>,
    stdio_pool: StdioMcpPool,
    http_client: HttpMcpClient,
    extensions: McpExtensions,
    eval_pool: EvalPool,
    gates: GateBroker,
    catalog: tokio::sync::Mutex<HashMap<CatalogKey, CatalogSlot>>,
    slow_routes: discovery::SlowRoutes,
    ungated_calls: ungated::UngatedCalls,
    /// Open daemon connections per agent session: its upstream connections go once none is.
    attached: session::Attached,
    /// Each unsettled MCP task holds a clone.
    tasks: Arc<()>,
}

/// The `error` of a JSON-RPC response.
pub(crate) enum ReplyError<'a> {
    /// No error, or `"error": null`: the reply stands on its result.
    None,
    /// A JSON-RPC error: an integer `code` and a string `message`.
    Error(&'a str),
    /// Something else, which answers nothing.
    Malformed,
}

pub(crate) fn reply_error(msg: &Value) -> ReplyError<'_> {
    match msg.get("error") {
        None | Some(Value::Null) => ReplyError::None,
        Some(err) => match (
            err.get("code").and_then(Value::as_i64),
            err.get("message").and_then(Value::as_str),
        ) {
            (Some(_), Some(message)) => ReplyError::Error(message),
            _ => ReplyError::Malformed,
        },
    }
}

/// Marks a `tools/call` as leaving for its upstream: a transport calls it after any wait for its
/// connection, process or session, right before the request is written. From here a script
/// withdrawing the call must assume it ran. A script that has stopped, whose batch failed or
/// whose earlier call has an unknown outcome sends nothing more.
pub(crate) fn mark_dispatch() -> Result<(), McpError> {
    // A session revoked or expired while the call waited (for its process, a session or a
    // gate) sends nothing.
    if let Ok(Some(Err(e))) = SESSION.try_with(|check| check.as_ref().map(|c| c.verify())) {
        return Err(e);
    }
    check_route()?;
    eval::note_dispatch().map_err(|reason| McpError::Upstream(format!("not sent: {reason}")))?;
    let _ = SENT.try_with(|sent| sent.store(true, std::sync::atomic::Ordering::SeqCst));
    Ok(())
}

/// Refuses the running call once its route has been revoked: it is not sent, and starts no
/// server again.
pub(crate) fn check_route() -> Result<(), McpError> {
    match REVOKED.try_with(|revoked| revoked.has_changed()) {
        Ok(Ok(true)) => Err(McpError::RouteRevoked),
        _ => Ok(()),
    }
}

/// Runs `work` until it ends or the watched route is revoked, which drops it there: `None`.
/// Within it, [`check_route`] knows the route.
async fn unless_revoked<T>(mut route: Revoked, work: impl Future<Output = T>) -> Option<T> {
    let work = REVOKED.scope(route.clone(), work);
    tokio::select! {
        biased;
        _ = route.changed() => None,
        done = work => Some(done),
    }
}

/// What checks the running call's agent session again, if it has one, as [`mark_dispatch`]
/// does: for anything sent upstream on the call's behalf after it left.
pub(crate) fn dispatch_check() -> Option<session::SessionCheck> {
    SESSION.try_with(Clone::clone).ok().flatten()
}

/// What checks again, just before a call's line starts out, its agent session, its route and
/// whether its script may still send it: a call marked and then queued behind another's write.
pub(crate) fn dispatch_recheck() -> Option<Box<dyn Fn() -> Result<(), McpError> + Send + Sync>> {
    let session = dispatch_check();
    let script = eval::dispatch_recheck();
    let route = REVOKED.try_with(Clone::clone).ok();
    if session.is_none() && script.is_none() && route.is_none() {
        return None;
    }
    Some(Box::new(move || {
        if let Some(check) = &session {
            check.verify()?;
        }
        if let Some(route) = &route
            && route.has_changed().unwrap_or(false)
        {
            return Err(McpError::RouteRevoked);
        }
        if let Some(script) = &script {
            script().map_err(|reason| McpError::Upstream(format!("not sent: {reason}")))?;
        }
        Ok(())
    }))
}

/// Asks the upstream to report progress on a `tools/call`, so a long call that keeps reporting
/// never goes silent. The token is the request's own id, unique on its connection.
pub(crate) fn ask_progress(method: &str, params: Option<Value>, id: u64) -> Option<Value> {
    let mut params = params?;
    if method == "tools/call"
        && let Some(object) = params.as_object_mut()
    {
        let meta = object
            .entry("_meta")
            .or_insert_with(|| Value::Object(Default::default()));
        if let Some(meta) = meta.as_object_mut() {
            meta.insert("progressToken".to_owned(), Value::from(id));
        }
    }
    Some(params)
}

/// Longest message read from an upstream: a line on stdio, a body over HTTP.
pub(crate) const MAX_UPSTREAM_MESSAGE: usize = 16 * 1024 * 1024;

/// Whether `msg` reports progress on the request whose token is `id`: the only message, other
/// than the answer, that shows the request is still being worked on.
pub(crate) fn reports_progress(msg: &Value, id: u64) -> bool {
    msg.get("method").and_then(Value::as_str) == Some("notifications/progress")
        && msg
            .get("params")
            .and_then(|p| p.get("progressToken"))
            .and_then(Value::as_u64)
            == Some(id)
}

tokio::task_local! {
    /// Set once the call the router is running has been written to its upstream, so a call
    /// dropped before its reply is audited as an unknown outcome.
    static SENT: std::sync::Arc<std::sync::atomic::AtomicBool>;
    /// The agent session the running call belongs to, checked again by [`mark_dispatch`].
    static SESSION: Option<session::SessionCheck>;
    /// Changes once the running call's route is revoked, checked by [`check_route`].
    static REVOKED: Revoked;
}

impl McpRouter {
    /// Initializes the router of one command, syncing configured routes into `accounts`. Its
    /// stdio servers stay in the command's process group: Ctrl-C and a closed terminal stop them
    /// too, and one may ask on the terminal.
    pub fn new(paths: StatePaths, master_key: MasterKey) -> Result<Arc<Self>, McpError> {
        let gates = GateBroker::new(paths.db_file.clone());
        Self::build(paths, master_key, gates, false)
    }

    /// Initializes the daemon's router, sharing its [`GateBroker`] with the HTTP proxy. Each stdio
    /// server leads a process group of its own, so stopping it stops what it started.
    pub fn new_with_gates(
        paths: StatePaths,
        master_key: MasterKey,
        gates: GateBroker,
    ) -> Result<Arc<Self>, McpError> {
        Self::build(paths, master_key, gates, true)
    }

    fn build(
        paths: StatePaths,
        master_key: MasterKey,
        gates: GateBroker,
        own_groups: bool,
    ) -> Result<Arc<Self>, McpError> {
        paths
            .ensure_dirs()
            .map_err(|e| McpError::Config(e.to_string()))?;
        let store = Store::open(&paths.db_file)?;
        let owner_id = store.ensure_local_owner(now_unix_ms())?;

        let config =
            UserConfig::load(&paths.config_file).map_err(|e| McpError::Config(e.to_string()))?;
        sync_accounts(&store, owner_id, &config)?;

        let refresh = RefreshCoordinator::new(paths.lock_dir.clone())?;
        let http_client = HttpMcpClient::new(refresh)?;

        let mut key_seed = [0u8; 32];
        getrandom::fill(&mut key_seed)
            .map_err(|e| McpError::Custody(CustodyError::Crypto(format!("rng failed: {e}"))))?;

        let stdio_pool = StdioMcpPool::new(
            paths.stdio_tool_cache_dir(),
            LeaseIssuer::new(paths.db_file.clone(), ProviderKey::from_master(&master_key)),
            own_groups,
        );
        let router = Arc::new(Self {
            paths,
            master_key,
            owner_id,
            local_root_key: SigningKey::from_bytes(&key_seed),
            config: RwLock::new(config),
            reloading: Default::default(),
            stdio_pool,
            http_client,
            extensions: McpExtensions::new(),
            eval_pool: EvalPool::new(),
            gates,
            catalog: Default::default(),
            slow_routes: Default::default(),
            ungated_calls: ungated::UngatedCalls::default(),
            attached: Default::default(),
            tasks: Arc::default(),
        });
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&router);
            handle.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let Some(router) = weak.upgrade() else { break };
                    router.stdio_pool.evict_idle(Duration::from_secs(300)).await;
                }
            });
        }
        Ok(router)
    }

    /// Returns the shared [`GateBroker`] for operator gate approvals.
    #[must_use]
    pub fn gate_broker(&self) -> &GateBroker {
        &self.gates
    }

    /// Returns the MCP `events` extension hub.
    #[must_use]
    pub fn extensions(&self) -> &McpExtensions {
        &self.extensions
    }

    /// Returns count of active/parked Luau `eval` VMs (inhibits daemon idle-exit while > 0).
    #[must_use]
    pub fn parked_eval_vms(&self) -> usize {
        self.eval_pool.active_vms()
    }

    /// MCP tasks not yet settled, whether they wait for a decision or run.
    pub(crate) fn running_tasks(&self) -> usize {
        Arc::strong_count(&self.tasks) - 1
    }

    /// Lists lease-filtered Skills from `~/.latch/skills/`.
    pub async fn list_skills(&self, lease_routes: &RouteScope) -> Vec<SkillEntry> {
        let cfg = self.config.read().await.clone();
        load_lease_filtered_skills(&self.paths.root.join("skills"), &cfg, lease_routes)
    }

    /// Reloads `~/.latch/config.toml` and syncs account rows into SQLite.
    pub async fn reload_config(&self) -> Result<(), McpError> {
        let _reloading = self.reloading.lock().await;
        let cfg = UserConfig::load(&self.paths.config_file)
            .map_err(|e| McpError::Config(e.to_string()))?;
        let store = Store::open(&self.paths.db_file)?;
        sync_accounts(&store, self.owner_id, &cfg)?;
        let mut current = self.config.write().await;
        self.catalog.lock().await.clear();
        self.slow_routes.clear();
        self.stdio_pool.retain_unchanged(&cfg).await;
        // A call that waits, as for an approval, still has the old URL, and would send it the
        // credential that is stored next. A route that is gone can be back by then.
        for (route, old) in &current.routes {
            if cfg.routes.get(route).is_none_or(|new| new.url != old.url) {
                http::note_route_revoked(route);
            }
        }
        *current = cfg;
        Ok(())
    }

    /// Lists all configured routes with auth status.
    pub async fn list_routes(&self) -> Result<Vec<RouteSummary>, McpError> {
        let cfg = self.config.read().await.clone();
        let store = Store::open(&self.paths.db_file)?;
        let mut out = Vec::with_capacity(cfg.routes.len());
        for (name, route_cfg) in &cfg.routes {
            let has_token = if route_cfg.kind == "oauth2" {
                store
                    .get_account(self.owner_id, name)?
                    .and_then(|a| store.get_secret(a.id).ok().flatten())
                    .is_some()
            } else {
                true
            };
            out.push(RouteSummary {
                route: name.clone(),
                kind: route_cfg.kind.clone(),
                lifecycle: route_cfg.lifecycle.clone(),
                description: route_cfg.description.clone(),
                has_token,
                blocked_tools: route_cfg.blocked_tools.len(),
            });
        }
        Ok(out)
    }

    /// Lists visible tools for a route, filtering out every tool whose verdict is `Verdict::Hide`.
    pub async fn list_tools(&self, route: &str) -> Result<Vec<NamespacedTool>, McpError> {
        self.list_tools_for(route, None).await
    }

    /// [`Self::list_tools`] for an agent session, if any.
    pub(crate) async fn list_tools_for(
        &self,
        route: &str,
        session: Option<[u8; 16]>,
    ) -> Result<Vec<NamespacedTool>, McpError> {
        let route_key =
            RouteKey::parse(route).map_err(|e| McpError::Config(format!("invalid route: {e}")))?;
        let (route_cfg, slot, revoked) = self.route_snapshot(route, session).await?;
        let policy = route_cfg.to_kernel_policy(&route_key);
        let ctx = current_env_context(&route_cfg);

        let raw_tools = self
            .catalog_tools(route, session, &route_cfg, &slot, &revoked)
            .await?;
        self.visible_tools(route, route_key, policy, ctx, raw_tools.as_ref())
    }

    async fn catalog_tools(
        &self,
        route: &str,
        session: Option<[u8; 16]>,
        route_cfg: &RouteConfig,
        slot: &CatalogSlot,
        revoked: &Revoked,
    ) -> Result<Arc<Vec<McpToolDef>>, McpError> {
        let fetched = self.fetch_catalog(route, session, route_cfg, slot);
        unless_revoked(revoked.clone(), fetched)
            .await
            .unwrap_or(Err(McpError::RouteRevoked))
    }

    async fn fetch_catalog(
        &self,
        route: &str,
        session: Option<[u8; 16]>,
        route_cfg: &RouteConfig,
        slot: &CatalogSlot,
    ) -> Result<Arc<Vec<McpToolDef>>, McpError> {
        let mut cached = slot.lock().await;
        if let Some((at, tools)) = cached.as_ref()
            && at.elapsed() < CATALOG_TTL
            && (route_cfg.kind != "stdio" || route_cfg.is_keep_alive())
        {
            return Ok(Arc::clone(tools));
        }
        let raw_tools = match route_cfg.kind.as_str() {
            "stdio" => {
                let session = route_cfg.listed_for(session);
                self.stdio_pool
                    .list_tools(route, session, route_cfg)
                    .await?
            }
            "http" | "oauth2" => {
                match self
                    .http_client
                    .list_tools(
                        &self.paths.db_file,
                        &self.master_key,
                        self.owner_id,
                        route,
                        route_cfg,
                    )
                    .await
                {
                    Ok(t) => t,
                    Err(McpError::Unauthorized) => {
                        return Err(McpError::Custody(CustodyError::AuthRequired {
                            route_key: route.to_owned(),
                        }));
                    }
                    Err(err) => return Err(err),
                }
            }
            other => {
                return Err(McpError::Config(format!(
                    "unsupported route kind '{other}' for '{route}'"
                )));
            }
        };

        let tools = Arc::new(raw_tools);
        *cached = Some((Instant::now(), Arc::clone(&tools)));
        Ok(tools)
    }

    fn visible_tools(
        &self,
        route: &str,
        route_key: RouteKey,
        policy: latch_kernel::Policy,
        ctx: EvalContext,
        raw_tools: &[McpToolDef],
    ) -> Result<Vec<NamespacedTool>, McpError> {
        let mut visible = Vec::with_capacity(raw_tools.len());
        for t in raw_tools {
            let Ok(tool_name) = ToolName::parse(&t.name) else {
                continue;
            };
            let target = RequestTarget::McpTool {
                route: route_key.clone(),
                tool: tool_name.clone(),
                annotations: t.kernel_annotations(),
            };
            if matches!(
                policy.evaluate(&target, &ctx).verdict,
                Verdict::Hide | Verdict::Deny
            ) {
                continue;
            }
            let wire_name = ToolId::new(route_key.clone(), tool_name).wire_name();
            visible.push(NamespacedTool {
                route: route.to_owned(),
                tool: t.name.clone(),
                wire_name,
                description: t.description.clone(),
                input_schema: t.input_schema.clone(),
                annotations: t.annotations.clone(),
            });
        }
        Ok(visible)
    }

    /// Authorizes via `latch_kernel::authorize_hop` and executes a tool call, recording an audit event.
    pub async fn call_tool(
        &self,
        route: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<McpCallResult, McpError> {
        self.call_with_context(route, tool, arguments, None, None)
            .await
    }

    async fn dispatch_authorized<'frame>(
        &self,
        hop: AuthorizedHop<'frame>,
        route_cfg: &RouteConfig,
        arguments: Value,
        meta: Option<&caller_meta::UpstreamMeta>,
        session: Option<[u8; 16]>,
    ) -> Result<McpCallResult, McpError> {
        let RequestTarget::McpTool { route, tool, .. } = &hop.frame().target else {
            return Err(McpError::Protocol("expected MCP tool target".to_owned()));
        };
        // Each transport marks the call dispatched right before writing it, after any wait for
        // its process or session (`mark_dispatch`). An agent session's call uses its own upstream
        // process or session.
        match route_cfg.kind.as_str() {
            "stdio" => {
                self.stdio_pool
                    .call_tool_with_meta(
                        route.as_str(),
                        session,
                        route_cfg,
                        tool.as_str(),
                        arguments,
                        meta,
                    )
                    .await
            }
            "http" | "oauth2" => {
                match self
                    .http_client
                    .call_tool_with_meta(
                        &self.paths.db_file,
                        &self.master_key,
                        self.owner_id,
                        route.as_str(),
                        session,
                        route_cfg,
                        &hop,
                        arguments,
                        meta,
                    )
                    .await
                {
                    Ok(res) => Ok(res),
                    Err(McpError::Unauthorized) => {
                        Err(McpError::Custody(CustodyError::AuthRequired {
                            route_key: route.as_str().to_owned(),
                        }))
                    }
                    Err(err) => Err(err),
                }
            }
            other => Err(McpError::Config(format!(
                "unsupported route kind '{other}'"
            ))),
        }
    }

    /// Returns recent stderr lines for a `stdio` route.
    pub async fn recent_logs(&self, route: &str, limit: usize) -> Vec<String> {
        self.stdio_pool.recent_stderr(route, limit).await
    }

    /// Returns active `keep-alive` stdio child count (used by `latch top`).
    pub async fn active_keepalive_count(&self) -> usize {
        self.stdio_pool.active_keepalive_count().await
    }

    /// Revokes a route immediately: cuts its running calls, kills its stdio children, clears pinned
    /// sessions, and clears cached OAuth session tokens while preserving operator-sealed `api-key`
    /// secrets. A call that may have reached its server ends as an unknown outcome.
    pub async fn revoke_route(&self, route: &str) -> Result<bool, McpError> {
        let (cut, mut processes) = self.cut_route(route).await;
        let cleared = self.clear_route(route);
        // Again, for what started meanwhile with the login just cleared.
        let (cut_again, started) = self.cut_route(route).await;
        processes.extend(started);
        // A call cut only now may have pinned a session since. A login made since stays.
        let pinned = Store::open(&self.paths.db_file)
            .and_then(|store| store.delete_route_upstream_sessions(route));
        // Waited for last, and even if the store failed.
        let killed = self.stdio_pool.kill(processes).await;
        Ok(cleared? | (pinned? > 0) | cut | cut_again | killed)
    }

    /// Cuts every call, listing and event request now on `route`, and takes its processes out of
    /// the pool. All under the catalog lock: a call holding the route's old catalog entry is
    /// refused, and one that found its entry still there is cut.
    async fn cut_route(&self, route: &str) -> (bool, Vec<Arc<stdio::Proc>>) {
        let mut catalog = self.catalog.lock().await;
        catalog.retain(|(r, _), _| r != route);
        let cut = http::note_route_revoked(route);
        (cut, self.stdio_pool.take_route(route).await)
    }

    /// Clears what the store keeps for `route`'s calls. True if there was anything.
    fn clear_route(&self, route: &str) -> Result<bool, McpError> {
        let store = Store::open(&self.paths.db_file)?;
        // The login goes first, and a step that fails holds up no other.
        let login = store
            .get_account(self.owner_id, route)
            .map_err(McpError::from)
            .and_then(|account| match account {
                Some(account) => Ok(crate::custody::revoke_login(&store, &account, || {
                    Ok(self.master_key.clone())
                })?),
                None => Ok(false),
            });
        // Every session's pin on the route, not only the shared one.
        let sessions = store.delete_route_upstream_sessions(route);
        // A restarted daemon would wait for their approval again.
        let cancelled = store.cancel_route_tasks(route, now_unix_ms());
        if !matches!(cancelled, Ok(0)) {
            self.gates.notify_update();
        }
        Ok(login? | (sessions? > 0) | (cancelled? > 0))
    }

    /// Reaps all pooled child processes cleanly, once every credential refresh running in this
    /// process has stored its result.
    pub async fn shutdown(&self) {
        http::drain_cancels(http::CANCEL_WAIT).await;
        if !crate::custody::refresh::drain_refreshes(crate::custody::refresh::REFRESH_DRAIN).await {
            eprintln!("warning: a token refresh was still running when latch stopped");
        }
        self.stdio_pool.shutdown_all().await;
    }

    /// All compact definitions before session narrowing.
    #[must_use]
    pub fn compact_tool_schemas() -> Vec<McpToolDef> {
        crate::mcp_serve::catalog::compact_definitions()
    }

    /// A route's settings, its catalog entry, and what changes once it is revoked after this.
    async fn route_snapshot(
        &self,
        route: &str,
        session: Option<[u8; 16]>,
    ) -> Result<(RouteConfig, CatalogSlot, Revoked), McpError> {
        let cfg = self.config.read().await;
        let route_cfg = cfg
            .routes
            .get(route)
            .cloned()
            .ok_or_else(|| McpError::UnknownRoute(route.to_owned()))?;
        // Watched before the entry is taken: a revoke drops the entry, then changes this.
        let revoked = http::watch_route(route);
        let slot = self
            .catalog
            .lock()
            .await
            .entry((route.to_owned(), route_cfg.listed_for(session)))
            .or_default()
            .clone();
        Ok((route_cfg, slot, revoked))
    }

    pub(crate) async fn refresh_catalog(&self, route: &str) {
        let entries: Vec<_> = {
            let catalog = self.catalog.lock().await;
            let of_route = catalog.iter().filter(|((r, _), _)| r == route);
            of_route.map(|(_, entry)| entry.clone()).collect()
        };
        for entry in entries {
            *entry.lock().await = None;
        }
    }

    fn record_audit(
        &self,
        lease_id: [u8; 16],
        route: &str,
        decision: i64,
        status: i64,
        start: Instant,
    ) {
        if let Ok(store) = Store::open(&self.paths.db_file) {
            let _ = self.audit_event(&store, lease_id, route, decision, status, start);
        }
    }

    /// Records one audit event; an error says it was not recorded.
    fn audit_event(
        &self,
        store: &Store,
        lease_id: [u8; 16],
        route: &str,
        decision: i64,
        status: i64,
        start: Instant,
    ) -> Result<(), crate::store::StoreError> {
        let latency_us = i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX);
        store.record_event(&NewEvent {
            lease_id,
            principal_id: self.owner_id,
            on_behalf_of_id: None,
            route,
            model: None,
            decision,
            status,
            latency_us,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            cost_micros: 0,
            pricing_ver: None,
        })?;
        Ok(())
    }
}

fn sync_accounts(store: &Store, owner_id: [u8; 16], cfg: &UserConfig) -> Result<(), McpError> {
    let now_ms = now_unix_ms();
    for (route_key, route_cfg) in &cfg.routes {
        let config_json =
            serde_json::to_string(route_cfg).map_err(|e| McpError::Config(e.to_string()))?;
        store.upsert_account(&UpsertAccount {
            owner_id,
            route_key,
            kind: &route_cfg.kind,
            destination_origin: &route_cfg.destination_origin(),
            issuer: None,
            token_origin: None,
            config_json: &config_json,
            now_ms,
        })?;
    }
    Ok(())
}
