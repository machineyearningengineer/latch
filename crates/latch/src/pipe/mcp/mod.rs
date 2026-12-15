//! Unified multi-version MCP router enforcing `AuthorizedHop`, `hide` filtering, and compact mode.

pub mod eval;
pub mod extensions;
pub mod http;
pub mod protocol;
pub mod stdio;
mod ungated;

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use latch_kernel::{
    AuthorizeError, AuthorizedHop, EvalContext, LeaseChain, LeaseId, PublicKeyBytes, RequestFrame,
    RequestTarget, RootGrant, RootGrantSpec, RouteKey, RouteScope, ToolAnnotations, ToolId,
    ToolName, Verdict, authorize_hop,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::action_card::{ActionCard, McpActionInput};
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::CustodyError;
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::RefreshCoordinator;
use crate::gate::GateBroker;
use crate::pipe::mcp::eval::{DEFAULT_WALL_CLOCK_TIMEOUT, EvalHost, EvalPool};
use crate::pipe::mcp::extensions::{McpExtensions, SkillEntry, load_lease_filtered_skills};
use crate::pipe::mcp::http::HttpMcpClient;
use crate::pipe::mcp::protocol::{McpCallResult, McpToolDef};
use crate::pipe::mcp::stdio::StdioMcpPool;
use crate::store::m2::NewLease;
use crate::store::{NewEvent, Store, StoreError, UpsertAccount};

/// Errors produced by the MCP router and transports.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("route '{0}' not found")]
    UnknownRoute(String),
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
    #[error("upstream error: {0}")]
    Upstream(String),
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
}

/// Core local MCP router holding pooled `stdio` servers, HTTP client, and kernel lease key.
pub struct McpRouter {
    paths: StatePaths,
    master_key: MasterKey,
    owner_id: [u8; 16],
    local_root_key: SigningKey,
    config: RwLock<UserConfig>,
    stdio_pool: StdioMcpPool,
    http_client: HttpMcpClient,
    extensions: McpExtensions,
    eval_pool: EvalPool,
    gates: GateBroker,
    tool_annotations: RwLock<HashMap<(String, String), ToolAnnotations>>,
    listed_routes: RwLock<BTreeSet<String>>,
    ungated_calls: ungated::UngatedCalls,
}

impl McpRouter {
    /// Initializes the router, syncing configured routes into `accounts`.
    pub fn new(paths: StatePaths, master_key: MasterKey) -> Result<Arc<Self>, McpError> {
        let gates = GateBroker::new(paths.db_file.clone());
        Self::new_with_gates(paths, master_key, gates)
    }

    /// Initializes the router sharing an existing [`GateBroker`] with the HTTP proxy / daemon.
    pub fn new_with_gates(
        paths: StatePaths,
        master_key: MasterKey,
        gates: GateBroker,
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

        let stdio_pool = StdioMcpPool::new(paths.stdio_tool_cache_dir());
        Ok(Arc::new(Self {
            paths,
            master_key,
            owner_id,
            local_root_key: SigningKey::from_bytes(&key_seed),
            config: RwLock::new(config),
            stdio_pool,
            http_client,
            extensions: McpExtensions::new(),
            eval_pool: EvalPool::new(),
            gates,
            tool_annotations: RwLock::new(HashMap::new()),
            listed_routes: RwLock::new(BTreeSet::new()),
            ungated_calls: ungated::UngatedCalls::default(),
        }))
    }

    /// Returns the shared [`GateBroker`] for operator gate approvals.
    #[must_use]
    pub fn gate_broker(&self) -> &GateBroker {
        &self.gates
    }

    /// Returns the MCP `2026-07-28` extensions hub (`events`, `tasks`, `elicitation`).
    #[must_use]
    pub fn extensions(&self) -> &McpExtensions {
        &self.extensions
    }

    /// Returns count of active/parked Luau `eval` VMs (inhibits daemon idle-exit while > 0).
    #[must_use]
    pub fn parked_eval_vms(&self) -> usize {
        self.eval_pool.active_vms()
    }

    /// Lists lease-filtered Skills from `~/.latch/skills/`.
    pub async fn list_skills(&self, lease_routes: &RouteScope) -> Vec<SkillEntry> {
        let cfg = self.config.read().await.clone();
        load_lease_filtered_skills(&self.paths.root.join("skills"), &cfg, lease_routes)
    }

    /// Runs a sandboxed Luau `eval` script against this router.
    ///
    /// Every `latch.call(...)` inside the script re-runs full lease/policy verification
    /// and mints a fresh `AuthorizedHop`. If `allowed_routes` is `Some`, calls outside
    /// that allowlist are denied fail-closed; `blocked_tools` are hidden and denied.
    pub async fn eval_luau(
        self: &Arc<Self>,
        script: &str,
        allowed_routes: Option<Vec<String>>,
        blocked_tools: Vec<String>,
    ) -> Result<Value, McpError> {
        struct RouterEvalHost {
            router: Arc<McpRouter>,
            allowed_routes: Option<BTreeSet<String>>,
            blocked_tools: BTreeSet<String>,
        }

        impl RouterEvalHost {
            fn is_blocked(&self, wire: &str, tool: &str) -> bool {
                self.blocked_tools.contains(wire) || self.blocked_tools.contains(tool)
            }
        }

        impl EvalHost for RouterEvalHost {
            fn call_tool(
                &self,
                wire_tool: String,
                arguments: Value,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                Box::pin(async move {
                    let tool_id = ToolId::parse_wire(&wire_tool).map_err(|e| e.to_string())?;
                    if let Some(allow) = &self.allowed_routes
                        && !allow.contains(tool_id.route().as_str())
                    {
                        return Err(format!(
                            "route '{}' is not enabled in this server session",
                            tool_id.route()
                        ));
                    }
                    if self.is_blocked(&tool_id.wire_name(), tool_id.tool().as_str()) {
                        return Err(format!(
                            "tool '{}' is blocked by policy",
                            tool_id.wire_name()
                        ));
                    }
                    let res = self
                        .router
                        .call_tool(tool_id.route().as_str(), tool_id.tool().as_str(), arguments)
                        .await
                        .map_err(|e| e.to_string())?;
                    serde_json::to_value(res).map_err(|e| e.to_string())
                })
            }

            fn search_tools(
                &self,
                query: String,
                route: Option<String>,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                Box::pin(async move {
                    let mut tools = self
                        .router
                        .search_tools(&query, route.as_deref())
                        .await
                        .map_err(|e| e.to_string())?;
                    if let Some(allow) = &self.allowed_routes {
                        tools.retain(|t| allow.contains(&t.route));
                    }
                    if !self.blocked_tools.is_empty() {
                        tools.retain(|t| !self.is_blocked(&t.wire_name, &t.tool));
                    }
                    serde_json::to_value(tools).map_err(|e| e.to_string())
                })
            }
        }

        let allowed_set = allowed_routes.map(|v| v.into_iter().collect());
        let blocked_set = blocked_tools.into_iter().collect();
        let host: Arc<dyn EvalHost> = Arc::new(RouterEvalHost {
            router: Arc::clone(self),
            allowed_routes: allowed_set,
            blocked_tools: blocked_set,
        });
        self.eval_pool
            .run_script(script, host, DEFAULT_WALL_CLOCK_TIMEOUT)
            .await
            .map_err(|e| McpError::Upstream(e.to_string()))
    }

    /// Reloads `~/.latch/config.toml` and syncs account rows into SQLite.
    pub async fn reload_config(&self) -> Result<(), McpError> {
        let cfg = UserConfig::load(&self.paths.config_file)
            .map_err(|e| McpError::Config(e.to_string()))?;
        let store = Store::open(&self.paths.db_file)?;
        sync_accounts(&store, self.owner_id, &cfg)?;
        *self.config.write().await = cfg;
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
        let route_key =
            RouteKey::parse(route).map_err(|e| McpError::Config(format!("invalid route: {e}")))?;
        let route_cfg = self.get_route_cfg(route).await?;
        let policy = route_cfg.to_kernel_policy(&route_key);
        let ctx = current_env_context(&route_cfg);

        let raw_tools = match route_cfg.kind.as_str() {
            "stdio" => self.stdio_pool.list_tools(route, &route_cfg).await?,
            "http" | "oauth2" => {
                match self
                    .http_client
                    .list_tools(
                        &self.paths.db_file,
                        &self.master_key,
                        self.owner_id,
                        route,
                        &route_cfg,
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

        let mut visible = Vec::with_capacity(raw_tools.len());
        {
            let mut ann_cache = self.tool_annotations.write().await;
            for t in &raw_tools {
                ann_cache.insert((route.to_owned(), t.name.clone()), t.kernel_annotations());
            }
        }
        self.listed_routes.write().await.insert(route.to_owned());

        for t in raw_tools {
            let Ok(tool_name) = ToolName::parse(&t.name) else {
                continue;
            };
            let target = RequestTarget::McpTool {
                route: route_key.clone(),
                tool: tool_name.clone(),
                annotations: t.kernel_annotations(),
            };
            if policy.evaluate(&target, &ctx).verdict == Verdict::Hide {
                continue;
            }
            let wire_name = ToolId::new(route_key.clone(), tool_name).wire_name();
            visible.push(NamespacedTool {
                route: route.to_owned(),
                tool: t.name,
                wire_name,
                description: t.description,
                input_schema: t.input_schema,
            });
        }
        Ok(visible)
    }

    /// Searches visible tools across one or all routes for `--compact` discovery (`search`).
    pub async fn search_tools(
        &self,
        query: &str,
        route_filter: Option<&str>,
    ) -> Result<Vec<NamespacedTool>, McpError> {
        let routes: Vec<String> = match route_filter {
            Some(r) => vec![r.to_owned()],
            None => self.config.read().await.routes.keys().cloned().collect(),
        };
        let needle = query.to_ascii_lowercase();
        let mut matches = Vec::new();
        for r in routes {
            let Ok(tools) = self.list_tools(&r).await else {
                continue;
            };
            for tool in tools {
                let hay_name = tool.wire_name.to_ascii_lowercase();
                let hay_desc = tool
                    .description
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if needle.is_empty() || hay_name.contains(&needle) || hay_desc.contains(&needle) {
                    matches.push(tool);
                }
            }
        }
        Ok(matches)
    }

    /// Authorizes via `latch_kernel::authorize_hop` and executes a tool call, recording an audit event.
    pub async fn call_tool(
        &self,
        route: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<McpCallResult, McpError> {
        self.call_with_context(route, tool, arguments, None).await
    }

    pub(crate) async fn call_with_context(
        &self,
        route: &str,
        tool: &str,
        arguments: Value,
        acp_session: Option<&str>,
    ) -> Result<McpCallResult, McpError> {
        let start = Instant::now();
        let route_key =
            RouteKey::parse(route).map_err(|e| McpError::Config(format!("invalid route: {e}")))?;
        let tool_name =
            ToolName::parse(tool).map_err(|e| McpError::Config(format!("invalid tool: {e}")))?;
        let route_cfg = self.get_route_cfg(route).await?;

        let now_ms = u64::try_from(now_unix_ms()).unwrap_or(0);
        let pk = PublicKeyBytes(self.local_root_key.verifying_key().to_bytes());
        let lease_id = LeaseId(*uuid::Uuid::now_v7().as_bytes());
        let root = RootGrant::mint(
            &self.local_root_key,
            RootGrantSpec {
                root_lease_id: lease_id,
                jti: lease_id,
                holder_pk: pk,
                expires_at_ms: now_ms.saturating_add(60_000),
                budget_micros: None,
                routes: RouteScope::Only(BTreeSet::from([route_key.clone()])),
                read_only_only: false,
                needs: BTreeSet::new(),
            },
        );
        let verified_lease = LeaseChain::from_root(root)
            .verify(&pk, &pk, now_ms, |_, _| false)
            .map_err(|e| McpError::Config(format!("local lease verify failed: {e}")))?;

        // Ensure upstream tool annotations (e.g. `destructiveHint`) are cached before authorizing.
        let is_listed = self.listed_routes.read().await.contains(route);
        if !is_listed {
            let _ = self.list_tools(route).await;
        }
        let cached_annotations = self
            .tool_annotations
            .read()
            .await
            .get(&(route.to_owned(), tool.to_owned()))
            .copied()
            .unwrap_or_default();

        let payload_bytes = serde_json::to_vec(&arguments).unwrap_or_default();
        let frame = RequestFrame::new(
            RequestTarget::McpTool {
                route: route_key.clone(),
                tool: tool_name,
                annotations: cached_annotations,
            },
            &payload_bytes,
        );
        let ungated = route_cfg.ungated(tool, &arguments)
            && self.ungated_calls.take(
                route,
                tool,
                route_cfg.ungated_limits.get(tool),
                Instant::now(),
            );
        let policy = route_cfg.compile_policy(&route_key, ungated.then_some(tool));
        let ctx = current_env_context(&route_cfg);

        let hop = match authorize_hop(&verified_lease, &policy, None, &frame, &ctx, None) {
            Ok(h) => h,
            Err(AuthorizeError::GateRequired { request_digest }) => {
                // Ensure the ephemeral MCP lease exists in `leases` so `gates.lease_id` FK holds.
                if let Ok(store) = Store::open(&self.paths.db_file) {
                    let policy_hash = policy.content_hash();
                    let _ = store.put_policy(policy_hash, &policy_hash);
                    let _ = store.insert_lease(&NewLease {
                        id: lease_id.0,
                        root_lease_id: lease_id.0,
                        parent_id: None,
                        principal_id: self.owner_id,
                        policy_hash,
                        budget_micros: None,
                        expires_at_ms: i64::try_from(now_ms.saturating_add(180_000))
                            .unwrap_or(i64::MAX),
                    });
                }
                let card = ActionCard::from_mcp_tool(&McpActionInput {
                    route,
                    tool,
                    title: None,
                    arguments: &arguments,
                    actor: &approval_actor(acp_session),
                    annotations: cached_annotations,
                    route_actions: Some(&route_cfg.actions),
                    preset_actions: None,
                });
                let summary = card.encode_storage();
                match self
                    .gates
                    .wait_for_approval(
                        lease_id.0,
                        route,
                        request_digest,
                        &summary,
                        crate::gate::GATE_WAIT,
                    )
                    .await
                {
                    Ok(proof) => match authorize_hop(
                        &verified_lease,
                        &policy,
                        None,
                        &frame,
                        &ctx,
                        Some(&proof),
                    ) {
                        Ok(h) => h,
                        Err(err) => {
                            self.record_audit(lease_id.0, route, Verdict::Deny as i64, 403, start);
                            return Err(McpError::Authorize(err));
                        }
                    },
                    Err(e) => {
                        self.record_audit(lease_id.0, route, Verdict::Gate as i64, 403, start);
                        return Err(McpError::Upstream(format!("gate approval failed: {e}")));
                    }
                }
            }
            Err(err) => {
                let decision = if matches!(err, AuthorizeError::Hidden) {
                    Verdict::Hide as i64
                } else {
                    Verdict::Deny as i64
                };
                self.record_audit(lease_id.0, route, decision, 403, start);
                return Err(McpError::Authorize(err));
            }
        };

        let result = self.dispatch_authorized(hop, &route_cfg, arguments).await;
        let status_code = match &result {
            Ok(r) if !r.is_error => 200,
            Ok(_) => 500,
            Err(McpError::Unauthorized | McpError::Custody(CustodyError::AuthRequired { .. })) => {
                401
            }
            Err(_) => 502,
        };
        self.record_audit(lease_id.0, route, Verdict::Allow as i64, status_code, start);
        if status_code == 401 {
            self.extensions
                .publish_event(
                    "auth/required",
                    Some(route),
                    json!({ "route": route, "command": format!("{} login {route}", latch_kernel::brand::APP_NAME) }),
                )
                .await;
        } else {
            self.extensions
                .publish_event(
                    "tools/call",
                    Some(route),
                    json!({ "tool": tool, "status": status_code }),
                )
                .await;
        }
        result
    }

    async fn dispatch_authorized<'frame>(
        &self,
        hop: AuthorizedHop<'frame>,
        route_cfg: &RouteConfig,
        arguments: Value,
    ) -> Result<McpCallResult, McpError> {
        let RequestTarget::McpTool { route, tool, .. } = &hop.frame().target else {
            return Err(McpError::Protocol("expected MCP tool target".to_owned()));
        };

        match route_cfg.kind.as_str() {
            "stdio" => {
                self.stdio_pool
                    .call_tool(route.as_str(), route_cfg, tool.as_str(), arguments)
                    .await
            }
            "http" | "oauth2" => {
                match self
                    .http_client
                    .call_tool(
                        &self.paths.db_file,
                        &self.master_key,
                        self.owner_id,
                        route.as_str(),
                        route_cfg,
                        tool.as_str(),
                        arguments,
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

    /// Returns active `keep-alive` stdio child count (used by `latch top` and idle-exit check).
    pub async fn active_keepalive_count(&self) -> usize {
        self.stdio_pool.active_keepalive_count().await
    }

    /// Revokes a route immediately: kills pooled stdio child, clears pinned session, and clears
    /// cached OAuth session tokens while preserving operator-sealed `api-key` secrets.
    pub async fn revoke_route(&self, route: &str) -> Result<bool, McpError> {
        let killed = self.stdio_pool.kill_route(route).await;
        let store = Store::open(&self.paths.db_file)?;
        let cleared_session = store.delete_upstream_session(route, "default")?;
        let cleared_secret = match store.get_account(self.owner_id, route)? {
            Some(acct) if acct.kind == "oauth2" => store.delete_secret(acct.id)?,
            _ => false,
        };
        Ok(killed || cleared_session || cleared_secret)
    }

    /// Reaps all pooled child processes cleanly.
    pub async fn shutdown(&self) {
        self.stdio_pool.shutdown_all().await;
    }

    /// Builds the 2-tool `--compact` MCP schema (`search` + `call`) for `latch mcp serve --compact`.
    #[must_use]
    pub fn compact_tool_schemas() -> Vec<McpToolDef> {
        vec![
            McpToolDef {
                name: "search".to_owned(),
                description: Some("Find available tools by keyword or route name.".to_owned()),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Keyword to match tool names or descriptions" },
                        "route": { "type": "string", "description": "Optional route filter" }
                    }
                }),
                annotations: Some(protocol::McpToolAnnotationsWire {
                    read_only_hint: Some(true),
                    destructive_hint: Some(false),
                }),
            },
            McpToolDef {
                name: "call".to_owned(),
                description: Some(
                    "Invoke a tool by its namespaced '<route>__<tool>' name.".to_owned(),
                ),
                input_schema: json!({
                    "type": "object",
                    "required": ["tool"],
                    "properties": {
                        "tool": { "type": "string", "description": "Namespaced tool ID '<route>__<tool>'" },
                        "arguments": { "type": "object", "description": "JSON arguments for the tool" }
                    }
                }),
                annotations: None,
            },
            McpToolDef {
                name: "eval".to_owned(),
                description: Some(format!(
                    "Run a bounded sandboxed Luau script chaining {}.call('<route>__<tool>', args) calls (4 MB RAM, 100k ops, max 32 sub-calls).",
                    latch_kernel::brand::APP_NAME
                )),
                input_schema: json!({
                    "type": "object",
                    "required": ["script"],
                    "properties": {
                        "script": { "type": "string", "description": "Sandboxed Luau script returning a JSON-serializable value" }
                    }
                }),
                annotations: None,
            },
        ]
    }

    async fn get_route_cfg(&self, route: &str) -> Result<RouteConfig, McpError> {
        let guard = self.config.read().await;
        guard
            .routes
            .get(route)
            .cloned()
            .ok_or_else(|| McpError::UnknownRoute(route.to_owned()))
    }

    fn record_audit(
        &self,
        lease_id: [u8; 16],
        route: &str,
        decision: i64,
        status: i64,
        start: Instant,
    ) {
        let latency_us = i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX);
        if let Ok(store) = Store::open(&self.paths.db_file) {
            let _ = store.record_event(&NewEvent {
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
            });
        }
    }
}

fn current_env_context(cfg: &RouteConfig) -> EvalContext {
    let mut satisfied_needs = BTreeSet::new();
    for env_name in &cfg.require_env {
        if std::env::var_os(env_name).is_some() {
            satisfied_needs.insert(env_name.clone());
        }
    }
    EvalContext { satisfied_needs }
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

// A client-supplied UUID is only a hint to the operator. Never render arbitrary text.
fn approval_actor(tag: Option<&str>) -> String {
    match tag.and_then(|s| uuid::Uuid::parse_str(s).ok()) {
        Some(id) => format!("agent (ACP {id})"),
        None => "agent".to_owned(),
    }
}

#[test]
fn acp_display_context_is_optional_and_separate_from_arguments() {
    use crate::daemon::ipc::DataRequest;
    let mut request =
        serde_json::json!({"op":"call_tool","route":"demo","tool":"write","arguments":{"id":42}});
    assert!(serde_json::from_value::<DataRequest>(request.clone()).is_ok());
    let id = "82e82a96-3f51-4c4d-af03-066261da6004";
    request["acp_session"] = id.into();
    let DataRequest::CallTool {
        arguments,
        acp_session,
        ..
    } = serde_json::from_value(request).unwrap()
    else {
        panic!()
    };
    assert_eq!(arguments, serde_json::json!({"id":42}));
    assert_eq!(
        approval_actor(acp_session.as_deref()),
        format!("agent (ACP {id})")
    );
    assert_eq!(approval_actor(Some("operator\nApproved")), "agent");
    assert_eq!(approval_actor(None), "agent");
}
