//! Scoped bridge from compact scripts to normal MCP calls.
use super::eval::{DEFAULT_WALL_CLOCK_TIMEOUT, EvalError, EvalHost};
use super::session::Caller;
use super::*;
use crate::pipe::mcp::definition::Seen;
use std::future::Future;
use std::pin::Pin;
impl McpRouter {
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
        self.eval_luau_as(
            script,
            allowed_routes,
            blocked_tools,
            Caller::default(),
            Seen::new(),
        )
        .await
        .map(|(value, _)| value)
    }

    /// [`Self::eval_luau`] for `caller`: each `latch.call` carries its ACP session tag
    /// (validated in `call_gated`) and runs under its agent session's lease, if it has one.
    /// `seen` holds the tool definitions the caller received; a `latch.call` to a tool that
    /// changed since is refused. Also returns the definitions that the script's value shows,
    /// if it passes on rows from `latch.search`.
    pub async fn eval_luau_as(
        self: &Arc<Self>,
        script: &str,
        allowed_routes: Option<Vec<String>>,
        blocked_tools: Vec<String>,
        caller: Caller,
        seen: Seen,
    ) -> Result<(Value, Seen), McpError> {
        self.ensure_home(None, caller.session.as_ref()).await?;
        struct RouterEvalHost {
            router: Arc<McpRouter>,
            caller: Caller,
            allowed_routes: Option<BTreeSet<String>>,
            blocked_tools: BTreeSet<String>,
            seen: Seen,
            found: std::sync::Mutex<Seen>,
        }

        impl RouterEvalHost {
            fn session(&self) -> Option<[u8; 16]> {
                self.caller
                    .session
                    .as_ref()
                    .map(super::session::SessionGrant::lease_id)
            }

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
                    let mut entry = self
                        .router
                        .list_tools_for(tool_id.route().as_str(), self.session())
                        .await
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .find(|t| t.wire_name == wire_tool)
                        .ok_or("tool not enabled")?;
                    let selection = crate::pipe::mcp::definition::fingerprint(
                        &entry.input_schema,
                        &entry.annotations,
                    );
                    if self.seen.get(&wire_tool).is_some_and(|s| *s != selection) {
                        return Err(crate::pipe::mcp::definition::CHANGED.into());
                    }
                    crate::pipe::mcp::definition::normalize(&mut entry)
                        .map_err(|why| format!("tool '{wire_tool}' is hidden: {why}"))?;
                    crate::pipe::mcp::schema::check(&entry.input_schema, &arguments)?;
                    let res = self
                        .router
                        .call_as(
                            tool_id.route().as_str(),
                            tool_id.tool().as_str(),
                            arguments,
                            self.caller.acp_session.as_deref(),
                            Some(&selection),
                            None,
                            self.caller.session.as_ref(),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    serde_json::to_value(res).map_err(|e| e.to_string())
                })
            }

            /// The call runs inline, so its transport marks its dispatch (`mark_dispatch`).
            fn reports_dispatch(&self) -> bool {
                true
            }

            fn search_tools(
                &self,
                query: String,
                route: Option<String>,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                Box::pin(async move {
                    let (mut tools, _) = self
                        .router
                        .discover(
                            &query,
                            route.as_deref(),
                            self.allowed_routes.as_ref(),
                            self.session(),
                        )
                        .await;
                    if let Some(allow) = &self.allowed_routes {
                        tools.retain(|t| allow.contains(&t.route));
                    }
                    if !self.blocked_tools.is_empty() {
                        tools.retain(|t| !self.is_blocked(&t.wire_name, &t.tool));
                    }
                    let mut found = Seen::new();
                    tools.retain_mut(|t| {
                        let selection = crate::pipe::mcp::definition::fingerprint(
                            &t.input_schema,
                            &t.annotations,
                        );
                        let usable = crate::pipe::mcp::definition::normalize(t).is_ok();
                        if usable {
                            found.insert(t.wire_name.clone(), selection);
                        }
                        usable
                    });
                    self.found
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .extend(found);
                    serde_json::to_value(tools).map_err(|e| e.to_string())
                })
            }
        }

        let allowed_set = allowed_routes.map(|v| v.into_iter().collect());
        let blocked_set = blocked_tools.into_iter().collect();
        let host = Arc::new(RouterEvalHost {
            router: Arc::clone(self),
            caller,
            allowed_routes: allowed_set,
            blocked_tools: blocked_set,
            seen,
            found: std::sync::Mutex::default(),
        });
        let value = self
            .eval_pool
            .run_script(
                script,
                Arc::clone(&host) as Arc<dyn EvalHost>,
                DEFAULT_WALL_CLOCK_TIMEOUT,
            )
            .await
            .map_err(|e| match e {
                EvalError::OutcomeUnknown(reason) => McpError::OutcomeUnknown(reason),
                other => McpError::Upstream(other.to_string()),
            })?;
        let mut shown = Seen::new();
        let found = host.found.lock().unwrap_or_else(|e| e.into_inner());
        definitions_in(&value, &found, &mut shown);
        drop(found);
        Ok((value, shown))
    }
}

/// Collects the searched tools whose row, input schema included, is somewhere in `value`.
fn definitions_in(value: &Value, found: &Seen, shown: &mut Seen) {
    if found.is_empty() {
        return;
    }
    if let Some((name, selection)) = value["wire_name"]
        .as_str()
        .filter(|_| value["input_schema"].is_object())
        .and_then(|name| found.get_key_value(name))
    {
        shown.insert(name.clone(), selection.clone());
    }
    match value {
        Value::Array(items) => {
            for item in items {
                definitions_in(item, found, shown);
            }
        }
        Value::Object(fields) => {
            for field in fields.values() {
                definitions_in(field, found, shown);
            }
        }
        _ => {}
    }
}
