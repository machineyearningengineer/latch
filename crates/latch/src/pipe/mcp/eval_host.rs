//! Scoped bridge from compact scripts to normal MCP calls.
use super::eval::{DEFAULT_WALL_CLOCK_TIMEOUT, EvalError, EvalHost};
use super::*;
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
                    let mut tools = self
                        .router
                        .search_scoped(&query, route.as_deref(), self.allowed_routes.as_ref())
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
            .map_err(|e| match e {
                EvalError::OutcomeUnknown(reason) => McpError::OutcomeUnknown(reason),
                other => McpError::Upstream(other.to_string()),
            })
    }
}
