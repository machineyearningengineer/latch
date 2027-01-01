//! The rules on one route's MCP tools: a laptop's config and a Hub's both have them, and a push
//! carries them from one to the other.

use std::collections::{BTreeMap, BTreeSet};

use latch_kernel::{
    Policy, PolicyLayer, PolicyRule, RouteKey, RouteMatcher, RuleMatcher, ToolId, ToolMatcher,
    ToolName, Verdict,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::argument_config::{ArgumentRuleConfig, rules_or_refusal};
use crate::config::CallCap;

/// Every rule of a route on its tools. The fields mean what they do in
/// [`RouteConfig`](crate::config::RouteConfig).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolRules {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gate_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ungated_operations: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ungated_listing: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ungated_limits: BTreeMap<String, CallCap>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_destructive: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_env: Vec<String>,
    /// Those on query parameters too: a push carries them together.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argument_rules: Vec<ArgumentRuleConfig>,
    /// Rules a later version pushed, which this one can't keep. They are never stored: a route
    /// pushed with any counts as one whose rules were lost.
    #[serde(flatten, skip_serializing)]
    pub unknown: BTreeMap<String, Value>,
}

/// Matches every tool of `route`.
pub(crate) fn any_tool(route: RouteMatcher) -> RuleMatcher {
    RuleMatcher::McpTool {
        route,
        tool: ToolMatcher::Any,
        require_read_only: false,
        reject_destructive: false,
        require_destructive: false,
    }
}

impl ToolRules {
    /// Whether any rule here keeps a tool call back. Without one, only a destructive tool waits.
    pub(crate) fn restrict(&self) -> bool {
        !self.blocked_tools.is_empty()
            || !self.gate_tools.is_empty()
            || !self.require_env.is_empty()
            || self.argument_rules.iter().any(|rule| rule.tool.is_some())
    }

    /// Whether this exact call is one of the tool's ungated operations, or its opted-in `{}` listing.
    pub(crate) fn ungated(&self, tool: &str, arguments: &Value) -> bool {
        if self.ungated_listing.contains(tool)
            && arguments.as_object().is_some_and(serde_json::Map::is_empty)
        {
            return true;
        }
        self.ungated_operations.get(tool).is_some_and(|allowed| {
            let Some(args) = arguments.as_object() else {
                return false;
            };
            args.keys()
                .all(|key| matches!(key.as_str(), "operation" | "input"))
                && args.get("input").is_none_or(Value::is_object)
                && args
                    .get("operation")
                    .and_then(Value::as_str)
                    .is_some_and(|op| !op.trim().is_empty() && allowed.contains(op))
        })
    }

    pub(crate) fn compile_policy(&self, route_key: &RouteKey, exempt: Option<&str>) -> Policy {
        let mut blocked_tools = BTreeSet::new();
        for raw_tool in &self.blocked_tools {
            if let Ok(tool_name) = ToolName::parse(raw_tool) {
                blocked_tools.insert(ToolId::new(route_key.clone(), tool_name));
            }
        }
        let mut rules = vec![PolicyRule {
            matcher: any_tool(RouteMatcher::Exact(route_key.clone())),
            verdict: Verdict::Allow,
        }];
        if !self.allow_destructive {
            rules.push(PolicyRule {
                matcher: RuleMatcher::McpTool {
                    route: RouteMatcher::Exact(route_key.clone()),
                    tool: ToolMatcher::Any,
                    require_read_only: false,
                    reject_destructive: false,
                    require_destructive: true,
                },
                verdict: Verdict::Gate,
            });
        }
        for raw_tool in &self.gate_tools {
            if Some(raw_tool.as_str()) == exempt {
                continue;
            }
            if let Ok(tool_name) = ToolName::parse(raw_tool) {
                rules.push(PolicyRule {
                    matcher: RuleMatcher::McpTool {
                        route: RouteMatcher::Exact(route_key.clone()),
                        tool: ToolMatcher::Exact(tool_name),
                        require_read_only: false,
                        reject_destructive: false,
                        require_destructive: false,
                    },
                    verdict: Verdict::Gate,
                });
            }
        }
        let needs: BTreeSet<String> = self.require_env.iter().cloned().collect();
        Policy::from_layer(PolicyLayer {
            rules,
            blocked_tools,
            needs,
            max_budget_micros: None,
            allow_unpriced: true,
            argument_rules: rules_or_refusal(route_key, &self.argument_rules),
        })
    }
}
