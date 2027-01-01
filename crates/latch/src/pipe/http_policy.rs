use std::collections::BTreeSet;

use latch_kernel::{
    CanonicalPath, HttpMethod, MethodMatcher, Policy, PolicyLayer, PolicyRule, RouteKey,
    RouteMatcher, RuleMatcher, ToolId, ToolName, Verdict,
};

use crate::tool_rules::any_tool;

/// The routes that `blocked_tools` names, as in `<route>__<tool>`.
pub(crate) fn named_routes(blocked_tools: &[String]) -> BTreeSet<RouteKey> {
    let named = blocked_tools.iter();
    named
        .filter_map(|entry| ToolId::parse_wire(entry).ok())
        .map(|id| id.route().clone())
        .collect()
}

/// Builds an HTTP policy from allowed routes, optional `gate_paths`, and `blocked_tools`.
pub fn build_http_policy(
    routes: &[RouteKey],
    gate_paths: &[String],
    blocked_tools: &[String],
    needs: &BTreeSet<String>,
    budget_micros: Option<u64>,
    allow_unpriced: bool,
) -> Result<Policy, String> {
    let root_path = CanonicalPath::parse("/").map_err(|e| e.to_string())?;
    let mut rules = Vec::new();

    for r in routes {
        rules.push(PolicyRule {
            matcher: RuleMatcher::Http {
                route: RouteMatcher::Exact(r.clone()),
                methods: MethodMatcher::Any,
                path_prefix: root_path.clone(),
            },
            verdict: Verdict::Allow,
        });
        rules.push(PolicyRule {
            matcher: any_tool(RouteMatcher::Exact(r.clone())),
            verdict: Verdict::Allow,
        });
    }

    for spec in gate_paths {
        let (m_raw, p_raw) = spec
            .split_once(' ')
            .ok_or_else(|| format!("gate spec must be '<METHOD> <path>', got '{spec}'"))?;
        let method = HttpMethod::parse(m_raw).map_err(|e| e.to_string())?;
        // Policy reads `/b/%61dmin` as `/b/admin`. Gates name paths in plain
        // characters, so what is gated is what is written.
        if p_raw.contains('%') {
            return Err(format!("gate path must not contain '%', got '{spec}'"));
        }
        let path_prefix = CanonicalPath::parse(p_raw.trim()).map_err(|e| e.to_string())?;
        rules.push(PolicyRule {
            matcher: RuleMatcher::Http {
                route: RouteMatcher::Any,
                methods: MethodMatcher::OneOf(BTreeSet::from([method])),
                path_prefix,
            },
            verdict: Verdict::Gate,
        });
    }

    let mut blocked_set = BTreeSet::new();
    for entry in blocked_tools {
        // A tool name may contain `__`, so an entry can read both as a wire name
        // and as a bare tool. Block both readings.
        if let Ok(tid) = ToolId::parse_wire(entry) {
            blocked_set.insert(tid);
        }
        if let Ok(tool_name) = ToolName::parse(entry) {
            for r in routes {
                blocked_set.insert(ToolId::new(r.clone(), tool_name.clone()));
            }
        }
    }

    Ok(Policy::from_layer(PolicyLayer {
        rules,
        blocked_tools: blocked_set,
        needs: needs.clone(),
        max_budget_micros: budget_micros,
        allow_unpriced,
        argument_rules: BTreeSet::new(),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_gate_path_with_escapes_is_refused() {
        // Policy compares escapes as written: this gate would miss `/b/admin`.
        let gate = |p: &str| {
            let routes = [RouteKey::parse("s3").unwrap()];
            build_http_policy(
                &routes,
                &[format!("DELETE {p}")],
                &[],
                &BTreeSet::new(),
                None,
                true,
            )
        };
        assert!(gate("/b/admin").is_ok());
        assert!(gate("/b/%61dmin").is_err());
    }

    #[test]
    fn a_blocked_tool_that_reads_two_ways_is_blocked_both_ways() {
        let routes = [RouteKey::parse("reports").unwrap()];
        let blocked = ["a___b".to_owned()];
        let policy =
            build_http_policy(&routes, &[], &blocked, &BTreeSet::new(), None, true).unwrap();
        for (route, tool) in [("reports", "a___b"), ("a_", "b")] {
            let target = latch_kernel::RequestTarget::McpTool {
                route: RouteKey::parse(route).unwrap(),
                tool: ToolName::parse(tool).unwrap(),
                annotations: latch_kernel::ToolAnnotations::default(),
            };
            let got = policy.evaluate(&target, &latch_kernel::EvalContext::default());
            assert_eq!(got.verdict, Verdict::Hide, "{route} {tool}");
        }
    }
}
