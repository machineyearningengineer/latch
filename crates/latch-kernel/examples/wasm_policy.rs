//! Disposable no-import smoke binary. No exported authorization capability.
#![forbid(unsafe_code)]
use latch_kernel::{
    EvalContext, Policy, PolicyLayer, PolicyRule, RequestTarget, RouteKey, RouteMatcher,
    RuleMatcher, ToolAnnotations, ToolMatcher, ToolName, Verdict, parse_money_micros,
};

fn main() -> Result<(), &'static str> {
    let route = RouteKey::parse("issues").map_err(|_| "route")?;
    let policy = Policy::from_layer(PolicyLayer {
        rules: vec![PolicyRule {
            matcher: RuleMatcher::McpTool {
                route: RouteMatcher::Exact(route.clone()),
                tool: ToolMatcher::Any,
                require_read_only: true,
                reject_destructive: true,
                require_destructive: false,
            },
            verdict: Verdict::Allow,
        }],
        max_budget_micros: Some(parse_money_micros("0.50").map_err(|_| "money")?.micros),
        ..Default::default()
    });
    for (destructive, expected) in [(false, Verdict::Allow), (true, Verdict::Deny)] {
        let target = RequestTarget::McpTool {
            route: route.clone(),
            tool: ToolName::parse("inspect").map_err(|_| "tool")?,
            annotations: ToolAnnotations {
                read_only_hint: Some(true),
                destructive_hint: Some(destructive),
            },
        };
        assert_eq!(
            policy.evaluate(&target, &EvalContext::default()).verdict,
            expected
        );
    }
    assert_eq!(policy.max_budget_micros(), Some(500_000));
    Ok(())
}
