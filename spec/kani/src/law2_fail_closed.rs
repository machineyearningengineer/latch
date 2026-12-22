//! Law 2, fail-closed needs: a layer that allows everything still denies with
//! `UnsatisfiedNeed` when its need is missing, and `authorize_hop` refuses the
//! hop with `UnsatisfiedNeed`.
//!
//! Bounds: the missing need is any ASCII string of 1 to 3 bytes; the context
//! is empty or holds one other need of 1 to 3 bytes; the target is any HTTP or
//! MCP request over routes `{a, b}`; the payload is `{}`. The lease is the
//! fixed root grant in `grant.rs`, verified under ideal signatures.

use std::collections::BTreeSet;

use latch_kernel::{
    AuthorizeError, CanonicalPath, DecisionReason, EvalContext, MethodMatcher, Policy, PolicyLayer,
    PolicyRule, RequestFrame, RouteMatcher, RuleMatcher, ToolMatcher, Verdict, authorize_hop,
};

use crate::grant::verified;
use crate::ideal::ideal_crypto;
use crate::sym::{ascii, set, target};

ideal_crypto! {
    #[kani::unwind(5)]
    fn law2_fail_closed_need() {
        let missing = ascii::<3>(1);
        let other = ascii::<3>(1);
        kani::assume(other != missing);
        let ctx = if kani::any() {
            EvalContext::default()
        } else {
            EvalContext { satisfied_needs: set([other]) }
        };
        let policy = Policy::from_layer(PolicyLayer {
            rules: vec![
                PolicyRule {
                    matcher: RuleMatcher::Http {
                        route: RouteMatcher::Any,
                        methods: MethodMatcher::Any,
                        path_prefix: CanonicalPath::parse("/").unwrap(),
                    },
                    verdict: Verdict::Allow,
                },
                PolicyRule {
                    matcher: RuleMatcher::McpTool {
                        route: RouteMatcher::Any,
                        tool: ToolMatcher::Any,
                        require_read_only: false,
                        reject_destructive: false,
                        require_destructive: false,
                    },
                    verdict: Verdict::Allow,
                },
            ],
            blocked_tools: BTreeSet::new(),
            needs: set([missing]),
            max_budget_micros: Some(1_000_000),
            allow_unpriced: true,
        });
        let target = target();
        kani::cover!(!ctx.satisfied_needs.is_empty(), "another need is satisfied");
        kani::cover!(ctx.satisfied_needs.is_empty(), "no need is satisfied");

        let eval = policy.evaluate(&target, &ctx);
        assert_eq!(eval.verdict, Verdict::Deny);
        assert_eq!(eval.reason, DecisionReason::UnsatisfiedNeed);

        let lease = verified();
        let frame = RequestFrame::new(target, b"{}");
        let refused = authorize_hop(&lease, &policy, None, &frame, &ctx, None).unwrap_err();
        assert_eq!(refused, AuthorizeError::UnsatisfiedNeed);
    }
}
