//! Law 2, fail-closed needs: a layer that allows everything still denies with
//! `UnsatisfiedNeed` when its need is missing, and `authorize_hop` refuses the
//! hop with `UnsatisfiedNeed`.
//!
//! 1. `law2_missing_need_denies_*`: the real evaluator, for any ASCII need of 1
//!    to 3 bytes, a context that is empty or holds one other need of 1 to 3
//!    bytes, and any HTTP or MCP request over the alphabets in `sym.rs`, one kind of
//!    request and one length of need per harness.
//! 2. `law2_hop_refuses_missing_need`: whenever the evaluator says that, for
//!    whatever policy, request and context, `authorize_hop` refuses with
//!    `UnsatisfiedNeed`, approved or not. The evaluator is replaced as in
//!    law 7 (`crate::hop`), and the lease is the fixed root grant in
//!    `grant.rs`, verified under ideal signatures.

use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    AuthorizeError, CanonicalPath, DecisionReason, EvalContext, Evaluation, MethodMatcher, Policy,
    PolicyLayer, PolicyRule, RequestTarget, RouteMatcher, RuleMatcher, ToolMatcher, Verdict,
};

use crate::alloc::allocating;
use crate::hop::{self, hop_proof};
use crate::sym::{any_ascii, http_target, ranked, set, text, tool_target};

/// Allows every request, given `need`.
fn allows_all(need: String) -> Policy {
    Policy::from_layer(PolicyLayer {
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
        needs: set([need]),
        max_budget_micros: Some(1_000_000),
        allow_unpriced: true,
        argument_rules: BTreeSet::new(),
    })
}

fn denied(policy: &Policy, target: &RequestTarget, ctx: &EvalContext) {
    let eval = policy.evaluate(target, ctx);
    assert!(eval.verdict == Verdict::Deny);
    assert!(eval.reason == DecisionReason::UnsatisfiedNeed);
}

/// A need of `M` bytes, missing from the empty context and from ones that
/// hold another need of 1, 2 or 3 bytes.
fn missing_need<const M: usize>(target: &RequestTarget) {
    let missing = any_ascii::<M>();
    let policy = ManuallyDrop::new(allows_all(text(&missing).to_owned()));
    denied(&policy, target, &EvalContext::default());
    denied(&policy, target, &holds_other::<1>(&missing));
    denied(&policy, target, &holds_other::<2>(&missing));
    denied(&policy, target, &holds_other::<3>(&missing));
}

fn holds_other<const O: usize>(missing: &[u8]) -> ManuallyDrop<EvalContext> {
    let other = any_ascii::<O>();
    kani::assume(other.as_slice() != missing);
    ManuallyDrop::new(EvalContext {
        satisfied_needs: set([text(&other).to_owned()]),
    })
}

macro_rules! missing_need_proof {
    ($($name:ident: $target:ident, $len:literal;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            fn $name() {
                missing_need::<$len>(&ManuallyDrop::new($target()));
                kani::cover!(true, "every context is checked");
            }
        }
    )+};
}

missing_need_proof! {
    law2_missing_need_denies_http_1: http_target, 1;
    law2_missing_need_denies_http_2: http_target, 2;
    law2_missing_need_denies_http_3: http_target, 3;
    law2_missing_need_denies_tool_1: tool_target, 1;
    law2_missing_need_denies_tool_2: tool_target, 2;
    law2_missing_need_denies_tool_3: tool_target, 3;
}

hop_proof! {
    fn law2_hop_refuses_missing_need() {
        let policy = ManuallyDrop::new(Policy::from_layer(ranked(Verdict::Allow)));
        let missing = Evaluation {
            verdict: Verdict::Deny,
            reason: DecisionReason::UnsatisfiedNeed,
        };
        let refused = hop::authorize(&policy, None, tool_target(), missing, false, |hop| {
            let approval = hop.any_approval();
            (hop.run(None).unwrap_err(), hop.run(Some(&approval)).unwrap_err())
        });
        assert!(refused.0 == AuthorizeError::UnsatisfiedNeed);
        assert!(refused.1 == AuthorizeError::UnsatisfiedNeed);
        kani::cover!(true, "the hop is refused");
    }
}
