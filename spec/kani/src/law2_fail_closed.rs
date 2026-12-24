//! Law 2, fail-closed needs: a layer that allows everything still denies with
//! `UnsatisfiedNeed` when its need is missing, and `authorize_hop` refuses the
//! hop with `UnsatisfiedNeed`.
//!
//! 1. `law2_missing_need_denies_*`: the real `PolicyLayer::evaluate`, for any
//!    ASCII need of 1 to 3 bytes, a context that holds one other need of 1 to
//!    3 bytes or, for 3 bytes, none, and any HTTP or MCP request over the
//!    alphabets in `sym.rs`. The layer's rule allows what it matches, and
//!    `RuleMatcher::matches` is replaced by any answer, so this holds
//!    whatever the rule matches.
//! 2. `law2_policy_decides_as_its_layer`: a policy of one layer evaluates to
//!    whatever its layer does. Law 1 covers more layers.
//! 3. `law2_hop_refuses_missing_need`: whenever the evaluator says that, for
//!    whatever policy, request and context, `authorize_hop` refuses with
//!    `UnsatisfiedNeed`, approved or not. The evaluator is replaced as in
//!    law 7 (`crate::hop`), and the lease is the fixed root grant in
//!    `grant.rs`, verified under ideal signatures.

use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    AuthorizeError, DecisionReason, EvalContext, Evaluation, Policy, PolicyLayer, PolicyRule,
    RequestTarget, RouteMatcher, RuleMatcher, ToolMatcher, Verdict,
};

use crate::alloc::allocating;
use crate::hop::{self, hop_proof};
use crate::layer;
use crate::sym::{self, any_ascii, http_target, ranked, set, text, tool_target};

/// `RuleMatcher::matches` with any answer, each time.
#[allow(dead_code)] // Reached only through `#[kani::stub]`.
fn matches_or_not(_: &RuleMatcher, _: &RequestTarget) -> bool {
    kani::any()
}

/// A layer with this need and one rule that allows what it matches.
fn allows(need: String) -> ManuallyDrop<PolicyLayer> {
    ManuallyDrop::new(PolicyLayer {
        rules: vec![PolicyRule {
            // The stub answers for it.
            matcher: RuleMatcher::McpTool {
                route: RouteMatcher::Any,
                tool: ToolMatcher::Any,
                require_read_only: false,
                reject_destructive: false,
                require_destructive: false,
            },
            verdict: Verdict::Allow,
        }],
        blocked_tools: BTreeSet::new(),
        needs: set([need]),
        max_budget_micros: Some(1_000_000),
        allow_unpriced: true,
        argument_rules: BTreeSet::new(),
    })
}

/// A need of `M` bytes, missing from `ctx`, for either kind of request.
fn denied(missing: &[u8], ctx: &EvalContext) {
    let layer = allows(text(missing).to_owned());
    for target in [
        ManuallyDrop::new(http_target()),
        ManuallyDrop::new(tool_target()),
    ] {
        let eval = layer.evaluate(&target, ctx);
        assert!(eval.verdict == Verdict::Deny);
        assert!(eval.reason == DecisionReason::UnsatisfiedNeed);
    }
    kani::cover!(true, "both kinds of request");
}

fn holds_other<const O: usize>(missing: &[u8]) -> ManuallyDrop<EvalContext> {
    let other = any_ascii::<O>();
    kani::assume(other.as_slice() != missing);
    ManuallyDrop::new(EvalContext {
        satisfied_needs: set([text(&other).to_owned()]),
    })
}

macro_rules! missing_need_proof {
    ($($name:ident: $missing:literal, $other:literal;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(latch_kernel::RuleMatcher::matches, matches_or_not)]
            fn $name() {
                let missing = any_ascii::<$missing>();
                denied(&missing, &holds_other::<$other>(&missing));
            }
        }
    )+};
}

// The bytes in the missing need, and in the one the context holds.
missing_need_proof! {
    law2_missing_need_denies_1_1: 1, 1;
    law2_missing_need_denies_1_2: 1, 2;
    law2_missing_need_denies_1_3: 1, 3;
    law2_missing_need_denies_2_1: 2, 1;
    law2_missing_need_denies_2_2: 2, 2;
    law2_missing_need_denies_2_3: 2, 3;
    law2_missing_need_denies_3_1: 3, 1;
    law2_missing_need_denies_3_2: 3, 2;
    law2_missing_need_denies_3_3: 3, 3;
}

allocating! {
    #[kani::unwind(5)]
    #[kani::stub(latch_kernel::RuleMatcher::matches, matches_or_not)]
    fn law2_missing_need_denies_empty_context() {
        denied(&any_ascii::<3>(), &EvalContext::default());
    }
}

allocating! {
    #[kani::unwind(5)]
    #[kani::stub(latch_kernel::PolicyLayer::evaluate, crate::layer::decided)]
    fn law2_policy_decides_as_its_layer() {
        let decision = sym::evaluation();
        layer::decide(decision, decision);
        let policy = ManuallyDrop::new(Policy::from_layer(ranked(1)));
        let target = ManuallyDrop::new(tool_target());
        assert!(policy.evaluate(&target, &EvalContext::default()) == decision);
        kani::cover!(decision.verdict == Verdict::Deny, "Deny");
    }
}

hop_proof! {
    fn law2_hop_refuses_missing_need() {
        let policy = ManuallyDrop::new(Policy::from_layer(ranked(1)));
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
