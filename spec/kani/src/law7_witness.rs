//! Law 7, the `AuthorizedHop` witness is sound. For the evaluation the
//! effective (optionally OBO-intersected) policy gives: `Allow` yields a hop
//! bound to the frame's canonical digest; `Gate` without approval yields
//! `GateRequired` carrying that digest, any proof naming another lease or
//! digest yields `InvalidApprovalProof`, and the matching proof yields a hop
//! carrying its gate ID; `Deny` yields `UnsatisfiedNeed` for that reason and
//! `Denied` with any other; `Hide` yields `Hidden`.
//!
//! A call that breaks an argument rule is refused with `ArgumentRefused`, or as
//! it already was, approved or not (`law7_broken_rule_refuses`).
//!
//! The evaluation, the digest and the approval are any, for any policy and
//! request (`crate::hop` says how). `law7_every_verdict_is_reached_*` run the
//! real evaluator, so the four cases are ones a policy can produce. The lease
//! is the fixed root grant in `grant.rs`, under ideal signatures.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    ApprovalProof, AuthorizeError, DecisionReason, EvalContext, LeaseId, MethodMatcher, Policy,
    PolicyLayer, PolicyRule, RequestTarget, RouteMatcher, RuleMatcher, ToolId, ToolMatcher,
    Verdict,
};

use crate::alloc::allocating;
use crate::hop::{self, hop_proof};
use crate::layer;
use crate::sym;

hop_proof! {
    fn law7_witness_soundness_without_obo() {
        witness_soundness(&policy(LOW), None, sym::tool_target());
    }
}

const LOW: u64 = 1;
const HIGH: u64 = 2;

/// A policy that stands for any; see `sym::ranked`.
fn policy(rank: u64) -> ManuallyDrop<Policy> {
    ManuallyDrop::new(Policy::from_layer(sym::ranked(rank)))
}

// The policy and the user's in each order they can stand in. Intersecting the
// two compares the user's layer with the policy's, once.
hop_proof! {
    fn law7_witness_soundness_with_obo_lower() {
        layer::always(Ordering::Greater);
        witness_soundness(&policy(LOW), Some(&policy(HIGH)), sym::http_target());
    }
}

hop_proof! {
    fn law7_witness_soundness_with_obo_higher() {
        layer::always(Ordering::Less);
        witness_soundness(&policy(HIGH), Some(&policy(LOW)), sym::http_target());
    }
}

hop_proof! {
    fn law7_witness_soundness_with_obo_same() {
        layer::always(Ordering::Equal);
        let policy = policy(LOW);
        witness_soundness(&policy, Some(&policy), sym::http_target());
    }
}

fn witness_soundness(policy: &Policy, obo: Option<&Policy>, target: RequestTarget) {
    let evaluation = sym::evaluation();
    let verdict = evaluation.verdict;
    kani::cover!(verdict == Verdict::Allow, "Allow");
    kani::cover!(verdict == Verdict::Gate, "Gate");
    kani::cover!(verdict == Verdict::Deny, "Deny");
    kani::cover!(verdict == Verdict::Hide, "Hide");
    hop::authorize(policy, obo, target, evaluation, false, |hop| {
        let unapproved = hop.run(None);
        match verdict {
            Verdict::Allow => {
                let allowed = unapproved.unwrap();
                assert!(allowed.request_digest() == hop.digest);
                assert!(allowed.approved_gate_id().is_none());
            }
            Verdict::Gate => {
                assert!(
                    unapproved.unwrap_err()
                        == AuthorizeError::GateRequired {
                            request_digest: hop.digest
                        }
                );
                let wrong = hop.any_approval();
                kani::assume(
                    wrong.lease_id != hop.lease.jti() || wrong.request_digest != hop.digest,
                );
                kani::cover!(
                    wrong.lease_id == hop.lease.jti(),
                    "a wrong digest for this lease"
                );
                kani::cover!(
                    wrong.request_digest == hop.digest,
                    "another lease's approval of this request"
                );
                assert!(hop.run(Some(&wrong)).unwrap_err() == AuthorizeError::InvalidApprovalProof);
                let good = ApprovalProof {
                    gate_id: LeaseId(kani::any()),
                    lease_id: hop.lease.jti(),
                    request_digest: hop.digest,
                };
                let approved = hop.run(Some(&good)).unwrap();
                assert!(approved.approved_gate_id() == Some(good.gate_id));
                assert!(approved.request_digest() == hop.digest);
            }
            Verdict::Deny => {
                let refused = unapproved.unwrap_err();
                if evaluation.reason == DecisionReason::UnsatisfiedNeed {
                    assert!(refused == AuthorizeError::UnsatisfiedNeed);
                } else {
                    assert!(refused == AuthorizeError::Denied(evaluation.reason));
                }
            }
            Verdict::Hide => {
                assert!(unapproved.unwrap_err() == AuthorizeError::Hidden);
            }
        }
    });
}

hop_proof! {
    fn law7_broken_rule_refuses() {
        let evaluation = sym::evaluation();
        let target = sym::tool_target();
        hop::authorize(&policy(LOW), None, target, evaluation, true, |hop| {
            let approval = ApprovalProof {
                gate_id: LeaseId(kani::any()),
                lease_id: hop.lease.jti(),
                request_digest: hop.digest,
            };
            for approval in [None, Some(&approval)] {
                let refused = ManuallyDrop::new(hop.run(approval));
                match evaluation.verdict {
                    Verdict::Allow | Verdict::Gate => {
                        kani::cover!(approval.is_some(), "an approved call that breaks a rule");
                        assert!(matches!(
                            &*refused,
                            Err(AuthorizeError::ArgumentRefused { rule, argument })
                                if rule == hop::BROKEN.0 && argument == hop::BROKEN.1
                        ));
                    }
                    Verdict::Deny => {
                        assert!(matches!(
                            &*refused,
                            Err(AuthorizeError::Denied(_) | AuthorizeError::UnsatisfiedNeed)
                        ));
                    }
                    Verdict::Hide => {
                        assert!(matches!(&*refused, Err(AuthorizeError::Hidden)));
                    }
                }
            }
        });
    }
}

/// The real evaluator on one rule, one blocked tool and one need or none, in
/// a context that satisfies no need.
fn verdict_of(matcher: RuleMatcher, target: &RequestTarget, needs: BTreeSet<String>) -> Verdict {
    let matched = matcher.matches(target);
    let rule = sym::verdict();
    let blocked = ToolId::new(sym::any_route(), sym::any_tool());
    let is_blocked = match target {
        RequestTarget::Http { .. } => false,
        RequestTarget::McpTool { route, tool, .. } => {
            blocked.route() == route && blocked.tool() == tool
        }
    };
    let expected = if is_blocked || (matched && rule == Verdict::Hide) {
        Verdict::Hide
    } else if !needs.is_empty() || !matched {
        Verdict::Deny
    } else {
        rule
    };
    let policy = ManuallyDrop::new(Policy::from_layer(PolicyLayer {
        rules: vec![PolicyRule {
            matcher,
            verdict: rule,
        }],
        blocked_tools: sym::set([blocked]),
        needs,
        max_budget_micros: None,
        allow_unpriced: false,
        argument_rules: BTreeSet::new(),
    }));
    let verdict = policy.evaluate(target, &EvalContext::default()).verdict;
    assert!(verdict == expected);
    verdict
}

macro_rules! every_verdict {
    ($($name:ident: $target:ident, $matcher:expr;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            fn $name() {
                let target = ManuallyDrop::new(sym::$target());
                let verdict = verdict_of($matcher, &target, BTreeSet::new());
                kani::cover!(verdict == Verdict::Allow, "Allow, empty context");
                kani::cover!(verdict == Verdict::Gate, "Gate, empty context");
                kani::cover!(verdict == Verdict::Deny, "Deny");
                kani::cover!(verdict == Verdict::Hide, "Hide");
                verdict_of($matcher, &target, sym::set(["x".to_owned()]));
            }
        }
    )+};
}

every_verdict! {
    law7_every_verdict_is_reached_http: http_target, RuleMatcher::Http {
        route: RouteMatcher::Exact(sym::any_route()),
        methods: MethodMatcher::Any,
        path_prefix: sym::path(),
    };
    law7_every_verdict_is_reached_tool: tool_target, RuleMatcher::McpTool {
        route: RouteMatcher::Exact(sym::any_route()),
        tool: ToolMatcher::Exact(sym::any_tool()),
        require_read_only: kani::any(),
        reject_destructive: kani::any(),
        require_destructive: kani::any(),
    };
}
