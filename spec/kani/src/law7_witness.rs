//! Law 7, the `AuthorizedHop` witness is sound. For the evaluation the
//! effective (optionally OBO-intersected) policy gives: `Allow` yields a hop
//! bound to the frame's canonical digest; `Gate` without approval yields
//! `GateRequired` carrying that digest, any proof naming another lease or
//! digest yields `InvalidApprovalProof`, and the matching proof yields a hop
//! carrying its gate ID; `Deny` yields `UnsatisfiedNeed` for that reason and
//! `Denied` with any other; `Hide` yields `Hidden`.
//!
//! A call that breaks an argument rule is refused with `ArgumentRefused`, or as
//! it already was, approved or not (`law7_broken_rule_refuses_*`).
//!
//! The evaluation, the digest and the approval are any, for any policy and
//! request (`crate::hop` says how). `law7_every_verdict_is_reached_*` run the
//! real `PolicyLayer::evaluate`, so the four cases are ones a layer can
//! produce, and `law2_policy_decides_as_its_layer` carries them to a policy. The lease
//! is the fixed root grant in `grant.rs`, under ideal signatures.

use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    ApprovalProof, AuthorizeError, DecisionReason, EvalContext, Evaluation, LeaseId, MethodMatcher,
    Policy, PolicyLayer, PolicyRule, RequestTarget, RouteMatcher, RuleMatcher, ToolId, ToolMatcher,
    Verdict,
};

use crate::alloc::allocating;
use crate::hop::{self, Hop, hop_proof};
use crate::sym;

const LOW: u64 = 1;
const HIGH: u64 = 2;

/// A policy that stands for any; see `sym::ranked`.
fn policy(rank: u64) -> ManuallyDrop<Policy> {
    ManuallyDrop::new(Policy::from_layer(sym::ranked(rank)))
}

/// This verdict, for any reason.
fn decision(verdict: Verdict) -> Evaluation {
    Evaluation {
        verdict,
        ..sym::evaluation()
    }
}

/// Runs `$check` on a hop whose effective policy evaluates to `$verdict`:
/// one policy alone, and one intersected with a user's.
macro_rules! witness_proof {
    ($($check:ident, $verdict:ident: $alone:ident, $obo:ident;)+) => {$(
        hop_proof! { fn $alone() {
            let evaluation = decision(Verdict::$verdict);
            hop::authorize(&policy(LOW), None, sym::tool_target(), evaluation, false, |hop| {
                $check(hop, evaluation);
            });
        } }
        hop_proof! { fn $obo() {
            let evaluation = decision(Verdict::$verdict);
            let (policy, user) = (policy(LOW), policy(HIGH));
            hop::authorize(&policy, Some(&user), sym::http_target(), evaluation, false, |hop| {
                $check(hop, evaluation);
            });
        } }
    )+};
}

witness_proof! {
    allow_yields_a_hop, Allow: law7_allow_yields_a_hop, law7_allow_yields_a_hop_obo;
    gate_requires_approval, Gate: law7_gate_requires_approval, law7_gate_requires_approval_obo;
    gate_refuses_wrong_approval, Gate: law7_gate_refuses_wrong_approval, law7_gate_refuses_wrong_approval_obo;
    gate_takes_its_approval, Gate: law7_gate_takes_its_approval, law7_gate_takes_its_approval_obo;
    deny_refuses, Deny: law7_deny_refuses, law7_deny_refuses_obo;
    hide_refuses, Hide: law7_hide_refuses, law7_hide_refuses_obo;
}

fn allow_yields_a_hop(hop: &Hop<'_>, _: Evaluation) {
    let allowed = hop.run(None).unwrap();
    assert!(allowed.request_digest() == hop.digest);
    assert!(allowed.approved_gate_id().is_none());
    kani::cover!(true, "allowed");
}

fn gate_requires_approval(hop: &Hop<'_>, _: Evaluation) {
    let refused = hop.run(None).unwrap_err();
    let request_digest = hop.digest;
    assert!(refused == AuthorizeError::GateRequired { request_digest });
    kani::cover!(true, "a gate");
}

fn gate_refuses_wrong_approval(hop: &Hop<'_>, _: Evaluation) {
    let wrong = hop.any_approval();
    kani::assume(wrong.lease_id != hop.lease.jti() || wrong.request_digest != hop.digest);
    assert!(hop.run(Some(&wrong)).unwrap_err() == AuthorizeError::InvalidApprovalProof);
    kani::cover!(
        wrong.lease_id == hop.lease.jti(),
        "a wrong digest for this lease"
    );
    kani::cover!(
        wrong.request_digest == hop.digest,
        "another lease's approval of this request"
    );
}

/// The approval of this request for this lease, by any gate.
fn approval(hop: &Hop<'_>) -> ApprovalProof {
    ApprovalProof {
        gate_id: LeaseId(kani::any()),
        lease_id: hop.lease.jti(),
        request_digest: hop.digest,
    }
}

fn gate_takes_its_approval(hop: &Hop<'_>, _: Evaluation) {
    let good = approval(hop);
    let approved = hop.run(Some(&good)).unwrap();
    assert!(approved.approved_gate_id() == Some(good.gate_id));
    assert!(approved.request_digest() == hop.digest);
    kani::cover!(true, "approved");
}

fn deny_refuses(hop: &Hop<'_>, evaluation: Evaluation) {
    let refused = hop.run(None).unwrap_err();
    if evaluation.reason == DecisionReason::UnsatisfiedNeed {
        assert!(refused == AuthorizeError::UnsatisfiedNeed);
        kani::cover!(true, "a missing need");
    } else {
        assert!(refused == AuthorizeError::Denied(evaluation.reason));
        kani::cover!(true, "another reason");
    }
}

fn hide_refuses(hop: &Hop<'_>, _: Evaluation) {
    assert!(hop.run(None).unwrap_err() == AuthorizeError::Hidden);
    kani::cover!(true, "hidden");
}

/// A call that breaks an argument rule, with its approval or none.
macro_rules! broken_rule_proof {
    ($($name:ident: $verdict:ident, $approved:literal, { $($refusal:tt)+ };)+) => {$(
        hop_proof! { fn $name() {
            let evaluation = decision(Verdict::$verdict);
            hop::authorize(&policy(LOW), None, sym::tool_target(), evaluation, true, |hop| {
                let approval = approval(hop);
                let refused = ManuallyDrop::new(hop.run($approved.then_some(&approval)));
                assert!(matches!(&*refused, $($refusal)+));
                kani::cover!(true, "refused");
            });
        } }
    )+};
}

broken_rule_proof! {
    law7_broken_rule_refuses_allow_unapproved: Allow, false, { Err(AuthorizeError::ArgumentRefused { rule, argument }) if rule == hop::BROKEN.0 && argument == hop::BROKEN.1 };
    law7_broken_rule_refuses_allow_approved: Allow, true, { Err(AuthorizeError::ArgumentRefused { rule, argument }) if rule == hop::BROKEN.0 && argument == hop::BROKEN.1 };
    law7_broken_rule_refuses_gate_unapproved: Gate, false, { Err(AuthorizeError::ArgumentRefused { rule, argument }) if rule == hop::BROKEN.0 && argument == hop::BROKEN.1 };
    law7_broken_rule_refuses_gate_approved: Gate, true, { Err(AuthorizeError::ArgumentRefused { rule, argument }) if rule == hop::BROKEN.0 && argument == hop::BROKEN.1 };
    law7_broken_rule_refuses_deny_unapproved: Deny, false, { Err(AuthorizeError::Denied(_) | AuthorizeError::UnsatisfiedNeed) };
    law7_broken_rule_refuses_deny_approved: Deny, true, { Err(AuthorizeError::Denied(_) | AuthorizeError::UnsatisfiedNeed) };
    law7_broken_rule_refuses_hide_unapproved: Hide, false, { Err(AuthorizeError::Hidden) };
    law7_broken_rule_refuses_hide_approved: Hide, true, { Err(AuthorizeError::Hidden) };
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
    let layer = ManuallyDrop::new(PolicyLayer {
        rules: vec![PolicyRule {
            matcher,
            verdict: rule,
        }],
        blocked_tools: sym::set([blocked]),
        needs,
        max_budget_micros: None,
        allow_unpriced: false,
        argument_rules: BTreeSet::new(),
    });
    let verdict = layer.evaluate(target, &EvalContext::default()).verdict;
    assert!(verdict == expected);
    verdict
}

macro_rules! every_verdict {
    ($($met:ident, $unmet:ident: $target:ident, $matcher:expr;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            fn $met() {
                let target = ManuallyDrop::new(sym::$target());
                let verdict = verdict_of($matcher, &target, BTreeSet::new());
                kani::cover!(verdict == Verdict::Allow, "Allow, empty context");
                kani::cover!(verdict == Verdict::Gate, "Gate, empty context");
                kani::cover!(verdict == Verdict::Deny, "Deny");
                kani::cover!(verdict == Verdict::Hide, "Hide");
            }
        }
        allocating! {
            #[kani::unwind(5)]
            fn $unmet() {
                let target = ManuallyDrop::new(sym::$target());
                let verdict = verdict_of($matcher, &target, sym::set(["x".to_owned()]));
                kani::cover!(verdict == Verdict::Deny, "Deny");
                kani::cover!(verdict == Verdict::Hide, "Hide");
            }
        }
    )+};
}

every_verdict! {
    law7_every_verdict_is_reached_http, law7_unmet_need_refuses_http: http_target, RuleMatcher::Http {
        route: RouteMatcher::Exact(sym::any_route()),
        methods: MethodMatcher::Any,
        path_prefix: sym::path(),
    };
    law7_every_verdict_is_reached_tool, law7_unmet_need_refuses_tool: tool_target, RuleMatcher::McpTool {
        route: RouteMatcher::Exact(sym::any_route()),
        tool: ToolMatcher::Exact(sym::any_tool()),
        require_read_only: kani::any(),
        reject_destructive: kani::any(),
        require_destructive: kani::any(),
    };
}
