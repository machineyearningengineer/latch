//! Law 7, the `AuthorizedHop` witness is sound. For the evaluation the
//! effective (optionally OBO-intersected) policy gives: `Allow` yields a hop
//! bound to the frame's canonical digest; `Gate` without approval yields
//! `GateRequired` carrying that digest, any proof naming another lease or
//! digest yields `InvalidApprovalProof`, and the matching proof yields a hop
//! carrying its gate ID; `Deny` yields `UnsatisfiedNeed` for that reason and
//! `Denied` with any other; `Hide` yields `Hidden`.
//!
//! The evaluation, the digest and the approval are any, for any policy and
//! request (`crate::hop` says how). `law7_every_verdict_is_reached` runs the
//! real evaluator, so the four cases are ones a policy can produce. The lease
//! is the fixed root grant in `grant.rs`, under ideal signatures.

use latch_kernel::{
    ApprovalProof, AuthorizeError, DecisionReason, EvalContext, LeaseId, Policy, RequestTarget,
    ToolId, Verdict,
};

use crate::alloc::allocating;
use crate::hop::{self, hop_proof};
use crate::sym::{self, flat_policy};

hop_proof! {
    fn law7_witness_soundness_without_obo() {
        witness_soundness(&flat_policy(), None);
    }
}

hop_proof! {
    fn law7_witness_soundness_with_obo() {
        let (policy, user) = (flat_policy(), flat_policy());
        kani::cover!(policy != user, "the user's policy differs");
        witness_soundness(&policy, Some(&user));
    }
}

fn witness_soundness(policy: &Policy, obo: Option<&Policy>) {
    let evaluation = sym::evaluation();
    let verdict = evaluation.verdict;
    kani::cover!(verdict == Verdict::Allow, "Allow");
    kani::cover!(verdict == Verdict::Gate, "Gate");
    kani::cover!(verdict == Verdict::Deny, "Deny");
    kani::cover!(verdict == Verdict::Hide, "Hide");
    hop::authorize(policy, obo, evaluation, |hop| {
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
            Verdict::Hide => assert!(unapproved.unwrap_err() == AuthorizeError::Hidden),
        }
    });
}

allocating! {
    #[kani::unwind(5)]
    fn law7_every_verdict_is_reached() {
        let layer = sym::layer::<1>();
        let (target, ctx) = (sym::target(), EvalContext::default());
        let blocked = match &target {
            RequestTarget::Http { .. } => false,
            RequestTarget::McpTool { route, tool, .. } => layer
                .blocked_tools
                .contains(&ToolId::new(route.clone(), tool.clone())),
        };
        let matched = layer.rules[0].matcher.matches(&target);
        // One rule, and a context that satisfies no need.
        let expected = if blocked || (matched && layer.rules[0].verdict == Verdict::Hide) {
            Verdict::Hide
        } else if !layer.needs.is_empty() || !matched {
            Verdict::Deny
        } else {
            layer.rules[0].verdict
        };
        let verdict = Policy::from_layer(layer).evaluate(&target, &ctx).verdict;
        assert!(verdict == expected);
        kani::cover!(verdict == Verdict::Allow, "Allow, empty context");
        kani::cover!(verdict == Verdict::Gate, "Gate, empty context");
        kani::cover!(verdict == Verdict::Deny, "Deny");
        kani::cover!(verdict == Verdict::Hide, "Hide");
    }
}
