//! Law 7, the `AuthorizedHop` witness is sound. For the verdict the effective
//! (optionally OBO-intersected) policy gives: `Allow` yields a hop bound to the
//! frame's canonical digest; `Gate` without approval yields `GateRequired`
//! carrying that digest, any proof naming another lease or digest yields
//! `InvalidApprovalProof`, and the matching proof yields a hop carrying its
//! gate ID; `Deny` yields `Denied` or `UnsatisfiedNeed`; `Hide` yields
//! `Hidden`.
//!
//! Bounds: the policy, and the OBO policy when there is one, are each one
//! layer of one rule over the alphabets in `sym.rs`; the target is any HTTP
//! or MCP request over those alphabets; the context is empty or three needs,
//! `z`, `x` or the unused `v`, and `y` or the unused `w` (`sym::ctx`); each layer has no need or one; the payload is any 2 bytes; the wrong proof is any gate ID,
//! lease ID and digest except the matching pair. The lease is the fixed root
//! grant in `grant.rs`. Hashing is the ideal oracle and signatures are ideal.

use latch_kernel::{
    ApprovalProof, AuthorizeError, LeaseId, Policy, RequestFrame, Verdict, authorize_hop,
};

use crate::grant::verified;
use crate::ideal::ideal_crypto;
use crate::sym::{self, target};

ideal_crypto! {
    #[kani::unwind(5)]
    fn law7_witness_soundness_without_obo() {
        witness_soundness(None);
    }
}

ideal_crypto! {
    #[kani::unwind(5)]
    fn law7_witness_soundness_with_obo() {
        witness_soundness(Some(sym::policy::<1>()));
    }
}

fn witness_soundness(obo: Option<Policy>) {
    let policy = sym::policy::<1>();
    let target = target();
    let payload: [u8; 2] = kani::any();

    let lease = verified();
    let ctx = sym::ctx();
    let frame = RequestFrame::new(target.clone(), &payload);
    let effective = match &obo {
        Some(user) => policy.intersect(user),
        None => policy.clone(),
    };
    let verdict = effective.evaluate(&target, &ctx).verdict;
    // The empty context still reaches every verdict that needs no need; xtask
    // fails the proof if a cover is unsatisfied.
    let empty = ctx.satisfied_needs.is_empty();
    kani::cover!(empty && verdict == Verdict::Allow, "Allow, empty context");
    kani::cover!(empty && verdict == Verdict::Gate, "Gate, empty context");
    kani::cover!(verdict == Verdict::Deny, "Deny");
    kani::cover!(verdict == Verdict::Hide, "Hide");
    let digest = frame.canonical_digest();
    let unapproved = authorize_hop(&lease, &policy, obo.as_ref(), &frame, &ctx, None);

    match verdict {
        Verdict::Allow => {
            assert_eq!(unapproved.unwrap().request_digest(), digest);
        }
        Verdict::Gate => {
            assert_eq!(
                unapproved.unwrap_err(),
                AuthorizeError::GateRequired {
                    request_digest: digest
                }
            );
            let wrong = ApprovalProof {
                gate_id: LeaseId(kani::any()),
                lease_id: LeaseId(kani::any()),
                request_digest: kani::any(),
            };
            kani::assume(wrong.lease_id != lease.jti() || wrong.request_digest != digest);
            kani::cover!(
                wrong.lease_id == lease.jti(),
                "a wrong digest for this lease"
            );
            assert_eq!(
                authorize_hop(&lease, &policy, obo.as_ref(), &frame, &ctx, Some(&wrong))
                    .unwrap_err(),
                AuthorizeError::InvalidApprovalProof
            );
            let gate_id = LeaseId(kani::any());
            let good = ApprovalProof {
                gate_id,
                lease_id: lease.jti(),
                request_digest: digest,
            };
            let hop =
                authorize_hop(&lease, &policy, obo.as_ref(), &frame, &ctx, Some(&good)).unwrap();
            assert_eq!(hop.approved_gate_id(), Some(gate_id));
            assert_eq!(hop.request_digest(), digest);
        }
        Verdict::Deny => {
            assert!(matches!(
                unapproved,
                Err(AuthorizeError::Denied(_) | AuthorizeError::UnsatisfiedNeed)
            ));
        }
        Verdict::Hide => {
            assert_eq!(unapproved.unwrap_err(), AuthorizeError::Hidden);
        }
    }
}
