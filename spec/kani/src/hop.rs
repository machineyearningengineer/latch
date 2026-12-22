//! `authorize_hop` for any policy, request and context, for laws 2 and 7.
//!
//! `authorize_hop` reads the effective policy through `Policy::evaluate`, its
//! cap and `allow_unpriced`, and the frame through its route and
//! `RequestFrame::canonical_digest`. [`hop_proof`] replaces the two calls:
//!
//! - `Policy::evaluate` returns the evaluation the harness chose, which can
//!   be any. It asserts it was asked about the effective policy (the policy,
//!   intersected with the user's when there is one), the frame's own target
//!   and the caller's context, so evaluating anything else fails the proof.
//! - `RequestFrame::canonical_digest` returns 32 arbitrary bytes, the same
//!   each time. It asserts it was asked about the frame being authorised.
//!
//! So the proofs hold for every policy, request and digest, not only small
//! ones. Laws 1 and 2 cover what the evaluator itself decides.

use std::mem::ManuallyDrop;
use std::ptr;

use latch_kernel::{
    ApprovalProof, AuthorizeError, AuthorizedHop, EvalContext, Evaluation, LeaseId, Policy,
    RequestFrame, RequestTarget, VerifiedLease, authorize_hop,
};

use crate::grant::verified;

struct Expected {
    effective: Policy,
    target: *const RequestTarget,
    ctx: *const EvalContext,
    frame: *const u8,
    evaluation: Evaluation,
    digest: [u8; 32],
}

static mut EXPECTED: Option<Expected> = None;

fn expected() -> &'static Expected {
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded, and `authorize` sets this
    // once, before anything reads it.
    match unsafe { &EXPECTED } {
        Some(expected) => expected,
        None => unreachable!("`authorize` sets this first"),
    }
}

pub fn stub_evaluate(policy: &Policy, target: &RequestTarget, ctx: &EvalContext) -> Evaluation {
    let expected = expected();
    assert!(ptr::eq(target, expected.target), "the frame's own target");
    assert!(ptr::eq(ctx, expected.ctx), "the caller's context");
    assert!(*policy == expected.effective, "the effective policy");
    expected.evaluation
}

/// `'a: 'a` makes the lifetime a parameter of the function, as it is of the
/// method's `impl`; Kani requires the same count.
pub fn stub_digest<'a>(frame: &RequestFrame<'a>) -> [u8; 32]
where
    'a: 'a,
{
    let expected = expected();
    assert!(
        ptr::from_ref(frame).cast::<u8>() == expected.frame,
        "the frame being authorised"
    );
    expected.digest
}

/// One request, ready to authorise with or without an approval.
pub struct Hop<'a> {
    pub lease: VerifiedLease,
    pub digest: [u8; 32],
    policy: &'a Policy,
    obo: Option<&'a Policy>,
    frame: &'a RequestFrame<'a>,
    ctx: &'a EvalContext,
}

impl<'a> Hop<'a> {
    pub fn run(
        &self,
        approval: Option<&ApprovalProof>,
    ) -> Result<AuthorizedHop<'a>, AuthorizeError> {
        authorize_hop(
            &self.lease,
            self.policy,
            self.obo,
            self.frame,
            self.ctx,
            approval,
        )
    }

    /// Any gate, lease and digest.
    pub fn any_approval(&self) -> ApprovalProof {
        ApprovalProof {
            gate_id: LeaseId(kani::any()),
            lease_id: LeaseId(kani::any()),
            request_digest: kani::any(),
        }
    }
}

/// Runs `check` on a hop for `target` whose effective policy evaluates to `evaluation`.
pub fn authorize<R>(
    policy: &Policy,
    obo: Option<&Policy>,
    target: RequestTarget,
    evaluation: Evaluation,
    check: impl FnOnce(&Hop<'_>) -> R,
) -> R {
    let payload: [u8; 2] = kani::any();
    let frame = ManuallyDrop::new(RequestFrame::new(target, &payload));
    let frame = &*frame;
    let ctx = EvalContext::default();
    let digest = kani::any();
    let effective = match obo {
        Some(user) => policy.intersect(user),
        None => policy.clone(),
    };
    // SAFETY: Kani harnesses are single-threaded.
    unsafe {
        EXPECTED = Some(Expected {
            effective,
            target: ptr::from_ref(&frame.target),
            ctx: ptr::from_ref(&ctx),
            frame: ptr::from_ref(frame).cast(),
            evaluation,
            digest,
        });
    }
    check(&Hop {
        lease: verified(),
        digest,
        policy,
        obo,
        frame,
        ctx: &ctx,
    })
}

/// A harness over [`authorize`], with ideal crypto and the two stubs above.
macro_rules! hop_proof {
    (fn $name:ident() $body:block) => {
        crate::ideal::ideal_crypto! {
            #[kani::unwind(5)]
            #[kani::stub(latch_kernel::Policy::evaluate, crate::hop::stub_evaluate)]
            #[kani::stub(latch_kernel::RequestFrame::canonical_digest, crate::hop::stub_digest)]
            fn $name() $body
        }
    };
}
pub(crate) use hop_proof;
