//! `authorize_hop` for any policy, request and context, for laws 2 and 7.
//!
//! `authorize_hop` reads the effective policy through `Policy::evaluate`, its
//! cap and `allow_unpriced`, and `Policy::argument_violation`, and the frame
//! through its route and `RequestFrame::canonical_digest`. With a user's
//! policy the effective one is `Policy::intersect` of the two. [`hop_proof`]
//! replaces the four calls:
//!
//! - `Policy::intersect` returns [`intersection`], a policy that is neither
//!   of the two. It asserts it was asked for the policy's intersection with
//!   the user's. Law 1 covers what the real one returns.
//!
//! - `Policy::evaluate` returns the evaluation the harness chose, which can
//!   be any. It asserts it was asked about the effective policy (the policy,
//!   intersected with the user's when there is one), the frame's own target
//!   and the caller's context, so evaluating anything else fails the proof.
//! - `Policy::argument_violation` names a broken argument rule or none, as the
//!   harness chose. It asserts it was asked about the effective policy and
//!   the frame being authorised, and only for a call not already refused.
//! - `RequestFrame::canonical_digest` returns 32 arbitrary bytes, the same
//!   each time. It asserts it was asked about the frame being authorised.
//!
//! So the proofs hold for every policy, request and digest, not only small
//! ones. Laws 1 and 2 cover what the evaluator itself decides.

use std::mem::ManuallyDrop;
use std::ptr;

use latch_kernel::{
    ApprovalProof, ArgumentViolation, AuthorizeError, AuthorizedHop, EvalContext, Evaluation,
    LeaseId, Policy, PolicyLayer, RequestFrame, RequestTarget, Verdict, VerifiedLease,
    authorize_hop,
};

use crate::grant::verified;

struct Expected {
    policy: *const Policy,
    user: Option<*const Policy>,
    effective: Policy,
    target: *const RequestTarget,
    ctx: *const EvalContext,
    frame: *const u8,
    evaluation: Evaluation,
    breaks_a_rule: bool,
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

/// The cap that marks [`intersection`]. No policy a harness makes has it.
pub const INTERSECTION: u64 = 3;

/// Stands for the intersection of the policy and the user's.
fn intersection() -> Policy {
    Policy::from_layer(PolicyLayer {
        max_budget_micros: Some(INTERSECTION),
        ..PolicyLayer::default()
    })
}

pub fn stub_intersect(policy: &Policy, user: &Policy) -> Policy {
    let expected = expected();
    assert!(ptr::eq(policy, expected.policy), "the policy");
    assert!(
        expected.user.is_some_and(|u| ptr::eq(user, u)),
        "the user's policy"
    );
    intersection()
}

pub fn stub_evaluate(policy: &Policy, target: &RequestTarget, ctx: &EvalContext) -> Evaluation {
    let expected = expected();
    assert!(ptr::eq(target, expected.target), "the frame's own target");
    assert!(ptr::eq(ctx, expected.ctx), "the caller's context");
    assert!(*policy == expected.effective, "the effective policy");
    expected.evaluation
}

/// The rule and argument a call breaks when it breaks one.
pub const BROKEN: (&str, &str) = ("r", "a");

pub fn stub_violation(policy: &Policy, frame: &RequestFrame<'_>) -> Option<ArgumentViolation> {
    let expected = expected();
    assert!(
        ptr::from_ref(frame).cast::<u8>() == expected.frame,
        "the frame being authorised"
    );
    assert!(*policy == expected.effective, "the effective policy");
    assert!(
        expected.evaluation.verdict < Verdict::Deny,
        "a refused call's arguments are not read"
    );
    expected.breaks_a_rule.then(|| ArgumentViolation {
        rule: BROKEN.0.to_owned(),
        argument: BROKEN.1.to_owned(),
    })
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

/// Runs `check` on a hop for `target` whose effective policy evaluates to
/// `evaluation`, and whose arguments break a rule or not.
pub fn authorize<R>(
    policy: &Policy,
    obo: Option<&Policy>,
    target: RequestTarget,
    evaluation: Evaluation,
    breaks_a_rule: bool,
    check: impl FnOnce(&Hop<'_>) -> R,
) -> R {
    let payload: [u8; 2] = kani::any();
    let frame = ManuallyDrop::new(RequestFrame::new(target, &payload));
    let frame = &*frame;
    let ctx = EvalContext::default();
    let digest = kani::any();
    let effective = match obo {
        Some(_) => intersection(),
        None => policy.clone(),
    };
    // SAFETY: Kani harnesses are single-threaded.
    unsafe {
        EXPECTED = Some(Expected {
            policy: ptr::from_ref(policy),
            user: obo.map(ptr::from_ref),
            effective,
            target: ptr::from_ref(&frame.target),
            ctx: ptr::from_ref(&ctx),
            frame: ptr::from_ref(frame).cast(),
            evaluation,
            breaks_a_rule,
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

/// A harness over [`authorize`], with ideal crypto and the stubs above.
macro_rules! hop_proof {
    (fn $name:ident() $body:block) => {
        crate::ideal::ideal_crypto! {
            #[kani::unwind(5)]
            #[kani::stub(latch_kernel::Policy::intersect, crate::hop::stub_intersect)]
            #[kani::stub(latch_kernel::Policy::evaluate, crate::hop::stub_evaluate)]
            #[kani::stub(latch_kernel::Policy::argument_violation, crate::hop::stub_violation)]
            #[kani::stub(latch_kernel::RequestFrame::canonical_digest, crate::hop::stub_digest)]
            fn $name() $body
        }
    };
}
pub(crate) use hop_proof;
