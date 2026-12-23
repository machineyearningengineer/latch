//! `PolicyLayer`'s derived `Clone` and `Ord`, for the layers the harnesses
//! put in sets, and [`Known`], a policy of such layers whose order the
//! harness knows.
//!
//! CBMC keeps no constants for what a `BTreeSet`'s node holds, so it cannot
//! see how two layers compare, and explores an insertion at every place in
//! the node. The harness does know. It claims each result in advance
//! ([`claims`]), and [`cmp`] asserts the claim against the layers' own
//! fields before it returns it, so a wrong claim fails the proof.
//! `tests/stubs.rs` checks [`clone`] and [`compare`] against the derived
//! functions.

use std::cmp::Ordering;

use latch_kernel::{
    DecisionReason, EvalContext, Evaluation, Policy, PolicyLayer, RequestTarget, Verdict,
};

/// `PolicyLayer::clone`, as the same bytes. A derived clone equals its
/// original field by field, so only the sharing of memory differs, and that
/// is sound here: the stub `alloc::leak` frees nothing, and no harness
/// changes a layer it has cloned.
pub fn clone(layer: &PolicyLayer) -> PolicyLayer {
    // SAFETY: reads a valid layer; see above for why the two may share.
    unsafe { std::ptr::read(layer) }
}

/// `PolicyLayer::cmp`, for layers with no tools, needs or argument rules, of
/// which at least one has no rules either. The derived one compares the
/// fields in order. Panics on any other layers.
pub fn compare(a: &PolicyLayer, b: &PolicyLayer) -> Ordering {
    for layer in [a, b] {
        assert!(layer.blocked_tools.is_empty());
        assert!(layer.needs.is_empty());
        assert!(layer.argument_rules.is_empty());
    }
    assert!(a.rules.is_empty() || b.rules.is_empty());
    a.rules
        .len()
        .cmp(&b.rules.len())
        .then(a.max_budget_micros.cmp(&b.max_budget_micros))
        .then(a.allow_unpriced.cmp(&b.allow_unpriced))
}

/// The most comparisons one `Policy::intersect` makes in any harness.
const MOST: usize = 9;

/// The results claimed for the next comparisons, and how many are used.
static mut CLAIMS: [Option<Ordering>; MOST] = [None; MOST];
static mut USED: usize = 0;

/// `PolicyLayer::cmp`: the result claimed for this comparison, which must be
/// what [`compare`] gives.
pub fn cmp(a: &PolicyLayer, b: &PolicyLayer) -> Ordering {
    // SAFETY: Kani harnesses are single-threaded.
    let claim = unsafe {
        let claim = CLAIMS[USED];
        USED += 1;
        claim
    };
    let Some(claim) = claim else {
        panic!("a comparison the harness did not expect")
    };
    assert!(claim == compare(a, b), "the harness knows the order");
    claim
}

/// The ranks of the layers in a policy, lowest first.
#[derive(Clone, Copy)]
pub struct Ranks {
    ranks: [u64; 3],
    len: usize,
}

impl Ranks {
    pub const fn one(rank: u64) -> Self {
        Self {
            ranks: [rank, 0, 0],
            len: 1,
        }
    }

    pub const fn lowest(&self) -> u64 {
        self.ranks[0]
    }

    /// The ranks after `BTreeSet::insert` puts each of `others` in a set of
    /// these, and the claims for the comparisons it makes: a new layer with
    /// each one there from the lowest, up to the first that is not lower.
    pub fn insert_all(mut self, others: Self) -> Self {
        let mut claims = [None; MOST];
        let mut used = 0;
        let mut next = 0;
        while next < others.len {
            let new = others.ranks[next];
            next += 1;
            let mut at = 0;
            let mut result = Ordering::Greater;
            while at < self.len {
                result = new.cmp(&self.ranks[at]);
                claims[used] = Some(result);
                used += 1;
                if result != Ordering::Greater {
                    break;
                }
                at += 1;
            }
            if result == Ordering::Equal {
                continue;
            }
            let mut end = self.len;
            while end > at {
                self.ranks[end] = self.ranks[end - 1];
                end -= 1;
            }
            self.ranks[at] = new;
            self.len += 1;
        }
        // SAFETY: Kani harnesses are single-threaded.
        unsafe {
            CLAIMS = claims;
            USED = 0;
        }
        self
    }
}

/// `PolicyLayer::eq`, for the layers [`compare`] takes.
pub fn eq(a: &PolicyLayer, b: &PolicyLayer) -> bool {
    compare(a, b) == Ordering::Equal
}

/// What [`decided`] answers: the layer capped at 1 the first, any other the
/// second.
static mut DECIDED: Option<(Evaluation, Evaluation)> = None;

/// Sets what [`decided`] answers from now on.
pub fn decide(lowest: Evaluation, others: Evaluation) {
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { DECIDED = Some((lowest, others)) }
}

/// `PolicyLayer::evaluate` as any function of the layer. A proof with two
/// layers meets at most two values of it.
pub fn decided(layer: &PolicyLayer, _: &RequestTarget, _: &EvalContext) -> Evaluation {
    // SAFETY: Kani harnesses are single-threaded.
    let Some((lowest, others)) = (unsafe { DECIDED }) else {
        unreachable!("the harness sets what the layers decide")
    };
    if layer.max_budget_micros == Some(1) {
        lowest
    } else {
        others
    }
}

/// The caps and `allow_unpriced` of the layers [`noted`] was asked about, in
/// order, and how many.
static mut NOTED: [(u64, bool); 3] = [(0, false); 3];
static mut NOTES: usize = 0;

/// `PolicyLayer::evaluate`, noting which layer it was asked about.
pub fn noted(layer: &PolicyLayer, _: &RequestTarget, _: &EvalContext) -> Evaluation {
    let Some(cap) = layer.max_budget_micros else {
        panic!("a layer of `sym::ranked` has a cap")
    };
    // SAFETY: Kani harnesses are single-threaded.
    unsafe {
        NOTED[NOTES] = (cap, layer.allow_unpriced);
        NOTES += 1;
    }
    Evaluation {
        verdict: Verdict::Allow,
        reason: DecisionReason::RuleMatch,
    }
}

/// The caps and `allow_unpriced` of a policy's layers in order, and how many
/// there are, for a harness that replaces `PolicyLayer::evaluate` by
/// [`noted`]: `Policy::evaluate` asks each layer once, in order.
pub fn layers_of(policy: &Policy, target: &RequestTarget) -> ([(u64, bool); 3], usize) {
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { NOTES = 0 };
    let _ = policy.evaluate(target, &EvalContext::default());
    // SAFETY: as above.
    unsafe { (NOTED, NOTES) }
}
