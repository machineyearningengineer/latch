//! Law 1, OBO intersection algebra: `Policy::intersect` is commutative,
//! associative and idempotent, and never more permissive than either input in
//! verdict or budget cap.
//!
//! A policy is a `BTreeSet` of layers, and `intersect` is their union. It
//! reads a layer only through `Ord` and `Clone`, and `Policy::evaluate` only
//! through `PolicyLayer::evaluate`. That splits the law in three:
//!
//! 1. `law1_union_*`: the algebra over layers told apart by any
//!    `Option<u64>` cap and either `allow_unpriced`, as equality of the
//!    composed `Policy`. Verdicts, caps and `content_hash` are functions of
//!    that value, so they agree too.
//! 2. `law1_order_*`: rules, blocked tools and needs over the alphabets in
//!    `sym.rs` have the one thing the union needs from a layer: a total
//!    order that agrees with equality.
//! 3. `law1_narrowing`: the composed verdict is at least as strict as each
//!    side's whatever each layer decides. `PolicyLayer::evaluate` is replaced
//!    by any function from layers to evaluations, so this holds for any
//!    rules, tools, needs, target and context. `law1_caps_narrow` is the
//!    same for the cap and `allow_unpriced`.
//!
//! `tests/proptest_laws.rs` in the kernel samples the law whole.

use std::cmp::Ordering;

use latch_kernel::{
    DecisionReason, EvalContext, Evaluation, HttpMethod, Policy, PolicyLayer, RequestTarget,
    RouteKey, Verdict,
};

use crate::alloc::allocating;
use crate::sym::{self, flat_layer, flat_policy};

allocating! {
    #[kani::unwind(5)]
    fn law1_union_is_commutative_and_idempotent() {
        let (a, b) = (flat_policy(), flat_policy());
        let ab = a.intersect(&b);
        assert!(ab == b.intersect(&a));
        assert!(a.intersect(&a) == a);
        assert!(ab.intersect(&b) == ab);
        kani::cover!(a == b, "equal layers");
        kani::cover!(a != b, "different layers");
    }
}

allocating! {
    #[kani::unwind(5)]
    fn law1_union_is_associative() {
        let (a, b, c) = (flat_policy(), flat_policy(), flat_policy());
        assert!(a.intersect(&b).intersect(&c) == a.intersect(&b.intersect(&c)));
        kani::cover!(a != b && b != c && a != c, "three different layers");
        kani::cover!(a == c && a != b, "a layer met twice");
    }
}

/// `x` and `y` compare the same way from both sides, and as equal exactly
/// when they are.
fn ordered<T: Ord>(x: &T, y: &T) -> Ordering {
    let order = x.cmp(y);
    assert!(y.cmp(x) == order.reverse());
    assert!((order == Ordering::Equal) == (x == y));
    order
}

fn transitive<T: Ord>(x: &T, y: &T, z: &T) -> bool {
    let chain = x.cmp(y) != Ordering::Greater && y.cmp(z) != Ordering::Greater;
    assert!(!chain || x.cmp(z) != Ordering::Greater);
    chain
}

allocating! {
    #[kani::unwind(5)]
    fn law1_order_of_rules() {
        let order = ordered(&sym::rule(), &sym::rule());
        kani::cover!(order == Ordering::Equal, "equal rules");
        kani::cover!(order == Ordering::Less, "different rules");
    }
}

allocating! {
    #[kani::unwind(5)]
    fn law1_order_of_rules_is_transitive() {
        let chain = transitive(&sym::rule(), &sym::rule(), &sym::rule());
        kani::cover!(chain, "a chain of rules");
    }
}

allocating! {
    #[kani::unwind(5)]
    fn law1_order_of_layers() {
        let order = ordered(&sym::layer::<1>(), &sym::layer::<1>());
        kani::cover!(order == Ordering::Equal, "equal layers");
        kani::cover!(order == Ordering::Less, "different layers");
    }
}

/// What the stubbed layers decide: `DECIDED.0` for a layer equal to
/// `DECIDED.1`, else `DECIDED.2`.
static mut DECIDED: Option<(Evaluation, PolicyLayer, Evaluation)> = None;

/// `PolicyLayer::evaluate` as any function of the layer. A proof with two
/// layers meets at most two values of it.
#[allow(dead_code)] // Reached only through `#[kani::stub]`.
fn decided(layer: &PolicyLayer, _: &RequestTarget, _: &EvalContext) -> Evaluation {
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded.
    let Some((first, a, second)) = (unsafe { &DECIDED }) else {
        unreachable!("the harness sets what the layers decide")
    };
    if layer == a { *first } else { *second }
}

allocating! {
    #[kani::unwind(5)]
    #[kani::stub(latch_kernel::PolicyLayer::evaluate, decided)]
    fn law1_narrowing() {
        let (a, b) = (flat_layer(), flat_layer());
        let (first, second) = (sym::evaluation(), sym::evaluation());
        // SAFETY: Kani harnesses are single-threaded.
        unsafe { DECIDED = Some((first, a.clone(), second)) };
        let (a, b) = (Policy::from_layer(a), Policy::from_layer(b));
        let ab = a.intersect(&b);

        // The stub reads neither.
        let target = RequestTarget::Http {
            route: RouteKey::parse("a").unwrap(),
            method: HttpMethod::Get,
            path: latch_kernel::CanonicalPath::parse("/").unwrap(),
        };
        let ctx = EvalContext::default();
        let verdict = ab.evaluate(&target, &ctx).verdict;
        let (va, vb) = (
            a.evaluate(&target, &ctx).verdict,
            b.evaluate(&target, &ctx).verdict,
        );
        assert!(verdict >= va);
        assert!(verdict >= vb);
        kani::cover!(verdict > va, "stricter than a");
        kani::cover!(verdict > vb, "stricter than b");
        kani::cover!(verdict == Verdict::Allow, "both allow");
        kani::cover!(
            first.reason == DecisionReason::UnsatisfiedNeed,
            "a layer with an unsatisfied need"
        );
    }
}

allocating! {
    #[kani::unwind(5)]
    fn law1_caps_narrow() {
        let (a, b) = (flat_policy(), flat_policy());
        let ab = a.intersect(&b);
        let (ca, cb, cap) = (
            a.max_budget_micros(),
            b.max_budget_micros(),
            ab.max_budget_micros(),
        );
        let within = |side: Option<u64>| side.is_none_or(|s| cap.is_some_and(|c| c <= s));
        assert!(within(ca));
        assert!(within(cb));
        assert!(!ab.allow_unpriced() || (a.allow_unpriced() && b.allow_unpriced()));
        kani::cover!(ca.is_some() && cb.is_some(), "both sides capped");
        kani::cover!(ab.allow_unpriced(), "both sides allow unpriced");
    }
}
