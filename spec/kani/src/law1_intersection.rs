//! Law 1, OBO intersection algebra: `Policy::intersect` is commutative,
//! associative and idempotent, and never more permissive than either input in
//! verdict or budget cap.
//!
//! The algebraic laws are proven as equality of the composed `Policy` values.
//! Verdicts, caps, `allow_unpriced` and `content_hash` are all functions of
//! that value, so they agree too; this is stronger than comparing them one by
//! one and keeps hashing out of the proof.
//!
//! Bounds: each policy is one layer of `RULES` rules over routes `{a, b}`,
//! paths `{/, /p, /p/q, /q}` and tools `{t, tu, u}`, one blocked tool and one
//! need, any `Option<u64>` cap (see `sym::layer`, where a rule on route `z`
//! stands for an absent rule). The narrowing target is any HTTP or MCP request
//! over the same alphabets, and the context empty or three needs: `z`, `x`
//! or the unused `v`, and `y` or the unused `w` (`sym::ctx`).

use crate::sym::{ctx, policy, target};

#[kani::proof]
#[kani::unwind(5)]
fn law1_commutative_and_idempotent() {
    let a = policy::<2>();
    let b = policy::<2>();
    assert_eq!(a.intersect(&b), b.intersect(&a));
    assert_eq!(a.intersect(&a), a);
    kani::cover!(true, "the assertions are reached");
}

#[kani::proof]
#[kani::unwind(5)]
fn law1_associative() {
    let a = policy::<1>();
    let b = policy::<1>();
    let c = policy::<1>();
    assert_eq!(a.intersect(&b).intersect(&c), a.intersect(&b.intersect(&c)));
    kani::cover!(true, "the assertion is reached");
}

#[kani::proof]
#[kani::unwind(5)]
fn law1_narrowing() {
    let a = policy::<2>();
    let b = policy::<2>();
    let target = target();
    let ctx = ctx();
    let ab = a.intersect(&b);

    let verdict = ab.evaluate(&target, &ctx).verdict;
    let (va, vb) = (
        a.evaluate(&target, &ctx).verdict,
        b.evaluate(&target, &ctx).verdict,
    );
    assert!(verdict >= va);
    assert!(verdict >= vb);
    kani::cover!(verdict > va, "stricter than a");
    for cap in [a.max_budget_micros(), b.max_budget_micros()]
        .into_iter()
        .flatten()
    {
        assert!(ab.max_budget_micros().is_some_and(|c| c <= cap));
    }
    assert!(!ab.allow_unpriced() || (a.allow_unpriced() && b.allow_unpriced()));
    kani::cover!(
        a.max_budget_micros().is_some() && b.max_budget_micros().is_some(),
        "both sides capped"
    );
}
