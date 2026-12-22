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
//! 2. `law1_order_*`: the one thing the union needs from a layer is a total
//!    order that agrees with equality. Each field a layer or a rule holds has
//!    one, over every variant with one-letter names and sets of at most one
//!    member, and so do whole rules of one shape. `Ord` is derived, so it
//!    compares field by field, which carries it to whole layers.
//! 3. `law1_narrowing`: the composed verdict is at least as strict as each
//!    side's whatever each layer decides. `PolicyLayer::evaluate` is replaced
//!    by any function from layers to evaluations, so this holds for any
//!    rules, tools, needs, target and context. `law1_caps_narrow` is the
//!    same for the cap and `allow_unpriced`.
//!
//! `tests/proptest_laws.rs` in the kernel samples the law whole.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    CanonicalPath, DecisionReason, EvalContext, Evaluation, HttpMethod, MethodMatcher, Policy,
    PolicyLayer, PolicyRule, RequestTarget, RouteKey, RouteMatcher, RuleMatcher, ToolId,
    ToolMatcher, ToolName, Verdict,
};

use crate::alloc::allocating;
use crate::sym::{self, flat_layer, flat_policy, letter, set, text};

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

/// Any three values compare the same way from both sides, as equal exactly
/// when they are, and transitively. Returns how the first two compare.
fn total_order<T: Ord>(any: impl Fn() -> T) -> Ordering {
    let (x, y, z) = (
        ManuallyDrop::new(any()),
        ManuallyDrop::new(any()),
        ManuallyDrop::new(any()),
    );
    let (xy, yz, xz) = (x.cmp(&y), y.cmp(&z), x.cmp(&z));
    assert!(y.cmp(&x) == xy.reverse());
    assert!((xy == Ordering::Equal) == (*x == *y));
    assert!(xy == Ordering::Greater || yz == Ordering::Greater || xz != Ordering::Greater);
    xy
}

fn name() -> String {
    text(&[letter()]).to_owned()
}

fn route() -> RouteKey {
    RouteKey::parse(text(&[letter()])).unwrap()
}

fn tool() -> ToolName {
    ToolName::parse(text(&[letter()])).unwrap()
}

/// The set of `member`, or the empty set.
fn at_most_one<T: Ord>(member: T) -> BTreeSet<T> {
    if kani::any() {
        set([member])
    } else {
        BTreeSet::new()
    }
}

macro_rules! order_proof {
    ($($name:ident: $any:expr;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            fn $name() {
                let order = total_order(|| $any);
                kani::cover!(order == Ordering::Equal, "equal values");
                kani::cover!(order == Ordering::Less, "different values");
            }
        }
    )+};
}

order_proof! {
    law1_order_of_routes: if kani::any() {
        RouteMatcher::Any
    } else {
        RouteMatcher::Exact(route())
    };
    law1_order_of_methods: if kani::any() {
        MethodMatcher::Any
    } else {
        MethodMatcher::OneOf(at_most_one(sym::method()))
    };
    law1_order_of_tools: match kani::any::<u8>() % 3 {
        0 => ToolMatcher::Any,
        1 => ToolMatcher::Exact(tool()),
        _ => ToolMatcher::Prefix(name()),
    };
    law1_order_of_paths: sym::path();
    law1_order_of_blocked_tools: at_most_one(ToolId::new(route(), tool()));
    law1_order_of_needs: at_most_one(name());
    law1_order_of_http_rules: PolicyRule {
        matcher: RuleMatcher::Http {
            route: RouteMatcher::Exact(route()),
            methods: MethodMatcher::Any,
            path_prefix: sym::path(),
        },
        verdict: sym::verdict(),
    };
    law1_order_of_tool_rules: PolicyRule {
        matcher: RuleMatcher::McpTool {
            route: RouteMatcher::Exact(route()),
            tool: ToolMatcher::Exact(tool()),
            require_read_only: kani::any(),
            reject_destructive: kani::any(),
            require_destructive: kani::any(),
        },
        verdict: sym::verdict(),
    };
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
            path: CanonicalPath::parse("/").unwrap(),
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
