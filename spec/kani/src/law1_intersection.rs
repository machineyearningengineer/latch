//! Law 1, OBO intersection algebra: `Policy::intersect` is commutative,
//! associative and idempotent, and never more permissive than either input in
//! verdict or budget cap.
//!
//! A policy is a `BTreeSet` of layers, and `intersect` is their union. It
//! reads a layer only through `Ord` and `Clone`, and `Policy::evaluate` only
//! through `PolicyLayer::evaluate`. That splits the law in three:
//!
//! 1. `law1_union_*`: the algebra for every order two or three layers can
//!    stand in, some equal or none, each with either `allow_unpriced`
//!    (`sym::ranked`). It is stated as equality of the composed `Policy`;
//!    verdicts, caps and `content_hash` are functions of that value, so they
//!    agree too.
//! 2. `law1_order_*`: the one thing the union needs from a layer is a total
//!    order that agrees with equality. Each field a layer or a rule holds has
//!    one, over every variant with one-letter names and sets of at most one
//!    member, and so do whole rules of one shape. `Ord` is derived, so it
//!    compares field by field, which carries it to whole layers.
//! 3. `law1_narrowing`: the composed verdict is at least as strict as each
//!    side's whatever each layer decides. `PolicyLayer::evaluate` is replaced
//!    by any function from layers to evaluations, so this holds for any
//!    rules, tools, needs, target and context. `law1_caps_narrow_*` is the
//!    same for any `Option<u64>` caps and `allow_unpriced`, and `law1_arguments_narrow` for
//!    argument rules.
//!
//! `tests/proptest_laws.rs` in the kernel samples the law whole.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    ArgumentCheck, ArgumentRule, ArgumentValue, CanonicalPath, EvalContext, Evaluation, HttpMethod,
    MethodMatcher, Policy, PolicyLayer, PolicyRule, RequestTarget, RouteKey, RouteMatcher,
    RuleMatcher, ToolId, ToolMatcher, Verdict, narrow_by_arguments,
};

use crate::alloc::allocating;
use crate::layer::Ranks;
use crate::sym::{self, any_route, any_tool, letter, ranked, set, text};

const LOW: u64 = 1;
const MID: u64 = 2;
const HIGH: u64 = 3;

/// A policy, and the ranks of its layers.
struct Known {
    policy: ManuallyDrop<Policy>,
    ranks: Ranks,
}

impl Known {
    fn new(layer: PolicyLayer, rank: u64) -> Self {
        Self {
            policy: ManuallyDrop::new(Policy::from_layer(layer)),
            ranks: Ranks::one(rank),
        }
    }

    fn ranked(rank: u64) -> Self {
        Self::new(ranked(rank), rank)
    }

    /// `Policy::intersect`.
    fn and(&self, other: &Self) -> Self {
        let ranks = self.ranks.insert_all(other.ranks);
        Self {
            policy: ManuallyDrop::new(self.policy.intersect(&other.policy)),
            ranks,
        }
    }
}

/// Runs `check` on two layers in each order they can stand in: the first
/// lower, the first higher, and equal.
fn every_pair(check: impl Fn(&Known, &Known)) {
    let (low, high) = (Known::ranked(LOW), Known::ranked(HIGH));
    check(&low, &high);
    check(&high, &low);
    check(&low, &low);
}

allocating! {
    #[kani::unwind(5)]
    fn law1_union_is_commutative_and_idempotent() {
        every_pair(|a, b| {
            let ab = a.and(b);
            assert!(*ab.policy == *b.and(a).policy);
            assert!(*a.and(a).policy == *a.policy);
            assert!(*ab.and(b).policy == *ab.policy);
        });
        kani::cover!(true, "every order of two layers");
    }
}

fn associative(a: &Known, b: &Known, c: &Known) {
    assert!(*a.and(b).and(c).policy == *a.and(&b.and(c)).policy);
}

allocating! {
    #[kani::unwind(5)]
    fn law1_union_is_associative_different() {
        let (low, mid, high) = (Known::ranked(LOW), Known::ranked(MID), Known::ranked(HIGH));
        associative(&low, &mid, &high);
        associative(&low, &high, &mid);
        associative(&mid, &low, &high);
        associative(&mid, &high, &low);
        associative(&high, &low, &mid);
        associative(&high, &mid, &low);
        kani::cover!(true, "every order of three different layers");
    }
}

allocating! {
    #[kani::unwind(5)]
    fn law1_union_is_associative_repeated() {
        every_pair(|twice, once| {
            associative(twice, twice, once);
            associative(twice, once, twice);
            associative(once, twice, twice);
        });
        kani::cover!(true, "every order with a layer met twice or three times");
    }
}

/// Three values compare the same way from both sides, as equal exactly when
/// they are, and transitively. Returns how the first two compare.
fn total_order<T: Ord>(x: T, y: T, z: T) -> Ordering {
    let (x, y, z) = (
        ManuallyDrop::new(x),
        ManuallyDrop::new(y),
        ManuallyDrop::new(z),
    );
    let (xy, yz, xz) = (x.cmp(&y), y.cmp(&z), x.cmp(&z));
    assert!(y.cmp(&x) == xy.reverse());
    assert!((xy == Ordering::Equal) == (*x == *y));
    assert!(xy == Ordering::Greater || yz == Ordering::Greater || xz != Ordering::Greater);
    xy
}

/// `total_order` for three values of each mix of two shapes, so a set is
/// always empty or always not. Returns how two of the second shape compare.
fn total_order_of_shapes<T: Ord>(any: impl Fn(bool) -> T) -> Ordering {
    total_order(any(false), any(false), any(false));
    total_order(any(false), any(false), any(true));
    total_order(any(false), any(true), any(false));
    total_order(any(false), any(true), any(true));
    total_order(any(true), any(false), any(false));
    total_order(any(true), any(false), any(true));
    total_order(any(true), any(true), any(false));
    total_order(any(true), any(true), any(true))
}

fn name() -> String {
    text(&[letter()]).to_owned()
}

/// The set of `member`, or the empty set.
fn at_most_one<T: Ord>(some: bool, member: impl Fn() -> T) -> BTreeSet<T> {
    if some {
        set([member()])
    } else {
        BTreeSet::new()
    }
}

macro_rules! order_proof {
    ($($name:ident: $order:expr;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            fn $name() {
                let order = $order;
                kani::cover!(order == Ordering::Equal, "equal values");
                kani::cover!(order == Ordering::Less, "different values");
            }
        }
    )+};
}

fn any_three<T: Ord>(any: impl Fn() -> T) -> Ordering {
    total_order(any(), any(), any())
}

order_proof! {
    law1_order_of_routes: any_three(|| if kani::any() {
        RouteMatcher::Any
    } else {
        RouteMatcher::Exact(any_route())
    });
    law1_order_of_methods: total_order_of_shapes(|one| if one {
        MethodMatcher::OneOf(set([sym::method()]))
    } else {
        MethodMatcher::Any
    });
    law1_order_of_method_sets: total_order_of_shapes(|one| at_most_one(one, sym::method));
    law1_order_of_tools: any_three(|| match kani::any::<u8>() % 3 {
        0 => ToolMatcher::Any,
        1 => ToolMatcher::Exact(any_tool()),
        _ => ToolMatcher::Prefix(name()),
    });
    law1_order_of_paths: any_three(sym::path);
    law1_order_of_blocked_tools: total_order_of_shapes(|one| {
        at_most_one(one, || ToolId::new(any_route(), any_tool()))
    });
    law1_order_of_needs: total_order_of_shapes(|one| at_most_one(one, name));
    law1_order_of_argument_rules: total_order_of_shapes(|one| at_most_one(one, || ArgumentRule {
        name: name(),
        matcher: RuleMatcher::McpTool {
            route: RouteMatcher::Any,
            tool: ToolMatcher::Any,
            require_read_only: kani::any(),
            reject_destructive: false,
            require_destructive: false,
        },
        argument: vec![name()],
        check: ArgumentCheck::OneOf(set([ArgumentValue::Integer(kani::any())])),
        optional: kani::any(),
    }));
    law1_order_of_http_rules: any_three(|| PolicyRule {
        matcher: RuleMatcher::Http {
            route: RouteMatcher::Exact(any_route()),
            methods: MethodMatcher::Any,
            path_prefix: sym::path(),
        },
        verdict: sym::verdict(),
    });
    law1_order_of_tool_rules: any_three(|| PolicyRule {
        matcher: RuleMatcher::McpTool {
            route: RouteMatcher::Exact(any_route()),
            tool: ToolMatcher::Exact(any_tool()),
            require_read_only: kani::any(),
            reject_destructive: kani::any(),
            require_destructive: kani::any(),
        },
        verdict: sym::verdict(),
    });
}

/// What the stubbed layers decide, by rank: a layer of rank `LOW` the first,
/// any other the second.
static mut DECIDED: Option<(Evaluation, Evaluation)> = None;

/// `PolicyLayer::evaluate` as any function of the layer. A proof with two
/// layers meets at most two values of it.
#[allow(dead_code)] // Reached only through `#[kani::stub]`.
fn decided(layer: &PolicyLayer, _: &RequestTarget, _: &EvalContext) -> Evaluation {
    // SAFETY: Kani harnesses are single-threaded.
    let Some((low, high)) = (unsafe { DECIDED }) else {
        unreachable!("the harness sets what the layers decide")
    };
    if layer.max_budget_micros == Some(LOW) {
        low
    } else {
        high
    }
}

allocating! {
    #[kani::unwind(5)]
    #[kani::stub(latch_kernel::PolicyLayer::evaluate, decided)]
    fn law1_narrowing() {
        // The stub reads neither.
        let target = ManuallyDrop::new(RequestTarget::Http {
            route: RouteKey::parse("a").unwrap(),
            method: HttpMethod::Get,
            path: CanonicalPath::parse("/").unwrap(),
        });
        let ctx = EvalContext::default();
        every_pair(|a, b| {
            let (low, high) = (sym::evaluation(), sym::evaluation());
            // SAFETY: Kani harnesses are single-threaded.
            unsafe { DECIDED = Some((low, high)) };
            let verdict = a.and(b).policy.evaluate(&target, &ctx).verdict;
            let (va, vb) = (
                a.policy.evaluate(&target, &ctx).verdict,
                b.policy.evaluate(&target, &ctx).verdict,
            );
            assert!(verdict >= va);
            assert!(verdict >= vb);
            kani::cover!(verdict == Verdict::Allow, "both allow");
        });
        kani::cover!(true, "every order of two layers");
    }
}

/// A layer with any cap or none, either `allow_unpriced`, and one rule or
/// none, which puts two of them in a known order whatever their caps are.
fn capped(cap: bool, rule: bool) -> PolicyLayer {
    let rules = if rule {
        vec![PolicyRule {
            matcher: RuleMatcher::McpTool {
                route: RouteMatcher::Any,
                tool: ToolMatcher::Any,
                require_read_only: false,
                reject_destructive: false,
                require_destructive: false,
            },
            verdict: Verdict::Allow,
        }]
    } else {
        Vec::new()
    };
    PolicyLayer {
        rules,
        max_budget_micros: if cap { Some(kani::any()) } else { None },
        allow_unpriced: kani::any(),
        ..PolicyLayer::default()
    }
}

/// Checks the cap and `allow_unpriced` of `a ∩ b` for two layers whose number
/// of rules is `ranks`.
fn caps_narrow(a: PolicyLayer, b: PolicyLayer, ranks: (u64, u64)) {
    let caps = (a.max_budget_micros, b.max_budget_micros);
    let unpriced = a.allow_unpriced && b.allow_unpriced;
    let ab = Known::new(a, ranks.0).and(&Known::new(b, ranks.1)).policy;
    let cap = ab.max_budget_micros();
    let within = |side: Option<u64>| side.is_none_or(|s| cap.is_some_and(|c| c <= s));
    assert!(within(caps.0));
    assert!(within(caps.1));
    assert!(!ab.allow_unpriced() || unpriced);
    kani::cover!(ab.allow_unpriced(), "both sides allow unpriced");
}

macro_rules! caps_proof {
    ($($name:ident: $a_cap:literal, $a_rule:literal, $b_rule:literal;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            fn $name() {
                for b_cap in [true, false] {
                    let (a, b) = (capped($a_cap, $a_rule), capped(b_cap, $b_rule));
                    caps_narrow(a, b, ($a_rule as u64, $b_rule as u64));
                }
            }
        }
    )+};
}

// Whether `a` has a cap, and whether each side has a rule.
caps_proof! {
    law1_caps_narrow_lower_capped: true, false, true;
    law1_caps_narrow_lower_uncapped: false, false, true;
    law1_caps_narrow_higher_capped: true, true, false;
    law1_caps_narrow_higher_uncapped: false, true, false;
}

allocating! {
    #[kani::unwind(5)]
    fn law1_caps_narrow_same() {
        for cap in [true, false] {
            let layer = capped(cap, false);
            caps_narrow(layer.clone(), layer, (0, 0));
        }
    }
}

/// A call that breaks an argument rule is at least denied; one that breaks
/// none keeps its verdict.
#[kani::proof]
fn law1_arguments_narrow() {
    let (verdict, pass) = (sym::verdict(), kani::any());
    let narrowed = narrow_by_arguments(verdict, pass);
    assert!(narrowed >= verdict);
    assert!(!pass || narrowed == verdict);
    assert!(pass || narrowed >= Verdict::Deny);
    assert!(verdict != Verdict::Hide || narrowed == Verdict::Hide);
    kani::cover!(narrowed > verdict, "a broken rule refuses the call");
    kani::cover!(pass && verdict == Verdict::Allow, "an allowed call");
}
