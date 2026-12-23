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
    ArgumentCheck, ArgumentPattern, ArgumentValue, CanonicalPath, EvalContext, HttpMethod,
    MethodMatcher, Policy, PolicyLayer, PolicyRule, RequestTarget, RouteKey, RouteMatcher,
    RuleMatcher, ToolId, ToolMatcher, Verdict, narrow_by_arguments,
};

use crate::alloc::allocating;
use crate::layer::{self, Ranks};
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

/// A target for the stubs of `PolicyLayer::evaluate`, which do not read it.
fn unread() -> ManuallyDrop<RequestTarget> {
    ManuallyDrop::new(RequestTarget::Http {
        route: RouteKey::parse("a").unwrap(),
        method: HttpMethod::Get,
        path: CanonicalPath::parse("/").unwrap(),
    })
}

/// Asserts that a policy's layers are exactly `expected`, in order.
fn holds<const N: usize>(policy: &Known, expected: [&Known; N]) {
    let target = unread();
    let (layers, count) = layer::layers_of(&policy.policy, &target);
    assert!(count == N, "how many layers");
    let mut i = 0;
    while i < N {
        let (cap, unpriced) = layers[i];
        assert!(cap == expected[i].ranks.lowest());
        assert!(unpriced == expected[i].policy.allow_unpriced());
        i += 1;
    }
    kani::cover!(true, "checked");
}

macro_rules! union_proof {
    ($($name:ident($($layer:ident),+) $body:block)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(latch_kernel::PolicyLayer::evaluate, crate::layer::noted)]
            fn $name() {
                let ($($layer,)+) = ($(Known::ranked(union_proof!(@rank $layer)),)+);
                $body;
            }
        }
    )+};
    (@rank low) => { LOW };
    (@rank mid) => { MID };
    (@rank high) => { HIGH };
}

union_proof! {
    law1_union_is_idempotent(low) { holds(&low.and(&low), [&low]); }
    law1_union_of_12(low, high) { holds(&low.and(&high), [&low, &high]); }
    law1_union_of_21(low, high) { holds(&high.and(&low), [&low, &high]); }
}

/// `left`: `(a ∩ b) ∩ c` holds `$all`. `right`: so does `a ∩ (b ∩ c)`.
macro_rules! associative {
    ($($left:ident, $right:ident($a:ident, $b:ident, $c:ident) = [$($all:ident),+];)+) => {
        union_proof! {$(
            $left($($all),+) { holds(&$a.and(&$b).and(&$c), [$(&$all),+]); }
            $right($($all),+) { holds(&$a.and(&$b.and(&$c)), [$(&$all),+]); }
        )+}
    };
}

// Every order of three different layers, then every order with a layer met
// twice or three times. 1 is the lowest.
associative! {
    law1_union_left_123, law1_union_right_123(low, mid, high) = [low, mid, high];
    law1_union_left_132, law1_union_right_132(low, high, mid) = [low, mid, high];
    law1_union_left_213, law1_union_right_213(mid, low, high) = [low, mid, high];
    law1_union_left_231, law1_union_right_231(mid, high, low) = [low, mid, high];
    law1_union_left_312, law1_union_right_312(high, low, mid) = [low, mid, high];
    law1_union_left_321, law1_union_right_321(high, mid, low) = [low, mid, high];
    law1_union_left_113, law1_union_right_113(low, low, high) = [low, high];
    law1_union_left_131, law1_union_right_131(low, high, low) = [low, high];
    law1_union_left_311, law1_union_right_311(high, low, low) = [low, high];
    law1_union_left_331, law1_union_right_331(high, high, low) = [low, high];
    law1_union_left_313, law1_union_right_313(high, low, high) = [low, high];
    law1_union_left_133, law1_union_right_133(low, high, high) = [low, high];
    law1_union_left_111, law1_union_right_111(low, low, low) = [low];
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

/// One harness for each mix of an empty and a one-member value, so that
/// which of the three is empty is a constant.
macro_rules! shapes_proof {
    ($any:ident, $t:ty: $($name:ident($a:literal, $b:literal, $c:literal);)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            fn $name() {
                total_order::<$t>($any($a), $any($b), $any($c));
                kani::cover!(true, "checked");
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
    law1_order_of_tools: any_three(|| match kani::any::<u8>() % 3 {
        0 => ToolMatcher::Any,
        1 => ToolMatcher::Exact(any_tool()),
        _ => ToolMatcher::Prefix(name()),
    });
    law1_order_of_tool_ids: any_three(|| ToolId::new(any_route(), any_tool()));
    law1_order_of_argument_values: any_three(|| match kani::any::<u8>() % 3 {
        0 => ArgumentValue::Text(name()),
        1 => ArgumentValue::Integer(kani::any()),
        _ => ArgumentValue::Boolean(kani::any()),
    });
    law1_order_of_paths: any_three(sym::path);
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

fn methods(one: bool) -> MethodMatcher {
    if one {
        MethodMatcher::OneOf(set([sym::method()]))
    } else {
        MethodMatcher::Any
    }
}

fn method_set(one: bool) -> BTreeSet<HttpMethod> {
    at_most_one(one, sym::method)
}

fn needs(one: bool) -> BTreeSet<String> {
    at_most_one(one, name)
}

/// One value, or one pattern.
fn check(values: bool) -> ArgumentCheck {
    if values {
        ArgumentCheck::OneOf(set([ArgumentValue::Integer(kani::any())]))
    } else {
        ArgumentCheck::Matches(set([ArgumentPattern::parse(&name()).unwrap()]))
    }
}

fn argument(one: bool) -> Vec<String> {
    if one { vec![name()] } else { Vec::new() }
}

shapes_proof! {
    methods, MethodMatcher:
        law1_order_of_methods_000(false, false, false);
        law1_order_of_methods_001(false, false, true);
        law1_order_of_methods_010(false, true, false);
        law1_order_of_methods_011(false, true, true);
        law1_order_of_methods_100(true, false, false);
        law1_order_of_methods_101(true, false, true);
        law1_order_of_methods_110(true, true, false);
        law1_order_of_methods_111(true, true, true);
}

shapes_proof! {
    method_set, BTreeSet<HttpMethod>:
        law1_order_of_method_sets_000(false, false, false);
        law1_order_of_method_sets_001(false, false, true);
        law1_order_of_method_sets_010(false, true, false);
        law1_order_of_method_sets_011(false, true, true);
        law1_order_of_method_sets_100(true, false, false);
        law1_order_of_method_sets_101(true, false, true);
        law1_order_of_method_sets_110(true, true, false);
        law1_order_of_method_sets_111(true, true, true);
}

shapes_proof! {
    needs, BTreeSet<String>:
        law1_order_of_needs_000(false, false, false);
        law1_order_of_needs_001(false, false, true);
        law1_order_of_needs_010(false, true, false);
        law1_order_of_needs_011(false, true, true);
        law1_order_of_needs_100(true, false, false);
        law1_order_of_needs_101(true, false, true);
        law1_order_of_needs_110(true, true, false);
        law1_order_of_needs_111(true, true, true);
}

shapes_proof! {
    argument, Vec<String>:
        law1_order_of_arguments_000(false, false, false);
        law1_order_of_arguments_001(false, false, true);
        law1_order_of_arguments_010(false, true, false);
        law1_order_of_arguments_011(false, true, true);
        law1_order_of_arguments_100(true, false, false);
        law1_order_of_arguments_101(true, false, true);
        law1_order_of_arguments_110(true, true, false);
        law1_order_of_arguments_111(true, true, true);
}

shapes_proof! {
    check, ArgumentCheck:
        law1_order_of_argument_checks_000(false, false, false);
        law1_order_of_argument_checks_001(false, false, true);
        law1_order_of_argument_checks_010(false, true, false);
        law1_order_of_argument_checks_011(false, true, true);
        law1_order_of_argument_checks_100(true, false, false);
        law1_order_of_argument_checks_101(true, false, true);
        law1_order_of_argument_checks_110(true, true, false);
        law1_order_of_argument_checks_111(true, true, true);
}

macro_rules! narrowing_proof {
    ($($name:ident: $body:block)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(latch_kernel::PolicyLayer::evaluate, crate::layer::decided)]
            fn $name() $body
        }
    )+};
}

narrowing_proof! {
    law1_narrowing_lower: { narrowing(&Known::ranked(LOW), &Known::ranked(HIGH)); }
    law1_narrowing_higher: { narrowing(&Known::ranked(HIGH), &Known::ranked(LOW)); }
    law1_narrowing_same: {
        let policy = Known::ranked(LOW);
        narrowing(&policy, &policy);
    }
}

fn narrowing(a: &Known, b: &Known) {
    layer::decide(sym::evaluation(), sym::evaluation());
    let target = unread();
    let ctx = EvalContext::default();
    let verdict = a.and(b).policy.evaluate(&target, &ctx).verdict;
    assert!(verdict >= a.policy.evaluate(&target, &ctx).verdict);
    assert!(verdict >= b.policy.evaluate(&target, &ctx).verdict);
    kani::cover!(verdict == Verdict::Allow, "both allow");
    kani::cover!(verdict == Verdict::Hide, "at least one hides");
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

/// Checks the cap and `allow_unpriced` of `a ∩ b`. The number of rules
/// decides which layer is lower.
fn caps_narrow(a: PolicyLayer, b: PolicyLayer) {
    let ranks = (a.rules.len() as u64, b.rules.len() as u64);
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
    ($($name:ident: $a:expr, $b:expr;)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            fn $name() {
                caps_narrow($a, $b);
            }
        }
    )+};
}

// Which layer is lower, and which of them have a cap.
caps_proof! {
    law1_caps_narrow_lower_both: capped(true, false), capped(true, true);
    law1_caps_narrow_lower_first: capped(true, false), capped(false, true);
    law1_caps_narrow_lower_second: capped(false, false), capped(true, true);
    law1_caps_narrow_lower_neither: capped(false, false), capped(false, true);
    law1_caps_narrow_higher_both: capped(true, true), capped(true, false);
    law1_caps_narrow_higher_first: capped(true, true), capped(false, false);
    law1_caps_narrow_higher_second: capped(false, true), capped(true, false);
    law1_caps_narrow_higher_neither: capped(false, true), capped(false, false);
}

allocating! {
    #[kani::unwind(5)]
    fn law1_caps_narrow_same() {
        for cap in [true, false] {
            let layer = capped(cap, false);
            caps_narrow(layer.clone(), layer);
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
