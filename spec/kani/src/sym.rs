//! Symbolic inputs for the law harnesses.
//!
//! Kani checks every value these return, not a sample. Each generator states
//! its bound; the harnesses repeat the bounds they rely on.

use std::collections::BTreeSet;

use latch_kernel::{
    CanonicalPath, EvalContext, HttpMethod, MethodMatcher, Policy, PolicyLayer, PolicyRule,
    RequestTarget, RouteKey, RouteMatcher, RuleMatcher, ToolAnnotations, ToolId, ToolMatcher,
    ToolName, Verdict,
};

/// Any one of `options`.
pub fn pick<T: Clone>(options: &[T]) -> T {
    let i: usize = kani::any();
    kani::assume(i < options.len());
    options[i].clone()
}

/// Any ASCII string of `min..=N` bytes. Every parser under proof rejects
/// non-ASCII bytes before using them, so ASCII covers every accepted input.
pub fn ascii<const N: usize>(min: usize) -> String {
    let len: usize = kani::any();
    kani::assume(min <= len && len <= N);
    let bytes: [u8; N] = kani::any();
    let mut out = String::with_capacity(N);
    for (i, b) in bytes.iter().enumerate() {
        if i < len {
            kani::assume(b.is_ascii());
            out.push(char::from(*b));
        }
    }
    out
}

/// A set built by inserting into an empty set. `BTreeSet::from` sorts and
/// bulk-builds instead, whose loops cost CBMC far more for the same set.
pub fn set<T: Ord, const N: usize>(items: [T; N]) -> BTreeSet<T> {
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(item);
    }
    set
}

fn ok<T, E>(value: Result<T, E>) -> T {
    match value {
        Ok(value) => value,
        Err(_) => unreachable!("fixture literals are valid"),
    }
}

/// Any one of the literals, each parsed in its own branch, so the parser
/// runs on concrete input and the proof branches only on which one is taken.
macro_rules! parsed {
    ($parse:path; $($literal:literal),+ $(,)?) => {{
        let choice: u8 = kani::any();
        let mut index = 0u8;
        let mut out = None;
        $(
            if choice == index {
                out = Some(ok($parse($literal)));
            }
            index += 1;
        )+
        kani::assume(choice < index);
        out.unwrap()
    }};
}

/// `a` or `b`.
pub fn route() -> RouteKey {
    parsed!(RouteKey::parse; "a", "b")
}

pub fn method() -> HttpMethod {
    pick(&[
        HttpMethod::Get,
        HttpMethod::Head,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
        HttpMethod::Options,
    ])
}

/// `/`, `/p`, `/p/q` or `/q`: the root, a prefix, its child, and a sibling.
pub fn path() -> CanonicalPath {
    parsed!(CanonicalPath::parse; "/", "/p", "/p/q", "/q")
}

/// `t`, `tu` or `u`, so a `Prefix("t")` matcher both matches and misses.
pub fn tool() -> ToolName {
    parsed!(ToolName::parse; "t", "tu", "u")
}

pub fn verdict() -> Verdict {
    pick(&[Verdict::Allow, Verdict::Gate, Verdict::Deny, Verdict::Hide])
}

/// An HTTP request or an MCP tool call, with any annotations.
pub fn target() -> RequestTarget {
    if kani::any() {
        RequestTarget::Http {
            route: route(),
            method: method(),
            path: path(),
        }
    } else {
        RequestTarget::McpTool {
            route: route(),
            tool: tool(),
            annotations: ToolAnnotations {
                read_only_hint: kani::any(),
                destructive_hint: kani::any(),
            },
        }
    }
}

/// `Any`, `a`, `b` or `z`. No request names route `z`, so `Exact(z)` stands
/// for a rule that matches nothing.
fn route_matcher() -> RouteMatcher {
    if kani::any() {
        RouteMatcher::Any
    } else {
        RouteMatcher::Exact(parsed!(RouteKey::parse; "a", "b", "z"))
    }
}

/// Any rule over the alphabets above: either matcher kind, every matcher
/// variant, every flag, every verdict. `OneOf` holds at most one method. A
/// rule on route `z` never matches, so a layer of `RULES` rules covers every
/// layer of fewer.
pub fn rule() -> PolicyRule {
    let matcher = if kani::any() {
        let methods = match kani::any::<u8>() % 3 {
            0 => MethodMatcher::Any,
            1 => MethodMatcher::OneOf(BTreeSet::new()),
            _ => MethodMatcher::OneOf(set([method()])),
        };
        RuleMatcher::Http {
            route: route_matcher(),
            methods,
            path_prefix: path(),
        }
    } else {
        let tool = match kani::any::<u8>() % 3 {
            0 => ToolMatcher::Any,
            1 => ToolMatcher::Exact(tool()),
            _ => ToolMatcher::Prefix(pick(&["", "t", "x"]).to_owned()),
        };
        RuleMatcher::McpTool {
            route: route_matcher(),
            tool,
            require_read_only: kani::any(),
            reject_destructive: kani::any(),
            require_destructive: kani::any(),
        }
    };
    PolicyRule {
        matcher,
        verdict: verdict(),
    }
}

/// A layer of exactly `RULES` rules, one blocked tool, no need or one, any
/// budget cap and either `allow_unpriced`. Shapes are fixed and only contents
/// vary, which keeps the proofs small; absence is a value that never
/// applies: a rule or blocked tool on route `z`, which no request names.
/// Need `z` is satisfied by every context except the empty one.
pub fn layer<const RULES: usize>() -> PolicyLayer {
    let rules = (0..RULES).map(|_| rule()).collect();
    let blocked = ToolId::new(parsed!(RouteKey::parse; "a", "b", "z"), tool());
    PolicyLayer {
        rules,
        blocked_tools: set([blocked]),
        needs: if kani::any() {
            BTreeSet::new()
        } else {
            set([pick(&["x", "y", "z"]).to_owned()])
        },
        max_budget_micros: kani::any(),
        allow_unpriced: kani::any(),
    }
}

pub fn policy<const RULES: usize>() -> Policy {
    Policy::from_layer(layer::<RULES>())
}

/// The empty context, or need `z` and any subset of `{x, y}`: `v` and `w`
/// stand in for an absent `x` and `y`, so a non-empty set always has three
/// members. A context of one or two needs is covered only through these
/// stand-ins, so behaviour that depends on the set's size is not.
pub fn ctx() -> EvalContext {
    if kani::any() {
        return EvalContext::default();
    }
    EvalContext {
        satisfied_needs: set([
            pick(&["x", "v"]).to_owned(),
            pick(&["y", "w"]).to_owned(),
            "z".to_owned(),
        ]),
    }
}

/// `/`, then `N - 1` ASCII bytes. The slash and the length are constants, so
/// CBMC does not model every position of every search.
pub fn slash_then_any<const N: usize>() -> [u8; N] {
    let mut buf = [b'/'; N];
    let mut i = 1;
    while i < N {
        buf[i] = kani::any();
        kani::assume(buf[i].is_ascii());
        i += 1;
    }
    buf
}

/// Any `N` ASCII bytes.
pub fn any_ascii<const N: usize>() -> [u8; N] {
    let bytes: [u8; N] = kani::any();
    let mut i = 0;
    while i < N {
        kani::assume(bytes[i].is_ascii());
        i += 1;
    }
    bytes
}

/// `bytes` as a string; every caller passes ASCII.
pub fn text(bytes: &[u8]) -> &str {
    // SAFETY: ASCII bytes are UTF-8.
    unsafe { std::str::from_utf8_unchecked(bytes) }
}

/// Wraps a harness that parses paths with the allocation stubs
/// (`crate::alloc`) and the search stubs (`crate::stubs`).
/// `xtask/src/kani/loops.rs` bounds the loops it runs.
macro_rules! path_proof {
    ($unwind:literal, fn $name:ident() $body:block) => {
        crate::alloc::allocating! {
            #[kani::unwind($unwind)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            #[kani::stub(std::string::String::push, crate::stubs::push)]
            #[kani::stub(
                <&str as core::str::pattern::Pattern>::is_contained_in,
                crate::stubs::str_contains
            )]
            fn $name() $body
        }
    };
}
pub(crate) use path_proof;

/// Wraps a harness that formats or parses text with the allocation stubs and
/// `String` functions that grow to one constant size.
macro_rules! money_proof {
    ($unwind:literal, fn $name:ident() $body:block) => {
        crate::alloc::allocating! {
            #[kani::unwind($unwind)]
            #[kani::stub(std::string::String::push, crate::stubs::push_growing)]
            #[kani::stub(std::string::String::push_str, crate::stubs::push_str)]
            fn $name() $body
        }
    };
}
pub(crate) use money_proof;
