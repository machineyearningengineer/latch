//! Symbolic inputs for the law harnesses.
//!
//! Kani checks every value these return, not a sample. Each generator states
//! its bound; the harnesses repeat the bounds they rely on.

use std::collections::BTreeSet;

use latch_kernel::{
    CanonicalPath, DecisionReason, Evaluation, HttpMethod, PolicyLayer, PolicyRule, RequestTarget,
    RouteKey, RouteMatcher, RuleMatcher, ToolAnnotations, ToolMatcher, ToolName, Verdict,
};

/// Any one of `options`.
pub fn pick<T: Clone>(options: &[T]) -> T {
    let i: usize = kani::any();
    kani::assume(i < options.len());
    options[i].clone()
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

pub fn verdict() -> Verdict {
    pick(&[Verdict::Allow, Verdict::Gate, Verdict::Deny, Verdict::Hide])
}

/// A layer that stands for any layer in a proof about code that only
/// compares, copies or evaluates whole layers: any cap and either
/// `allow_unpriced`, and one rule whose verdict, `rank`, places it. Layers of
/// different rank compare as their ranks do, which CBMC then sees as a
/// constant, so the shape of every set of them is one too.
pub fn ranked(rank: Verdict) -> PolicyLayer {
    PolicyLayer {
        rules: vec![PolicyRule {
            matcher: RuleMatcher::McpTool {
                route: RouteMatcher::Any,
                tool: ToolMatcher::Any,
                require_read_only: false,
                reject_destructive: false,
                require_destructive: false,
            },
            verdict: rank,
        }],
        max_budget_micros: kani::any(),
        allow_unpriced: kani::any(),
        ..PolicyLayer::default()
    }
}

/// A one-letter route key.
pub fn any_route() -> RouteKey {
    ok(RouteKey::parse(text(&[letter()])))
}

/// A one-letter tool name.
pub fn any_tool() -> ToolName {
    ok(ToolName::parse(text(&[letter()])))
}

/// Any HTTP request to a one-letter route and a path of [`path`].
pub fn http_target() -> RequestTarget {
    RequestTarget::Http {
        route: any_route(),
        method: method(),
        path: path(),
    }
}

/// Any call of a one-letter tool on a one-letter route.
pub fn tool_target() -> RequestTarget {
    RequestTarget::McpTool {
        route: any_route(),
        tool: any_tool(),
        annotations: ToolAnnotations {
            read_only_hint: kani::any(),
            destructive_hint: kani::any(),
        },
    }
}

/// Any verdict with any reason, including pairs no layer gives.
pub fn evaluation() -> Evaluation {
    Evaluation {
        verdict: verdict(),
        reason: pick(&[
            DecisionReason::RuleMatch,
            DecisionReason::BlockedTool,
            DecisionReason::UnsatisfiedNeed,
            DecisionReason::DefaultDeny,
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

/// Any lower-case letter.
pub fn letter() -> u8 {
    let letter = kani::any();
    kani::assume(letter >= b'a' && letter <= b'z');
    letter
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
