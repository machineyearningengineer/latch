//! Law 5, tool IDs round-trip through their wire name: the wire name holds no
//! `.`, and `parse_wire(wire_name(id)) == id`; conversely every wire name that
//! parses is the wire name of what it parses to.
//!
//! The law is split at the wire name written out: a route key `r` and a tool
//! name `t` give `r__t`.
//!
//! 1. `law5_parse_is_grammar`: `RouteKey::parse` and `ToolName::parse` accept
//!    exactly the grammar written below, and keep the text as it is;
//! 2. `law5_wire_name_is_joined_*`: the wire name of `r` and `t` is `r__t`;
//! 3. `law5_joined_parses_back`: `r__t` parses to `r` and `t`;
//! 4. `law5_parsed_is_joined`: a wire name that parses to `r` and `t` is
//!    `r__t`.
//!
//! 2 and 3 give the round trip and 4 and 2 the converse. The grammar has no
//! `.`, so `r__t` has none. A route key that ends in `_` (issue #52) takes
//! part throughout.
//!
//! Bounds: route key and tool name are each any ASCII string of 1 to 3
//! bytes; the wire name in the converse is any ASCII string of 1 to 8 bytes,
//! so 2 also covers every longer key or name that fits in 8. Every length is
//! a constant to CBMC.

use latch_kernel::{RouteKey, ToolId, ToolName};

use crate::alloc::allocating;
use crate::path_rule::same;
use crate::sym::{any_ascii, text};

/// A tool name: an ASCII letter or digit, then letters, digits, `_` and `-`.
fn tool_grammar<const N: usize>(s: &[u8; N]) -> bool {
    let mut good = s[0].is_ascii_alphanumeric();
    let mut i = 1;
    while i < N {
        good &= s[i].is_ascii_alphanumeric() | (s[i] == b'_') | (s[i] == b'-');
        i += 1;
    }
    good
}

/// A route key: a tool name with no `__`, the wire separator.
fn route_grammar<const N: usize>(s: &[u8; N]) -> bool {
    let mut good = tool_grammar(s);
    let mut i = 1;
    while i < N {
        good &= !((s[i - 1] == b'_') & (s[i] == b'_'));
        i += 1;
    }
    good
}

/// `route__tool`, in `W = R + 2 + T` bytes.
fn joined<const R: usize, const T: usize, const W: usize>(
    route: &[u8; R],
    tool: &[u8; T],
) -> [u8; W] {
    assert!(R + 2 + T == W);
    let mut out = [b'_'; W];
    let mut i = 0;
    while i < R {
        out[i] = route[i];
        i += 1;
    }
    i = 0;
    while i < T {
        out[R + 2 + i] = tool[i];
        i += 1;
    }
    out
}

/// The `RouteKey` or `ToolName` that holds `bytes`, built without `parse`;
/// `parse_is_grammar` proves `parse` returns this value.
fn holding<K>(bytes: &[u8]) -> K {
    assert!(size_of::<K>() == size_of::<String>());
    let string = std::mem::ManuallyDrop::new(text(bytes).to_owned());
    // SAFETY: `RouteKey` and `ToolName`, the only types used here, are
    // structs of one `String`, which is moved in and never dropped here.
    unsafe { std::mem::transmute_copy::<String, K>(&string) }
}

/// Returns whether the bytes are a route key, and whether a tool name.
fn parse_is_grammar<const N: usize>() -> ([u8; N], bool, bool) {
    let raw = any_ascii::<N>();
    let (route, tool) = (RouteKey::parse(text(&raw)), ToolName::parse(text(&raw)));
    assert!(route.is_ok() == route_grammar(&raw));
    assert!(tool.is_ok() == tool_grammar(&raw));
    let (is_route, is_tool) = (route.is_ok(), tool.is_ok());
    assert!(route.map_or(true, |r| same(r.as_str().as_bytes(), &raw)));
    assert!(tool.map_or(true, |t| same(t.as_str().as_bytes(), &raw)));
    (raw, is_route, is_tool)
}

fn wire_name_is_joined<const R: usize, const T: usize, const W: usize>() {
    let (r, t) = (any_ascii::<R>(), any_ascii::<T>());
    let (route, tool): (RouteKey, ToolName) = (holding(&r), holding(&t));
    assert!(same(route.as_str().as_bytes(), &r) && same(tool.as_str().as_bytes(), &t));
    let wire = ToolId::new(route, tool).wire_name();
    assert!(same(wire.as_bytes(), &joined::<R, T, W>(&r, &t)));
}

/// Returns whether the route key ends in `_`.
fn joined_parses_back<const R: usize, const T: usize, const W: usize>() -> bool {
    let (r, t) = (any_ascii::<R>(), any_ascii::<T>());
    kani::assume(route_grammar(&r) && tool_grammar(&t));
    let wire = joined::<R, T, W>(&r, &t);
    let id = ToolId::parse_wire(text(&wire));
    assert!(id.is_ok_and(|id| {
        same(id.route().as_str().as_bytes(), &r) && same(id.tool().as_str().as_bytes(), &t)
    }));
    r[R - 1] == b'_'
}

/// Returns whether a wire name of `W` bytes parsed.
fn parsed_is_joined<const W: usize>() -> bool {
    let wire = any_ascii::<W>();
    let Ok(id) = ToolId::parse_wire(text(&wire)) else {
        return false;
    };
    let (r, t) = (
        id.route().as_str().as_bytes(),
        id.tool().as_str().as_bytes(),
    );
    let mut good = r.len() + 2 + t.len() == W;
    let mut i = 0;
    while i < W {
        let want = if i < r.len() {
            r[i]
        } else if i < r.len() + 2 {
            b'_'
        } else if i - r.len() - 2 < t.len() {
            t[i - r.len() - 2]
        } else {
            0
        };
        good &= wire[i] == want;
        i += 1;
    }
    assert!(good);
    true
}

/// The shortest wire name is `a__b`: no `W` bytes below 4 parse.
fn too_short<const W: usize>() {
    assert!(ToolId::parse_wire(text(&any_ascii::<W>())).is_err());
}

/// An allocating harness with the substring-search stub.
macro_rules! wire_proof {
    ($unwind:literal, fn $name:ident() $body:block) => {
        allocating! {
            #[kani::unwind($unwind)]
            #[kani::stub(std::string::String::push_str, crate::stubs::push_str)]
            #[kani::stub(
                <&str as core::str::pattern::Pattern>::is_contained_in,
                crate::stubs::str_contains
            )]
            fn $name() $body
        }
    };
}

wire_proof! { 9, fn law5_parse_is_grammar() {
    parse_is_grammar::<1>();
    parse_is_grammar::<2>();
    let (raw, is_route, is_tool) = parse_is_grammar::<3>();
    kani::cover!(is_route && raw[2] == b'_', "a route key ending in `_` (issue #52)");
    kani::cover!(!is_route && is_tool, "a tool name holding `__`");
} }

// Every pair of lengths up to 3, and every pair that adds up to at most 6,
// which is what a wire name of 8 bytes leaves, by the route key's length.
wire_proof! { 9, fn law5_wire_name_is_joined_1() {
    wire_name_is_joined::<1, 1, 4>();
    wire_name_is_joined::<1, 2, 5>();
    wire_name_is_joined::<1, 3, 6>();
    wire_name_is_joined::<1, 4, 7>();
    wire_name_is_joined::<1, 5, 8>();
    kani::cover!(true, "every pair of lengths");
} }

wire_proof! { 9, fn law5_wire_name_is_joined_2() {
    wire_name_is_joined::<2, 1, 5>();
    wire_name_is_joined::<2, 2, 6>();
    wire_name_is_joined::<2, 3, 7>();
    wire_name_is_joined::<2, 4, 8>();
    kani::cover!(true, "every pair of lengths");
} }

wire_proof! { 9, fn law5_wire_name_is_joined_3_to_5() {
    wire_name_is_joined::<3, 1, 6>();
    wire_name_is_joined::<3, 2, 7>();
    wire_name_is_joined::<3, 3, 8>();
    wire_name_is_joined::<4, 1, 7>();
    wire_name_is_joined::<4, 2, 8>();
    wire_name_is_joined::<5, 1, 8>();
    kani::cover!(true, "every pair of lengths");
} }

wire_proof! { 12, fn law5_joined_parses_back() {
    joined_parses_back::<1, 1, 4>();
    joined_parses_back::<1, 2, 5>();
    joined_parses_back::<1, 3, 6>();
    joined_parses_back::<2, 1, 5>();
    joined_parses_back::<2, 2, 6>();
    joined_parses_back::<2, 3, 7>();
    joined_parses_back::<3, 1, 6>();
    joined_parses_back::<3, 2, 7>();
    let trailing = joined_parses_back::<3, 3, 8>();
    kani::cover!(trailing, "a route key ending in `_` (issue #52)");
} }

wire_proof! { 12, fn law5_parsed_is_joined() {
    too_short::<1>();
    too_short::<2>();
    too_short::<3>();
    parsed_is_joined::<4>();
    parsed_is_joined::<5>();
    parsed_is_joined::<6>();
    parsed_is_joined::<7>();
    let eight = parsed_is_joined::<8>();
    kani::cover!(eight, "a wire name of 8 bytes parses");
} }
