//! Law 5, tool IDs round-trip through their wire name: the wire name holds no
//! `.`, and `parse_wire(wire_name(id)) == id`.
//!
//! Bounds: route key and tool name are each any ASCII string of 1 to 3 bytes
//! that parses.
//!
//! `law5_tool_id_wire_bijective` states the law as written and fails on main:
//! a route key may end in `_`, so `a_` and `b` give `a___b`, which splits at
//! the first `__` into `a` and `_b` and is rejected (issue linked in
//! `spec/kani/README.md`). `cargo xtask kani` skips it until that is fixed.
//! `law5_tool_id_wire_bijective_without_trailing_underscore` proves the law
//! for every route key that does not end in `_`, and keeps holding after a
//! fix.

use latch_kernel::{RouteKey, ToolId, ToolName};

use crate::sym::ascii;

fn round_trip(route_must_not_end_in_underscore: bool) {
    let route = RouteKey::parse(&ascii::<3>(1));
    let tool = ToolName::parse(&ascii::<3>(1));
    kani::assume(route.is_ok() && tool.is_ok());
    let (route, tool) = (route.unwrap(), tool.unwrap());
    if route_must_not_end_in_underscore {
        kani::assume(!route.as_str().ends_with('_'));
    }
    let id = ToolId::new(route, tool);
    let wire = id.wire_name();
    assert!(!wire.contains('.'));
    assert_eq!(ToolId::parse_wire(&wire), Ok(id));
}

#[kani::proof]
#[kani::unwind(9)]
fn law5_tool_id_wire_bijective() {
    round_trip(false);
}

#[kani::proof]
#[kani::unwind(9)]
fn law5_tool_id_wire_bijective_without_trailing_underscore() {
    round_trip(true);
}
