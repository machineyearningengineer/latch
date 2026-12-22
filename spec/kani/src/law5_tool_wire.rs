//! Law 5, tool IDs round-trip through their wire name: the wire name holds no
//! `.`, and `parse_wire(wire_name(id)) == id`; conversely every wire name that
//! parses is the wire name of what it parses to.
//!
//! Parsing is checked against the grammar written out below, so every route
//! key the grammar allows, including one that ends in `_` (issue #52), takes
//! part in the round trip.
//!
//! Bounds: route key and tool name are each any ASCII string of 1 to 3
//! bytes; the wire name in the converse is any ASCII string of 1 to 8 bytes.

use latch_kernel::{RouteKey, ToolId, ToolName};

use crate::sym::ascii;

/// A tool name: an ASCII letter or digit, then letters, digits, `_` and `-`.
fn tool_grammar(s: &[u8]) -> bool {
    s.first().is_some_and(u8::is_ascii_alphanumeric)
        && s.iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

/// A route key: a tool name with no `__`, the wire separator.
fn route_grammar(s: &[u8]) -> bool {
    tool_grammar(s) && !s.windows(2).any(|w| w == b"__")
}

#[kani::proof]
#[kani::unwind(9)]
fn law5_tool_id_wire_bijective() {
    let (raw_route, raw_tool) = (ascii::<3>(1), ascii::<3>(1));
    let route = RouteKey::parse(&raw_route);
    let tool = ToolName::parse(&raw_tool);
    assert_eq!(route.is_ok(), route_grammar(raw_route.as_bytes()));
    assert_eq!(tool.is_ok(), tool_grammar(raw_tool.as_bytes()));
    let (Ok(route), Ok(tool)) = (route, tool) else {
        return;
    };
    let id = ToolId::new(route, tool);
    let wire = id.wire_name();
    assert!(!wire.contains('.'));
    kani::cover!(
        raw_route.ends_with('_'),
        "a route key ending in `_` (issue #52)"
    );
    kani::cover!(raw_tool.contains("__"), "a tool name holding `__`");
    assert_eq!(ToolId::parse_wire(&wire), Ok(id));
}

#[kani::proof]
#[kani::unwind(10)]
fn law5_tool_id_wire_parse_inverse() {
    let wire = ascii::<8>(1);
    if let Ok(id) = ToolId::parse_wire(&wire) {
        kani::cover!(true, "a wire name parses");
        assert_eq!(id.wire_name(), wire);
    }
}
