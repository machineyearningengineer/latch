//! Law 5, tool IDs round-trip through their wire name: the wire name holds no
//! `.`, and `parse_wire(wire_name(id)) == id`; conversely every wire name that
//! parses is the wire name of what it parses to.
//!
//! Bounds: route key and tool name are each any ASCII string of 1 to 3 bytes
//! that parses, including route keys that end in `_` (issue #52); the wire
//! name in the converse is any ASCII string of 1 to 8 bytes.

use latch_kernel::{RouteKey, ToolId, ToolName};

use crate::sym::ascii;

#[kani::proof]
#[kani::unwind(9)]
fn law5_tool_id_wire_bijective() {
    let route = RouteKey::parse(&ascii::<3>(1));
    let tool = ToolName::parse(&ascii::<3>(1));
    kani::assume(route.is_ok() && tool.is_ok());
    let (route, tool) = (route.unwrap(), tool.unwrap());
    kani::cover!(route.as_str().ends_with('_'), "a route key ending in `_`");
    let id = ToolId::new(route, tool);
    let wire = id.wire_name();
    assert!(!wire.contains('.'));
    assert_eq!(ToolId::parse_wire(&wire), Ok(id));
}

#[kani::proof]
#[kani::unwind(10)]
fn law5_tool_id_wire_parse_inverse() {
    let wire = ascii::<8>(1);
    if let Ok(id) = ToolId::parse_wire(&wire) {
        assert_eq!(id.wire_name(), wire);
    }
}
