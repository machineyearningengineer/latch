//! A tool's definition as agents see it: what makes it usable, what names it, and the callers of a
//! compact listing.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::protocol::{McpToolAnnotationsWire, McpToolDef};
use super::{NamespacedTool, schema};

pub(crate) const SEARCH: &str = "search_tools";
pub(crate) const READ: &str = "read_tool";
pub(crate) const WRITE: &str = "write_tool";
pub(crate) const DESTROY: &str = "run_destructive_tool";

pub(crate) fn normalize(t: &mut NamespacedTool) -> Result<(), &'static str> {
    if !latch_kernel::ToolId::parse_wire(&t.wire_name)
        .is_ok_and(|id| id.route().as_str() == t.route && id.tool().as_str() == t.tool)
    {
        return Err("its name cannot be called through Latch");
    }
    schema::strict(&mut t.input_schema)?;
    t.description = Some(
        t.description
            .as_deref()
            .filter(|d| !d.is_empty())
            .map_or_else(|| format!("Run {} on {}.", t.tool, t.route), shorten),
    );
    Ok(())
}

/// Fits a description under 250 characters, ending on a word.
fn shorten(text: &str) -> String {
    if text.chars().count() < 250 {
        return text.to_owned();
    }
    let cut: String = text.chars().take(248).collect();
    let end = cut.rfind(char::is_whitespace).unwrap_or(cut.len());
    format!("{}…", cut[..end].trim_end())
}

pub(crate) const CHANGED: &str =
    "Tool definition changed. Search for its exact name, or refresh tools/list, before retrying.";

/// The schema with long decimals rounded. Their last digit can move when the daemon passes
/// them on as JSON.
fn stable(schema: &Value) -> Value {
    match schema {
        Value::Number(n) if n.is_f64() => {
            json!(format!("{:.12e}", n.as_f64().unwrap_or_default()))
        }
        Value::Array(items) => items.iter().map(stable).collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(k, v)| (k.clone(), stable(v)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        other => other.clone(),
    }
}

// Bind the selection to the upstream schema and effect hints seen by the caller.
// Descriptions may change independently without invalidating a selection.
pub(crate) fn fingerprint(schema: &Value, annotations: &Option<McpToolAnnotationsWire>) -> String {
    blake3::hash(json!([stable(schema), annotations]).to_string().as_bytes())
        .to_hex()
        .to_string()
}

impl McpToolDef {
    /// Whether a call checked against `other` stands for this definition too.
    pub(crate) fn defines_as(&self, other: &Self) -> bool {
        matches_selection(self, &fingerprint(&other.input_schema, &other.annotations))
    }
}

pub(crate) fn matches_selection(def: &McpToolDef, expected: &str) -> bool {
    fingerprint(&def.input_schema, &def.annotations) == expected
}

/// The definition of each tool the client last received, as a fingerprint by tool ID. For a
/// tool listed directly it also holds the ID behind the listed name.
pub(crate) type Seen = BTreeMap<String, String>;

pub(crate) fn compact_definitions() -> Vec<McpToolDef> {
    let search = json!({
        "type":"object","additionalProperties":false,
        "properties":{"query":{"type":"string"},"route":{"type":"string"},"offset":{"type":"integer","minimum":0}}
    });
    let call = json!({
        "type":"object","additionalProperties":false,"required":["tool"],
        "properties":{"tool":{"type":"string"},"arguments":{"type":"object","description":"Fields from the selected input schema. Defaults to {}."}}
    });
    [
        (SEARCH,"Find tools by keyword, best match first. Top matches include their input schema and the caller to use. Search an exact name for its full description and schema. Omit query to browse, or set route to one service."),
        (READ,"Fetch data with a read-only tool found by search_tools."),
        (WRITE,"Run a tool that may change data. Use the caller returned by search_tools."),
        (DESTROY,"Run a destructive action found by search_tools. Check the target before proceeding.")
    ].into_iter().map(|(kind,desc)|McpToolDef{
        name:kind.into(),description:Some(desc.into()),input_schema:if kind==SEARCH{search.clone()}else{call.clone()},
        annotations:Some(McpToolAnnotationsWire{read_only_hint:Some(kind==READ||kind==SEARCH),destructive_hint:Some(kind==DESTROY),open_world_hint:Some(kind!=SEARCH)})
    }).collect()
}
