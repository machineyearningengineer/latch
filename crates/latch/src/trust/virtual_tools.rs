//! Virtual tools, a setting of a profile: each calls another tool with some of its arguments fixed.

use std::collections::{BTreeMap, BTreeSet};

use latch_kernel::{RouteKey, ToolId, ToolName};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A tool a profile exposes in place of the one it calls (`[[profiles.<name>.virtual_tools]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualTool {
    pub name: String,
    pub route: String,
    /// The upstream tool. The session cannot call it by its own name.
    pub tool: String,
    pub description: String,
    /// Arguments every call is sent with. The agent does not see them and cannot supply them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fixed: BTreeMap<String, Value>,
}

impl VirtualTool {
    fn wire(&self, tool: &str) -> Result<String, String> {
        let route = RouteKey::parse(&self.route).map_err(|e| e.to_string())?;
        let name = ToolName::parse(tool).map_err(|e| e.to_string())?;
        Ok(ToolId::new(route, name).wire_name())
    }
}

/// Checks a profile's virtual tools as its config loads.
pub fn validate(tools: &[VirtualTool], routes: &[String]) -> Result<(), String> {
    let mut names = BTreeSet::new();
    for tool in tools {
        let fail = |why: String| Err(format!("virtual tool '{}': {why}", tool.name));
        let wire = match tool.wire(&tool.name).and_then(|w| {
            tool.wire(&tool.tool)?;
            Ok(w)
        }) {
            Ok(wire) => wire,
            Err(why) => return fail(why),
        };
        if !names.insert(wire) {
            return fail("its name is used twice".to_owned());
        }
        if !routes.is_empty() && !routes.contains(&tool.route) {
            return fail(format!("the profile does not have route '{}'", tool.route));
        }
        if tool.description.trim().is_empty() {
            return fail("it needs a description".to_owned());
        }
        if let Some((name, _)) = tool.fixed.iter().find(|(_, v)| !plain_json(v)) {
            return fail(format!(
                "fixed argument '{name}' has a value JSON does not have, such as a date or nan"
            ));
        }
    }
    Ok(())
}

/// TOML's `nan` and `inf` arrive as null, and its dates as an object with one private key.
pub(crate) fn plain_json(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(items) => items.iter().all(plain_json),
        Value::Object(fields) => fields
            .iter()
            .all(|(name, v)| !name.starts_with("$__toml_private") && plain_json(v)),
        _ => true,
    }
}
