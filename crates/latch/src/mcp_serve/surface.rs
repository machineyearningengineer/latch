//! The tools a profile exposes: read-only ones, and virtual tools that call another tool with
//! some of its arguments fixed (PLAN L9).

use std::collections::{BTreeMap, BTreeSet};

use latch_kernel::{RouteKey, ToolId, ToolName};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::schema;
use crate::config::{StatePaths, UserConfig};
use crate::pipe::mcp::NamespacedTool;
use crate::store::Store;
use crate::trust::{RepoManifest, compose_narrowing_scopes, verify_repo_if_present};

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

    /// Whether `t` is the tool this one calls, or has the ID this one takes.
    fn replaces(&self, t: &NamespacedTool) -> bool {
        t.route == self.route && (t.tool == self.tool || t.tool == self.name)
    }

    /// The tool as the agent sees it, and how to call the one behind it. `destructive` is what
    /// the upstream tool is taken for if it gives no hint. The new name must not decide that.
    pub(super) fn over(
        &self,
        target: &NamespacedTool,
        destructive: bool,
    ) -> Result<(NamespacedTool, Expand), &'static str> {
        let mut upstream = target.clone();
        super::catalog::normalize(&mut upstream)?;
        let mut shown = upstream.clone();
        shown.tool.clone_from(&self.name);
        shown.wire_name = format!("{}__{}", self.route, self.name);
        shown.description = Some(self.description.clone());
        shown
            .annotations
            .get_or_insert_default()
            .destructive_hint
            .get_or_insert(destructive);

        let mut alone = upstream.input_schema.clone();
        if let Some(fields) = alone.as_object_mut() {
            fields.remove("required");
        }
        let fixed: Map<String, Value> = self.fixed.clone().into_iter().collect();
        for name in fixed.keys() {
            let properties = shown.input_schema["properties"].as_object_mut();
            if properties.and_then(|p| p.remove(name)).is_none() {
                return Err("it fixes an argument its upstream tool does not have");
            }
        }
        if schema::check(&alone, &Value::Object(fixed.clone())).is_err() {
            return Err("its upstream tool does not accept its fixed arguments");
        }
        if let Some(required) = shown.input_schema["required"].as_array_mut() {
            required.retain(|name| name.as_str().is_none_or(|n| !fixed.contains_key(n)));
        }
        let expand = Expand {
            target: upstream.wire_name,
            schema: upstream.input_schema,
            fixed,
        };
        Ok((shown, expand))
    }
}

/// Turns a virtual tool's call into its upstream tool's.
pub(super) struct Expand {
    pub(super) target: String,
    schema: Value,
    fixed: Map<String, Value>,
}

impl Expand {
    /// Refuses a call that supplies a fixed argument, whatever its value or letter case: some
    /// upstreams read `Owner` as `owner`.
    pub(super) fn refuse_fixed(&self, args: &Value) -> Result<(), String> {
        let mut given = args.as_object().into_iter().flat_map(Map::keys);
        match given.find(|given| {
            let given = given.to_lowercase();
            self.fixed.keys().any(|name| name.to_lowercase() == given)
        }) {
            Some(name) => Err(format!("arguments.{name} is fixed for this tool")),
            None => Ok(()),
        }
    }

    /// The upstream tool's arguments, checked against its own schema.
    pub(super) fn arguments(&self, mut args: Value) -> Result<Value, String> {
        if let Some(fields) = args.as_object_mut() {
            fields.extend(self.fixed.clone());
        }
        schema::check(&self.schema, &args)?;
        Ok(args)
    }
}

/// What a session may see of its routes' tools.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Surface {
    /// Only read-only tools, virtual ones included (`--read-only`).
    #[serde(default)]
    pub read_only: bool,
    /// Only read-only tools under their own names. Virtual ones may write.
    #[serde(default)]
    pub read_only_tools: bool,
    #[serde(default)]
    pub virtual_tools: Vec<VirtualTool>,
}

impl Surface {
    /// Leaves out the virtual tools that `blocked` names. A block on the tool behind one stops
    /// it too, where the call is made.
    pub(super) fn new(
        read_only_tools: bool,
        mut virtual_tools: Vec<VirtualTool>,
        blocked: &BTreeSet<String>,
    ) -> Self {
        virtual_tools.retain(|v| {
            !blocked.contains(&v.name) && !blocked.contains(&format!("{}__{}", v.route, v.name))
        });
        Self {
            read_only: false,
            read_only_tools,
            virtual_tools,
        }
    }

    /// Whether some tools are kept from the session. An `eval` script calls tools without the
    /// catalog, so such a session has none.
    pub(super) fn limits(&self) -> bool {
        self.read_only || self.read_only_tools || !self.virtual_tools.is_empty()
    }

    pub(super) fn plain(&self, t: &NamespacedTool, reads: bool) -> bool {
        (reads || !(self.read_only || self.read_only_tools))
            && !self.virtual_tools.iter().any(|v| v.replaces(t))
    }
}

/// The routes a client may use (all if `None`), the tools its repo and scopes block, and what
/// its profile exposes.
type Composed = (Option<Vec<String>>, BTreeSet<String>, Surface);

/// Works out what a new client may use.
pub(super) fn compose(
    paths: &StatePaths,
    servers: Option<Vec<String>>,
    profile: Option<String>,
) -> Result<Composed, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let trusted_repo = {
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        verify_repo_if_present(&store, &cwd).map_err(|e| e.to_string())?
    };

    let user_cfg = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    let mut scope_layers: Vec<&RepoManifest> = user_cfg.matching_scopes(&cwd);
    let mut exposed = (false, Vec::new());
    if let Some(profile_name) = profile.as_deref() {
        let profile = user_cfg.require_profile(profile_name)?;
        exposed = (profile.read_only_tools, profile.virtual_tools.clone());
        scope_layers.push(profile);
    }
    if let Some(repo) = &trusted_repo {
        scope_layers.push(&repo.manifest);
    }
    let composed = compose_narrowing_scopes(&scope_layers, None)?;

    // Intersect `--servers` with composed `[scopes]` ∩ `--profile` ∩ repo manifest routes.
    let effective_servers = match (servers, composed.routes) {
        (Some(cli), Some(scoped)) => Some(cli.into_iter().filter(|r| scoped.contains(r)).collect()),
        (Some(cli), None) => Some(cli),
        (None, Some(scoped)) => Some(scoped),
        (None, None) => None,
    };
    let surface = Surface::new(exposed.0, exposed.1, &composed.blocked_tools);
    Ok((effective_servers, composed.blocked_tools, surface))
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
fn plain_json(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(items) => items.iter().all(plain_json),
        Value::Object(fields) => fields
            .iter()
            .all(|(name, v)| !name.starts_with("$__toml_private") && plain_json(v)),
        _ => true,
    }
}

#[cfg(test)]
#[path = "surface_tests.rs"]
mod tests;
