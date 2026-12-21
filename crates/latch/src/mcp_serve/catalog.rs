//! One session view drives discovery, compact search and dispatch.
use crate::pipe::mcp::NamespacedTool;
use serde_json::{Value, json};

const SEARCH: &str = "search_tools";
const READ: &str = "read_tool";
const WRITE: &str = "write_tool";
const DESTROY: &str = "run_destructive_tool";

fn credential(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace(['_', '-'], "");
    key == "token"
        || [
            "password",
            "passwd",
            "apikey",
            "accesstoken",
            "refreshtoken",
            "authtoken",
            "bearertoken",
            "secret",
            "authorization",
            "privatekey",
            "cookie",
            "credential",
            "credentials",
        ]
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

fn strict_schema(s: &mut Value) -> bool {
    if !s.is_object()
        || ["anyOf", "oneOf", "allOf", "$ref", "if", "patternProperties"]
            .iter()
            .any(|k| s.get(k).is_some())
        || s["format"] == "password"
        || s["writeOnly"] == true
    {
        return false;
    }
    if let Some(types) = s["type"].as_array()
        && (types.is_empty()
            || !types.iter().all(|x| {
                matches!(
                    x.as_str(),
                    Some("integer" | "number" | "boolean" | "string" | "null")
                )
            }))
    {
        return false;
    }
    if let Some(items) = s.get_mut("items")
        && !strict_schema(items)
    {
        return false;
    }
    if s["type"] == "object" || s.get("properties").is_some() {
        if s.get("properties").is_none() {
            s["properties"] = json!({});
        }
        let Some(props) = s["properties"].as_object_mut() else {
            return false;
        };
        if props
            .iter_mut()
            .any(|(k, v)| credential(k) || !strict_schema(v))
        {
            return false;
        }
        if let Some(keys) = s.get("required")
            && !keys.as_array().is_some_and(|keys| {
                keys.iter()
                    .all(|k| k.as_str().is_some_and(|k| s["properties"].get(k).is_some()))
            })
        {
            return false;
        }
        s["type"] = json!("object");
        s["additionalProperties"] = json!(false);
    }
    true
}

pub(crate) fn normalize(t: &mut NamespacedTool) -> bool {
    if !latch_kernel::ToolId::parse_wire(&t.wire_name)
        .is_ok_and(|id| id.route().as_str() == t.route && id.tool().as_str() == t.tool)
    {
        return false;
    }
    let s = &mut t.input_schema;
    if s["type"] != "object" || !strict_schema(s) || s.to_string().len() > 10000 {
        return false;
    }
    t.description = Some(
        t.description
            .as_deref()
            .filter(|d| !d.is_empty())
            .map_or_else(|| format!("Run {} on {}.", t.tool, t.route), str::to_owned)
            .chars()
            .take(249)
            .collect(),
    );
    true
}

pub(crate) fn valid(schema: &Value, v: &Value) -> bool {
    if schema["enum"]
        .as_array()
        .is_some_and(|choices| !choices.contains(v))
        || schema.get("const").is_some_and(|c| c != v)
    {
        return false;
    }
    if let Some(types) = schema["type"].as_array() {
        return types.iter().any(|kind| {
            let mut branch = schema.clone();
            branch["type"] = kind.clone();
            valid(&branch, v)
        });
    }
    if let Some(n) = v.as_f64()
        && (schema["minimum"].as_f64().is_some_and(|m| n < m)
            || schema["maximum"].as_f64().is_some_and(|m| n > m)
            || schema["exclusiveMinimum"].as_f64().is_some_and(|m| n <= m)
            || schema["exclusiveMaximum"].as_f64().is_some_and(|m| n >= m))
    {
        return false;
    }
    match schema["type"].as_str() {
        Some("object") => {
            let Some(obj) = v.as_object() else {
                return false;
            };
            obj.iter().all(|(k, v)| {
                !credential(k)
                    && schema["properties"].get(k).map_or_else(
                        || schema["additionalProperties"] != false,
                        |sub| valid(sub, v),
                    )
            }) && schema["required"].as_array().is_none_or(|a| {
                a.iter()
                    .all(|k| k.as_str().is_some_and(|k| obj.contains_key(k)))
            })
        }
        Some("array") => v.as_array().is_some_and(|a| {
            in_range(a.len(), &schema["minItems"], &schema["maxItems"])
                && a.iter().all(|x| valid(&schema["items"], x))
        }),
        Some("string") => v.as_str().is_some_and(|s| {
            in_range(
                s.chars().count(),
                &schema["minLength"],
                &schema["maxLength"],
            )
        }),
        Some("integer") => v.is_u64() || v.is_i64(),
        Some("number") => v.is_number(),
        Some("boolean") => v.is_boolean(),
        Some("null") => v.is_null(),
        _ => !v.is_object() && !v.is_array(),
    }
}

fn in_range(n: usize, min: &Value, max: &Value) -> bool {
    min.as_u64().is_none_or(|m| n as u64 >= m) && max.as_u64().is_none_or(|m| n as u64 <= m)
}

fn group(t: &NamespacedTool) -> &'static str {
    let a = t.annotations.clone().unwrap_or_default();
    let verb = t
        .tool
        .split(['_', '-', '.'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if a.destructive_hint == Some(true)
        || (a.destructive_hint.is_none()
            && matches!(
                verb.as_str(),
                "delete" | "drop" | "overwrite" | "destroy" | "purge" | "erase" | "truncate"
            ))
    {
        DESTROY
    } else if a.read_only_hint == Some(true) {
        READ
    } else {
        WRITE
    }
}
fn open(t: &NamespacedTool) -> bool {
    t.annotations
        .as_ref()
        .and_then(|a| a.open_world_hint)
        .unwrap_or(true)
}

fn definition(name: &str, description: &str, schema: &Value, kind: &str, world: bool) -> Value {
    json!({"name":name,"description":description,"inputSchema":schema,
      "annotations":{"readOnlyHint":kind==READ||kind==SEARCH,"destructiveHint":kind==DESTROY,"openWorldHint":world}})
}
fn alias(t: &NamespacedTool) -> String {
    format!("{}_{}", t.tool, t.route)
}

fn direct(t: &NamespacedTool) -> Value {
    definition(
        &t.wire_name,
        t.description.as_deref().unwrap_or_default(),
        &t.input_schema,
        group(t),
        open(t),
    )
}

// Bind the selection to the schema and effect hints seen by the caller.
// Descriptions may change independently without invalidating a selection.
pub(crate) fn fingerprint(
    schema: &Value,
    annotations: &Option<crate::pipe::mcp::protocol::McpToolAnnotationsWire>,
) -> String {
    blake3::hash(json!([schema, annotations]).to_string().as_bytes())
        .to_hex()
        .to_string()
}

pub(crate) fn matches_selection(
    def: &crate::pipe::mcp::protocol::McpToolDef,
    expected: &str,
) -> bool {
    let mut schema = def.input_schema.clone();
    strict_schema(&mut schema) && fingerprint(&schema, &def.annotations) == expected
}

pub enum Dispatch {
    Search(Value),
    Call(String, Value, String),
}

#[derive(Default)]
pub struct Catalog {
    tools: Vec<NamespacedTool>,
    pub listed: Vec<Value>,
    compact: bool,
}
impl Catalog {
    pub fn new(mut tools: Vec<NamespacedTool>, compact: bool, read_only: bool) -> Self {
        let mut seen = std::collections::BTreeSet::new();
        let duplicates: std::collections::BTreeSet<_> = tools
            .iter()
            .filter_map(|t| (!seen.insert(&t.wire_name)).then_some(t.wire_name.clone()))
            .collect();
        tools.retain(|t| !duplicates.contains(&t.wire_name));
        tools.retain_mut(|t| (!read_only || group(t) == READ) && normalize(t));

        if !compact && tools.len() < 25 {
            let listed: Vec<Value> = tools
                .iter()
                .map(|t| {
                    let mut d = direct(t);
                    d["name"] = json!(alias(t));
                    d
                })
                .collect();
            let names: std::collections::BTreeSet<_> = tools.iter().map(alias).collect();
            if names.len() == tools.len()
                && names.iter().all(|n| n.len() <= 64 && !n.contains("__"))
                && json!(listed).to_string().len() < 5500
            {
                return Self {
                    tools,
                    listed,
                    compact: false,
                };
            }
        }
        let listed = crate::pipe::mcp::McpRouter::compact_tool_schemas()
            .into_iter()
            .filter_map(|mut d| {
                let kind = d.name.as_str();
                if tools.is_empty() || (kind != SEARCH && !tools.iter().any(|t| group(t) == kind)) {
                    return None;
                }
                if let Some(a) = &mut d.annotations {
                    a.open_world_hint = Some(tools.iter().any(|t| group(t) == kind && open(t)));
                }
                serde_json::to_value(d).ok()
            })
            .collect();
        Self {
            tools,
            listed,
            compact: true,
        }
    }
    pub fn instructions(&self) -> String {
        if self.listed.is_empty() {
            return "No tools available in this session.".into();
        }
        if self.compact {
            "Use search_tools first, then pass the returned ID and arguments to its caller. Never include credentials.".into()
        } else {
            "Call a listed tool by its exact ID. Never include credentials.".into()
        }
    }
    pub fn resolve(&self, name: &str, args: Value, legacy: bool) -> Option<Dispatch> {
        let (id, inner) = if self.compact {
            let alias = legacy && name == "call";
            let key = if legacy && name == "search" {
                SEARCH
            } else {
                name
            };
            let def = self
                .listed
                .iter()
                .find(|d| d["name"] == key || (alias && d["name"] != SEARCH))?;
            if !valid(&def["inputSchema"], &args) {
                return None;
            }
            if key == SEARCH {
                let query = args["query"].as_str().unwrap_or_default().to_lowercase();
                let offset = args.get("offset").map_or(Some(0), Value::as_u64)?;
                let mut results = Vec::new();
                let mut size = 0;
                let mut next = None;
                for t in self
                    .tools
                    .iter()
                    .filter(|t| {
                        args["route"].as_str().is_none_or(|r| r == t.route)
                            && (t.wire_name.to_lowercase().contains(&query)
                                || t.description
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_lowercase()
                                    .contains(&query))
                    })
                    .skip(usize::try_from(offset).unwrap_or(usize::MAX))
                {
                    let row = if name == "search" {
                        json!(t)
                    } else {
                        let mut row = direct(t);
                        row["caller"] = json!(group(t));
                        row
                    };
                    size += row.to_string().len();
                    if size > 12000 && !results.is_empty() {
                        let cursor = offset + results.len() as u64;
                        if name == "search" {
                            next = Some(cursor);
                        } else {
                            results.push(json!({"nextOffset":cursor}));
                        }
                        break;
                    }
                    results.push(row);
                }
                let mut response =
                    json!({"content":[{"type":"text","text":json!(results).to_string()}]});
                if let Some(offset) = next {
                    response["nextOffset"] = json!(offset);
                }
                return Some(Dispatch::Search(response));
            }
            (
                args["tool"].as_str()?.to_owned(),
                args.get("arguments").cloned().unwrap_or_else(|| json!({})),
            )
        } else {
            (
                self.tools
                    .iter()
                    .find(|t| t.wire_name == name || alias(t) == name)?
                    .wire_name
                    .clone(),
                args,
            )
        };
        let t = self.tools.iter().find(|t| t.wire_name == id)?;
        if (self.compact && name != group(t) && !(legacy && name == "call"))
            || !valid(&t.input_schema, &inner)
        {
            return None;
        }
        Some(Dispatch::Call(
            id,
            inner,
            fingerprint(&t.input_schema, &t.annotations),
        ))
    }
}

pub fn compact_definitions() -> Vec<crate::pipe::mcp::protocol::McpToolDef> {
    use crate::pipe::mcp::protocol::{McpToolAnnotationsWire, McpToolDef};
    let search = json!({
        "type":"object","additionalProperties":false,
        "properties":{"query":{"type":"string"},"route":{"type":"string"},"offset":{"type":"integer","minimum":0}}
    });
    let call = json!({
        "type":"object","additionalProperties":false,"required":["tool"],
        "properties":{"tool":{"type":"string"},"arguments":{"type":"object","description":"Fields from the selected input schema. Defaults to {}."}}
    });
    [
        (SEARCH,"Find tool IDs, input schemas and the matching caller by keyword. Omit filters to browse all enabled routes."),
        (READ,"Fetch data with a read-only tool found by search_tools."),
        (WRITE,"Run a tool that may change data. Use the caller returned by search_tools."),
        (DESTROY,"Run a destructive action found by search_tools. Check the target before proceeding.")
    ].into_iter().map(|(kind,desc)|McpToolDef{
        name:kind.into(),description:Some(desc.into()),input_schema:if kind==SEARCH{search.clone()}else{call.clone()},
        annotations:Some(McpToolAnnotationsWire{read_only_hint:Some(kind==READ||kind==SEARCH),destructive_hint:Some(kind==DESTROY),open_world_hint:Some(kind!=SEARCH)})
    }).collect()
}

pub fn valid_wrapper(params: &Value, read_only: bool) -> bool {
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let name = match params["name"].as_str() {
        Some("eval") => {
            return !read_only
                && args["script"].is_string()
                && args.as_object().is_some_and(|o| o.len() == 1);
        }
        Some("search") => SEARCH,
        Some("call") => READ,
        Some(name) => name,
        None => return false,
    };
    compact_definitions()
        .iter()
        .any(|d| d.name == name && valid(&d.input_schema, &args))
}
