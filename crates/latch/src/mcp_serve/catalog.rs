//! One session view drives discovery, compact search and dispatch.
use super::schema;
use crate::pipe::mcp::NamespacedTool;
use serde_json::{Value, json};

const SEARCH: &str = "search_tools";
const READ: &str = "read_tool";
const WRITE: &str = "write_tool";
const DESTROY: &str = "run_destructive_tool";

/// A tool this session can call, with the fingerprint of the definition it was chosen from.
struct Entry {
    tool: NamespacedTool,
    /// The upstream's own description. `tool.description` holds the short form.
    full: String,
    selection: String,
}

impl Entry {
    fn new(mut tool: NamespacedTool) -> Result<Self, (String, &'static str)> {
        // Taken before the schema is tightened, so a later release can tighten differently
        // and still agree with a daemon on an older one.
        let selection = fingerprint(&tool.input_schema, &tool.annotations);
        let full = tool.description.clone().unwrap_or_default();
        match normalize(&mut tool) {
            Ok(()) => Ok(Self {
                tool,
                full,
                selection,
            }),
            Err(why) => Err((tool.wire_name, why)),
        }
    }

    /// How well the search terms fit. A term in the name outweighs any in the description.
    fn score(&self, terms: &[String]) -> usize {
        let name = self.tool.wire_name.to_lowercase();
        let text = self.full.to_lowercase();
        terms
            .iter()
            .map(|term| {
                if name.contains(term) {
                    terms.len() + 1
                } else {
                    usize::from(text.contains(term))
                }
            })
            .sum()
    }
}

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

// Bind the selection to the upstream schema and effect hints seen by the caller.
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
    fingerprint(&def.input_schema, &def.annotations) == expected
}

pub enum Dispatch {
    Search(Value),
    Call(String, Value, String),
}

#[derive(Default)]
pub struct Catalog {
    tools: Vec<Entry>,
    pub listed: Vec<Value>,
    /// Tools left out because they cannot be called safely, and why. For the operator only.
    pub hidden: Vec<(String, &'static str)>,
    compact: bool,
}
impl Catalog {
    pub fn new(mut tools: Vec<NamespacedTool>, compact: bool, read_only: bool) -> Self {
        let mut seen = std::collections::BTreeSet::new();
        let duplicates: std::collections::BTreeSet<_> = tools
            .iter()
            .filter_map(|t| (!seen.insert(&t.wire_name)).then_some(t.wire_name.clone()))
            .collect();
        tools.retain(|t| !duplicates.contains(&t.wire_name) && (!read_only || group(t) == READ));
        let mut hidden: Vec<_> = duplicates
            .into_iter()
            .map(|name| (name, "its upstream lists it twice"))
            .collect();
        let mut entries = Vec::with_capacity(tools.len());
        for tool in tools {
            match Entry::new(tool) {
                Ok(entry) => entries.push(entry),
                Err(left_out) => hidden.push(left_out),
            }
        }
        let tools = entries;

        if !compact && tools.len() < 25 {
            let listed: Vec<Value> = tools
                .iter()
                .map(|e| {
                    let mut d = direct(&e.tool);
                    d["name"] = json!(alias(&e.tool));
                    d
                })
                .collect();
            let names: std::collections::BTreeSet<_> =
                tools.iter().map(|e| alias(&e.tool)).collect();
            if names.len() == tools.len()
                && names.iter().all(|n| n.len() <= 64 && !n.contains("__"))
                && json!(listed).to_string().len() < 5500
            {
                return Self {
                    tools,
                    listed,
                    hidden,
                    compact: false,
                };
            }
        }
        let listed = crate::pipe::mcp::McpRouter::compact_tool_schemas()
            .into_iter()
            .filter_map(|mut d| {
                let kind = d.name.as_str();
                let mut callable = tools.iter().map(|e| &e.tool).filter(|t| group(t) == kind);
                if tools.is_empty() || (kind != SEARCH && callable.clone().next().is_none()) {
                    return None;
                }
                if let Some(a) = &mut d.annotations {
                    a.open_world_hint = Some(callable.any(open));
                }
                serde_json::to_value(d).ok()
            })
            .collect();
        Self {
            tools,
            listed,
            hidden,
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
    /// Turns a client's call into a search result or one upstream call. The error tells the
    /// caller what to fix; nothing has reached an upstream yet.
    pub fn resolve(&self, name: &str, args: Value, legacy: bool) -> Result<Dispatch, String> {
        const UNKNOWN: &str = "Unknown tool. Check the listed name and caller.";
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
                .find(|d| d["name"] == key || (alias && d["name"] != SEARCH))
                .ok_or(UNKNOWN)?;
            schema::check(&def["inputSchema"], &args)?;
            if key == SEARCH {
                return Ok(Dispatch::Search(self.search(&args, name == "search")));
            }
            (
                args["tool"].as_str().ok_or(UNKNOWN)?.to_owned(),
                args.get("arguments").cloned().unwrap_or_else(|| json!({})),
            )
        } else {
            let found = self
                .tools
                .iter()
                .find(|e| e.tool.wire_name == name || alias(&e.tool) == name)
                .ok_or(UNKNOWN)?;
            (found.tool.wire_name.clone(), args)
        };
        let entry = self
            .tools
            .iter()
            .find(|e| e.tool.wire_name == id)
            .ok_or("Unknown tool ID. Use a name returned by search_tools.")?;
        let caller = group(&entry.tool);
        if self.compact && name != caller && !(legacy && name == "call") {
            return Err(format!("Call this tool with {caller}."));
        }
        schema::check(&entry.tool.input_schema, &inner)?;
        Ok(Dispatch::Call(id, inner, entry.selection.clone()))
    }

    fn search(&self, args: &Value, legacy: bool) -> Value {
        let terms: Vec<String> = args["query"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let mut found: Vec<(usize, &Entry)> = self
            .tools
            .iter()
            .filter(|e| args["route"].as_str().is_none_or(|r| r == e.tool.route))
            .map(|e| (e.score(&terms), e))
            .filter(|(score, _)| terms.is_empty() || *score > 0)
            .collect();
        if let [term] = terms.as_slice()
            && let Some(exact) = found
                .iter()
                .find(|(_, e)| e.tool.wire_name.to_lowercase() == *term)
                .copied()
        {
            found = vec![exact];
        }
        // Stable, so equal matches keep catalog order and offsets stay valid between pages.
        found.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
        let single = found.len() == 1;
        let offset = args["offset"].as_u64().unwrap_or(0);
        let mut results = Vec::new();
        let mut size = 0;
        let mut next = None;
        for (_, entry) in found
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        {
            let mut row = if legacy {
                json!(entry.tool)
            } else {
                let mut row = direct(&entry.tool);
                row["caller"] = json!(group(&entry.tool));
                row
            };
            if single && !entry.full.is_empty() {
                row["description"] = json!(entry.full.chars().take(4000).collect::<String>());
            }
            size += row.to_string().len();
            if size > 12000 && !results.is_empty() {
                let cursor = offset + results.len() as u64;
                if legacy {
                    next = Some(cursor);
                } else {
                    results.push(json!({"nextOffset":cursor}));
                }
                break;
            }
            results.push(row);
        }
        let mut response = json!({"content":[{"type":"text","text":json!(results).to_string()}]});
        if let Some(offset) = next {
            response["nextOffset"] = json!(offset);
        }
        response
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
        (SEARCH,"Find tool IDs, input schemas and the matching caller by keyword, best match first. Search an exact ID for its full description. Omit filters to browse all enabled routes."),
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
        .any(|d| d.name == name && schema::check(&d.input_schema, &args).is_ok())
}
