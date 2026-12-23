//! One session view drives discovery, compact search and dispatch.
use super::schema;
use super::surface::{Expand, Surface, VirtualTool};
use crate::pipe::mcp::NamespacedTool;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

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
    name_words: Vec<String>,
    text_words: Vec<String>,
    /// Set for a virtual tool.
    expand: Option<Expand>,
}

impl Entry {
    fn new(mut tool: NamespacedTool) -> Result<Self, (String, &'static str)> {
        // Taken before the schema is tightened, so a later release can tighten differently
        // and still agree with a daemon on an older one.
        let selection = fingerprint(&tool.input_schema, &tool.annotations);
        let full = tool.description.clone().unwrap_or_default();
        match normalize(&mut tool) {
            Ok(()) => Ok(Self {
                selection,
                name_words: stems(&tool.wire_name),
                text_words: stems(&full),
                full,
                tool,
                expand: None,
            }),
            Err(why) => Err((tool.wire_name, why)),
        }
    }

    /// A virtual tool over its route's `tools`. Its selection is the upstream tool's: what it
    /// fixes stays the same for a session, so only a change upstream can change it.
    fn over(v: &VirtualTool, tools: &[NamespacedTool]) -> Result<Self, (String, &'static str)> {
        let hidden = |why| (format!("{}__{}", v.route, v.name), why);
        let target = tools
            .iter()
            .find(|t| t.route == v.route && t.tool == v.tool)
            .ok_or_else(|| hidden("its route does not offer the tool it calls"))?;
        let (shown, expand) = v.over(target, group(target) == DESTROY).map_err(hidden)?;
        Ok(Self {
            selection: fingerprint(&target.input_schema, &target.annotations),
            expand: Some(expand),
            ..Self::new(shown)?
        })
    }

    fn seen(&self) -> (String, String) {
        (self.tool.wire_name.clone(), self.selection.clone())
    }

    /// 3 for a word in the name, 1 for one in the description, else 0.
    fn fit(&self, term: &str) -> u8 {
        let has = |words: &[String]| words.iter().any(|word| word == term);
        if has(&self.name_words) {
            3
        } else {
            u8::from(has(&self.text_words))
        }
    }
}

/// Lowercase words, split at punctuation and at camelCase.
fn words(text: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut lower = false;
    for c in text.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && lower) {
            words.push(String::new());
        }
        if c.is_alphanumeric() {
            words
                .last_mut()
                .unwrap_or(&mut String::new())
                .extend(c.to_lowercase());
        }
        lower = c.is_lowercase();
    }
    words.retain(|word| !word.is_empty());
    words
}

/// One form for singular and plural, so `job` finds `jobs` and `query` finds `queries`.
fn stem(word: &str) -> String {
    if word.len() <= 3 || word.ends_with("ss") {
        return word.to_owned();
    }
    let word = word.strip_suffix('s').unwrap_or(word);
    let word = word.strip_suffix('e').unwrap_or(word);
    word.strip_suffix('y')
        .map_or_else(|| word.to_owned(), |start| format!("{start}i"))
}

fn stems(text: &str) -> Vec<String> {
    words(text).iter().map(|word| stem(word)).collect()
}

/// Words that say nothing about which tool is meant.
const FILLER: [&str; 26] = [
    "a", "an", "and", "all", "are", "at", "by", "for", "from", "how", "i", "in", "into", "is",
    "it", "me", "my", "of", "on", "or", "that", "the", "this", "to", "what", "with",
];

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

/// Marks a tool whose upstream gives no destructive hint.
const DESTRUCTIVE: [&str; 9] = [
    "delete",
    "remove",
    "drop",
    "destroy",
    "purge",
    "erase",
    "wipe",
    "truncate",
    "overwrite",
];

fn group(t: &NamespacedTool) -> &'static str {
    let a = t.annotations.clone().unwrap_or_default();
    let name = words(&t.tool);
    let reads = matches!(
        name.first().map(String::as_str),
        Some("get" | "list" | "read" | "search" | "find" | "describe")
    );
    if a.destructive_hint == Some(true)
        || (a.destructive_hint.is_none()
            && a.read_only_hint != Some(true)
            && !reads
            && name.iter().any(|word| DESTRUCTIVE.contains(&word.as_str())))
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
pub(crate) fn fingerprint(
    schema: &Value,
    annotations: &Option<crate::pipe::mcp::protocol::McpToolAnnotationsWire>,
) -> String {
    blake3::hash(json!([stable(schema), annotations]).to_string().as_bytes())
        .to_hex()
        .to_string()
}

impl crate::pipe::mcp::protocol::McpToolDef {
    /// Whether a call checked against `other` stands for this definition too.
    pub(crate) fn defines_as(&self, other: &Self) -> bool {
        matches_selection(self, &fingerprint(&other.input_schema, &other.annotations))
    }
}

pub(crate) fn matches_selection(
    def: &crate::pipe::mcp::protocol::McpToolDef,
    expected: &str,
) -> bool {
    fingerprint(&def.input_schema, &def.annotations) == expected
}

/// The definition of each tool the client last received, as a fingerprint by tool ID. For a
/// tool listed directly it also holds the ID behind the listed name.
pub type Seen = BTreeMap<String, String>;

pub enum Dispatch {
    /// A result, and the definitions the client has once it is delivered.
    Search(Value, Seen),
    /// The upstream tool's ID and arguments, the definition it was chosen from, and the name of
    /// the virtual tool it was called as, if it was.
    Call(String, Value, String, Option<String>),
}

#[derive(Default)]
pub struct Catalog {
    tools: Vec<Entry>,
    pub listed: Vec<Value>,
    /// Tools left out because they cannot be called safely, and why. For the operator only.
    pub hidden: Vec<(String, &'static str)>,
    /// Routes that could not list their tools this time. Tools they listed before stay.
    pub unavailable: Vec<String>,
    /// What the upstreams sent, to carry a route over while it is unavailable.
    source: Vec<NamespacedTool>,
    /// Counts the catalogs with other tools or another order before this one.
    generation: u64,
    pub compact: bool,
}
/// How a catalog lists its tools.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Directly while they are few and small, compact past that.
    Fit,
    Compact,
    /// Directly however many there are, for a client that already has them listed so.
    Direct,
}

impl From<bool> for Layout {
    fn from(compact: bool) -> Self {
        if compact { Self::Compact } else { Self::Fit }
    }
}

impl Catalog {
    #[cfg(test)]
    pub fn new(tools: Vec<NamespacedTool>, compact: bool, read_only: bool) -> Self {
        let surface = Surface {
            read_only,
            ..Surface::default()
        };
        Self::renew(None, tools, Vec::new(), compact, &surface)
    }

    /// A view over fresh listings that remembers what `old` already showed.
    pub fn renew(
        old: Option<&Self>,
        mut tools: Vec<NamespacedTool>,
        unavailable: Vec<String>,
        layout: impl Into<Layout>,
        surface: &Surface,
    ) -> Self {
        if let Some(old) = old {
            tools.extend(
                old.source
                    .iter()
                    .filter(|t| unavailable.contains(&t.route))
                    .cloned(),
            );
        }
        let source = tools.clone();
        let mut fresh = Self::build(tools, unavailable, layout.into(), surface);
        fresh.source = source;
        if let Some(old) = old {
            let same = old.tools.len() == fresh.tools.len()
                && old.tools.iter().zip(&fresh.tools).all(|(a, b)| {
                    a.tool.wire_name == b.tool.wire_name
                        && a.selection == b.selection
                        && a.full == b.full
                });
            fresh.generation = old.generation + u64::from(!same);
        }
        fresh
    }

    /// The definitions a client has after reading [`Self::listed`].
    pub fn listing(&self) -> Seen {
        let direct = self.tools.iter().filter(|_| !self.compact);
        direct
            .flat_map(|e| [e.seen(), (alias(&e.tool), e.tool.wire_name.clone())])
            .collect()
    }

    fn build(
        mut tools: Vec<NamespacedTool>,
        unavailable: Vec<String>,
        layout: Layout,
        surface: &Surface,
    ) -> Self {
        let mut seen = BTreeSet::new();
        let duplicates: BTreeSet<_> = tools
            .iter()
            .filter_map(|t| (!seen.insert(&t.wire_name)).then_some(t.wire_name.clone()))
            .collect();
        tools.retain(|t| !duplicates.contains(&t.wire_name));
        let mut hidden: Vec<_> = duplicates
            .into_iter()
            .map(|name| (name, "its upstream lists it twice"))
            .collect();
        // A route that did not answer is reported as such.
        let virtual_tools = surface.virtual_tools.iter();
        let virtual_tools = virtual_tools
            .filter(|v| !unavailable.contains(&v.route) || tools.iter().any(|t| t.route == v.route))
            .map(|v| Entry::over(v, &tools))
            .filter(|e| !surface.read_only || e.as_ref().is_ok_and(|e| group(&e.tool) == READ))
            .collect::<Vec<_>>();
        tools.retain(|t| surface.plain(t, group(t) == READ));
        let mut entries = Vec::with_capacity(tools.len());
        for entry in tools.into_iter().map(Entry::new).chain(virtual_tools) {
            match entry {
                Ok(entry) => entries.push(entry),
                Err(left_out) => hidden.push(left_out),
            }
        }
        let tools = entries;

        // With nothing to list yet, search is how a model finds a route that is still starting.
        let waiting = tools.is_empty() && !unavailable.is_empty();
        let as_shown = layout == Layout::Direct;
        if as_shown || (layout == Layout::Fit && !waiting && tools.len() < 25) {
            let listed: Vec<Value> = tools
                .iter()
                .map(|e| {
                    let mut d = direct(&e.tool);
                    d["name"] = json!(alias(&e.tool));
                    d
                })
                .collect();
            let names: BTreeSet<_> = tools.iter().map(|e| alias(&e.tool)).collect();
            if names.len() == tools.len()
                && names.iter().all(|n| n.len() <= 64 && !n.contains("__"))
                && (as_shown || json!(listed).to_string().len() < 5500)
            {
                return Self {
                    tools,
                    listed,
                    hidden,
                    unavailable,
                    compact: false,
                    ..Self::default()
                };
            }
        }
        let listed = crate::pipe::mcp::McpRouter::compact_tool_schemas()
            .into_iter()
            .filter_map(|mut d| {
                let kind = d.name.as_str();
                let mut callable = tools.iter().map(|e| &e.tool).filter(|t| group(t) == kind);
                let usable = if kind == SEARCH {
                    !tools.is_empty() || !unavailable.is_empty()
                } else {
                    callable.clone().next().is_some()
                };
                if !usable {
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
            unavailable,
            compact: true,
            ..Self::default()
        }
    }
    pub fn instructions(&self) -> String {
        if self.listed.is_empty() {
            return "No tools available in this session.".into();
        }
        if self.compact {
            format!(
                "Use search_tools first, then pass the returned ID and arguments to its caller. Never include credentials. Routes: {}.",
                self.routes().join(", ")
            )
        } else {
            "Call a listed tool by its exact ID. Never include credentials.".into()
        }
    }
    fn routes(&self) -> Vec<&str> {
        let mut routes: Vec<_> = self
            .tools
            .iter()
            .map(|e| &e.tool.route)
            .chain(&self.unavailable)
            .map(String::as_str)
            .collect();
        routes.sort_unstable();
        routes.dedup();
        routes
    }

    /// Turns a client's call into a search result or one upstream call. The error tells the
    /// caller what to fix; nothing has reached an upstream yet.
    /// `seen` is what the client had received when the call arrived.
    pub fn resolve(
        &self,
        name: &str,
        args: Value,
        legacy: bool,
        seen: &Seen,
    ) -> Result<Dispatch, String> {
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
                .ok_or_else(
                    || match self.tools.iter().find(|e| e.tool.wire_name == name) {
                        Some(e) => format!("Call {name} through {}.", group(&e.tool)),
                        None => UNKNOWN.into(),
                    },
                )?;
            check_wrapper_args(key, &def["inputSchema"], &args)?;
            if key == SEARCH {
                let (result, shown) = self.search(&args, name == "search")?;
                return Ok(Dispatch::Search(result, shown));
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
            // The same short name can come to mean another route's tool.
            if name != found.tool.wire_name
                && seen
                    .get(name)
                    .is_some_and(|known| *known != found.tool.wire_name)
            {
                return Err(CHANGED.into());
            }
            (found.tool.wire_name.clone(), args)
        };
        let entry = self
            .tools
            .iter()
            .find(|e| e.tool.wire_name == id)
            .ok_or("Unknown tool ID. Use a name returned by search_tools.")?;
        if seen.get(&id).is_some_and(|known| *known != entry.selection) {
            return Err(CHANGED.into());
        }
        let caller = group(&entry.tool);
        if self.compact && name != caller && !(legacy && name == "call") {
            return Err(format!("Call this tool with {caller}."));
        }
        if let Some(expand) = &entry.expand {
            expand.refuse_fixed(&inner)?;
        }
        schema::check(&entry.tool.input_schema, &inner)?;
        let selection = entry.selection.clone();
        Ok(match &entry.expand {
            Some(expand) => {
                let args = expand.arguments(inner)?;
                let name = entry.tool.tool.clone();
                Dispatch::Call(expand.target.clone(), args, selection, Some(name))
            }
            None => Dispatch::Call(id, inner, selection, None),
        })
    }

    fn search(&self, args: &Value, legacy: bool) -> Result<(Value, Seen), String> {
        let query = args["query"].as_str().unwrap_or_default().trim();
        let cursor = cursor(args);
        let offset = cursor % PAGES;
        if cursor > 0 && cursor / PAGES != self.generation {
            return Err("The tools changed since that page. Search again without offset.".into());
        }
        let mut found: Vec<&Entry> = self
            .tools
            .iter()
            .filter(|e| args["route"].as_str().is_none_or(|r| r == e.tool.route))
            .collect();
        let exact = |same: &dyn Fn(&str) -> bool| -> Vec<&Entry> {
            let named = found.iter().filter(|e| same(&e.tool.wire_name));
            named.copied().collect()
        };
        let mut named = exact(&|name| name == query);
        if named.is_empty() {
            named = exact(&|name| name.to_lowercase() == query.to_lowercase());
        }
        if !named.is_empty() {
            found = named;
        } else if !query.is_empty() {
            found = rank(found, query);
        }
        let single = found.len() == 1;
        let mut results = Vec::new();
        if !legacy && found.is_empty() {
            results.push(json!({"note":"No tool matched. Try another word, or browse one route.","routes":some(&self.routes())}));
        }
        if !legacy && offset == 0 && !self.unavailable.is_empty() {
            results.push(json!({"note":"These routes did not answer, so tools may be missing. Search again later.","unavailable":some(&self.unavailable)}));
        }
        let notes = results.len();
        let mut shown = Seen::new();
        let (mut rows, mut schemas) = (0, 0);
        let mut next = None;
        for (at, entry) in found
            .iter()
            .enumerate()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        {
            let tool = &entry.tool;
            let mut row = if legacy {
                json!(tool)
            } else {
                json!({"name":tool.wire_name,"caller":group(tool)})
            };
            row["description"] = json!(tool.description);
            rows += encoded(&row);
            if rows > PAGE_BYTES && results.len() > notes {
                let cursor = self.generation * PAGES + offset + (results.len() - notes) as u64;
                if legacy {
                    next = Some(cursor);
                } else {
                    results.push(json!({"nextOffset":cursor}));
                }
                break;
            }
            // A large schema should not push other matches off the page.
            if !legacy && !query.is_empty() && at < WITH_SCHEMA {
                let size = encoded(&tool.input_schema);
                if single || schemas + size <= SCHEMA_BYTES {
                    schemas += size;
                    row["inputSchema"] = tool.input_schema.clone();
                }
            }
            if single && !entry.full.is_empty() {
                let first = |n| json!(entry.full.chars().take(n).collect::<String>());
                let mut room = 4000;
                row["description"] = first(room);
                while encoded(&row) > SINGLE_BYTES && room > 0 {
                    room /= 2;
                    row["description"] = first(room);
                }
            }
            if legacy || row.get("inputSchema").is_some() {
                shown.extend([entry.seen()]);
            }
            results.push(row);
        }
        let mut response = json!({"content":[{"type":"text","text":json!(results).to_string()}]});
        if let Some(offset) = next {
            response["nextOffset"] = json!(offset);
        }
        Ok((response, shown))
    }
}

/// The first names, and how many more there are, so a note stays small.
fn some<T: AsRef<str>>(names: &[T]) -> Vec<String> {
    let mut some: Vec<_> = names
        .iter()
        .take(20)
        .map(|n| n.as_ref().to_owned())
        .collect();
    if names.len() > some.len() {
        some.push(format!("and {} more", names.len() - some.len()));
    }
    some
}

/// Size inside a result, where JSON is text and so encoded twice.
fn encoded(value: &Value) -> usize {
    json!(value.to_string()).to_string().len()
}

/// Together under the reply limit, so a page is never cut.
const PAGE_BYTES: usize = 14_000;
const SCHEMA_BYTES: usize = 12_000;
/// One tool by itself. Its schema is at most 20,000 of these.
const SINGLE_BYTES: usize = 28_000;

/// An offset counts rows below this and catalog generations above it, so a page never
/// continues in another catalog.
const PAGES: u64 = 1_000_000;

/// Search results that carry their input schema. The rest are for browsing.
const WITH_SCHEMA: usize = 5;

/// Best match first, without entries that fit far worse than the best one.
fn rank<'a>(entries: Vec<&'a Entry>, query: &str) -> Vec<&'a Entry> {
    let mut terms = words(query);
    if terms.iter().any(|t| !FILLER.contains(&t.as_str())) {
        terms.retain(|t| !FILLER.contains(&t.as_str()));
    }
    let mut scored: Vec<(f64, &Entry)> = entries.iter().map(|e| (0.0, *e)).collect();
    for term in &terms {
        let term = stem(term);
        let fits: Vec<u8> = entries.iter().map(|e| e.fit(&term)).collect();
        let hits = fits.iter().filter(|fit| **fit > 0).count();
        // A word few tools share says more about which one is meant.
        #[allow(clippy::cast_precision_loss)]
        let weight = (1.0 + entries.len() as f64 / hits.max(1) as f64).ln();
        for ((score, _), fit) in scored.iter_mut().zip(fits) {
            *score += weight * f64::from(fit);
        }
    }
    // Stable, so equal matches keep catalog order and offsets hold between pages.
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    let best = scored.first().map_or(0.0, |(score, _)| *score);
    if best > 0.0 {
        return scored
            .into_iter()
            .take_while(|(score, _)| *score >= best * 0.4)
            .map(|(_, e)| e)
            .collect();
    }
    // Part of a word, such as `scrap` for `webscraper`.
    let query = &query.to_lowercase();
    entries
        .into_iter()
        .filter(|e| {
            e.tool.wire_name.to_lowercase().contains(query) || e.full.to_lowercase().contains(query)
        })
        .collect()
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
        (SEARCH,"Find tools by keyword, best match first. Top matches include their input schema and the caller to use. Search an exact name for its full description and schema. Omit query to browse, or set route to one service."),
        (READ,"Fetch data with a read-only tool found by search_tools."),
        (WRITE,"Run a tool that may change data. Use the caller returned by search_tools."),
        (DESTROY,"Run a destructive action found by search_tools. Check the target before proceeding.")
    ].into_iter().map(|(kind,desc)|McpToolDef{
        name:kind.into(),description:Some(desc.into()),input_schema:if kind==SEARCH{search.clone()}else{call.clone()},
        annotations:Some(McpToolAnnotationsWire{read_only_hint:Some(kind==READ||kind==SEARCH),destructive_hint:Some(kind==DESTROY),open_world_hint:Some(kind!=SEARCH)})
    }).collect()
}

fn check_wrapper_args(name: &str, schema: &Value, args: &Value) -> Result<(), String> {
    schema::check(schema, args).map_err(|why| {
        if name != SEARCH && why.ends_with(schema::UNDECLARED) {
            format!("{why}. Put the tool's own fields inside \"arguments\"")
        } else {
            why
        }
    })
}

/// Refuses a malformed compact call before any server is started for it.
pub fn check_wrapper(params: &Value, no_eval: bool) -> Result<(), String> {
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let name = match params["name"].as_str() {
        Some("eval") if !no_eval => {
            return if args["script"].is_string() && args.as_object().is_some_and(|o| o.len() == 1) {
                Ok(())
            } else {
                Err("eval takes one string, script.".into())
            };
        }
        Some("search") => SEARCH,
        Some("call") => READ,
        Some(name) => name,
        None => return Err("Missing tool name.".into()),
    };
    match compact_definitions().iter().find(|d| d.name == name) {
        Some(def) => check_wrapper_args(name, &def.input_schema, &args),
        // A tool's own ID gets a better answer once the catalog is known.
        None if name.contains("__") => Ok(()),
        None => Err("Unknown tool. Check the listed name and caller.".into()),
    }
}

/// Whether a call starts a search, so a stale catalog should be replaced first. Later pages
/// keep the view their offset counts from.
pub fn starts_search(params: &Value) -> bool {
    matches!(params["name"].as_str(), Some(SEARCH | "search")) && cursor(&params["arguments"]) == 0
}

/// Where a search continues. A whole number may arrive as `45.0`.
fn cursor(args: &Value) -> u64 {
    let offset = &args["offset"];
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    offset
        .as_u64()
        .or_else(|| offset.as_f64().map(|n| n as u64))
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
