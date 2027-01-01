//! Unified 4-slot `ActionCard` grammar (`Headline`, `Target`, `Affects`, `By`)
//! and `latch`-native CLI gate rendering (open `┌`/`└` corner ticks, Swiss 2-column
//! rhythm, solid inverted primary keycap, zero block-shade art, `NO_COLOR` fallback).

use std::collections::BTreeMap;
use std::io::IsTerminal;

use latch_kernel::ToolAnnotations;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Declarative action formatting rule in `presets/*.toml` or route config `[actions]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionTemplate {
    pub headline: String,
    #[serde(default)]
    pub action_verb: Option<String>,
    #[serde(default)]
    pub target_label: Option<String>,
    #[serde(default)]
    pub target_path: Option<String>,
    #[serde(default)]
    pub affects: Option<String>,
    #[serde(default)]
    pub destructive: bool,
}

/// Structured, human-readable 4-slot approval card bound to a canonical `request_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCard {
    /// Plain-English Verb + Object readable in 0.5s (e.g. `Send email?`, `Delete DNS record?`).
    pub headline: String,
    /// Action verb for the primary keycap (`Send`, `Delete`, `Allow`).
    #[serde(default = "default_action_verb")]
    pub action_verb: String,
    /// Ordered Swiss 2-column `(Label, Value)` rows (`Target`, `Affects`, `By`).
    #[serde(default)]
    pub fields: Vec<(String, String)>,
    /// Marks irreversible/destructive mutations (shifts signal color from amber to coral).
    #[serde(default)]
    pub destructive: bool,
    /// Progressive-disclosure detail shown only on `[d]` / `-v` / `--json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_detail: Option<String>,
    /// Complete MCP tool arguments, kept so an operator can read the exact request
    /// before approving. Absent on legacy rows, HTTP cards and calls over
    /// [`MAX_ARGUMENTS_BYTES`] (see `arguments_clipped`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    /// `true` when the arguments were larger than [`MAX_ARGUMENTS_BYTES`] and so
    /// `arguments` was not stored. The `raw_detail` preview is still shown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub arguments_clipped: bool,
}

/// Largest compact-JSON argument payload stored in a gate card (64 KiB).
pub const MAX_ARGUMENTS_BYTES: usize = 64 * 1024;

fn default_action_verb() -> String {
    "Allow".to_owned()
}

/// Inputs for building an HTTP [`ActionCard`].
pub struct HttpActionInput<'a> {
    pub route: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    /// The query exactly as forwarded, which the approval binds (#62).
    pub query: Option<&'a str>,
    /// The user a Hub request acts for, which the approval binds (#119).
    pub acting_for: Option<&'a str>,
    pub body: &'a [u8],
    pub actor: &'a str,
    pub route_actions: Option<&'a BTreeMap<String, ActionTemplate>>,
    pub preset_actions: Option<&'a BTreeMap<String, ActionTemplate>>,
}

/// Inputs for building an MCP tool [`ActionCard`].
pub struct McpActionInput<'a> {
    pub route: &'a str,
    pub tool: &'a str,
    pub title: Option<&'a str>,
    pub annotations: ToolAnnotations,
    pub arguments: &'a Value,
    pub actor: &'a str,
    pub route_actions: Option<&'a BTreeMap<String, ActionTemplate>>,
    pub preset_actions: Option<&'a BTreeMap<String, ActionTemplate>>,
}

impl ActionCard {
    /// Builds a 4-slot [`ActionCard`] for a gated HTTP call using route/preset `[actions]`
    /// templates with a clean human-readable fallback.
    #[must_use]
    pub fn from_http(input: &HttpActionInput<'_>) -> Self {
        let json_body: Value = serde_json::from_slice(input.body).unwrap_or(Value::Null);
        let tmpl = find_http_template(input.route_actions, input.method, input.path)
            .or_else(|| find_http_template(input.preset_actions, input.method, input.path));

        let is_delete = input.method.eq_ignore_ascii_case("DELETE");
        let (headline, action_verb, target_label, target_val, affects, destructive) =
            if let Some(t) = tmpl {
                let target_lbl = t
                    .target_label
                    .clone()
                    .unwrap_or_else(|| "Target".to_owned());
                let target_v = t
                    .target_path
                    .as_deref()
                    .and_then(|p| extract_json_string(&json_body, p))
                    .unwrap_or_else(|| infer_http_target(input.path, &json_body));
                let verb = t
                    .action_verb
                    .clone()
                    .unwrap_or_else(|| infer_verb_from_headline(&t.headline));
                let aff = t
                    .affects
                    .as_deref()
                    .map(|s| interpolate_template(s, &json_body))
                    .unwrap_or_else(|| {
                        default_http_affects(input.method, input.route, t.destructive)
                    });
                (
                    interpolate_template(&t.headline, &json_body),
                    verb,
                    target_lbl,
                    target_v,
                    aff,
                    t.destructive || is_delete,
                )
            } else {
                let resource = humanize_path_resource(input.path);
                let (verb, hl) = match input.method.to_ascii_uppercase().as_str() {
                    "DELETE" => ("Delete".to_owned(), format!("Delete {resource}?")),
                    "POST" => ("Send".to_owned(), format!("Create or run {resource}?")),
                    "PUT" | "PATCH" => ("Update".to_owned(), format!("Update {resource}?")),
                    _ => ("Allow".to_owned(), format!("Access {resource}?")),
                };
                let (target_lbl, target_v) = extract_best_target(&json_body)
                    .unwrap_or_else(|| ("Target".to_owned(), resource));
                let aff = default_http_affects(input.method, input.route, is_delete);
                (hl, verb, target_lbl, target_v, aff, is_delete)
            };

        let by_val = format!("{} via {}", input.actor, input.route);
        let request_line = match input.query {
            Some(q) => format!("{} {}?{}", input.method, input.path, truncate_str(q, 512)),
            None => format!("{} {}", input.method, input.path),
        };
        let raw_preview = if input.body.is_empty() {
            request_line
        } else {
            let body_str = String::from_utf8_lossy(input.body);
            let clipped = truncate_str(&body_str, 512);
            format!("{request_line}\n{clipped}")
        };
        let mut fields = vec![(target_label, target_val)];
        // The approval binds the query, so the person sees it too.
        if let Some(q) = input.query.filter(|q| !q.is_empty()) {
            fields.push(("Query".to_owned(), truncate_str(q, 512)));
        }
        fields.push(("Affects".to_owned(), affects));
        fields.push(("By".to_owned(), by_val));
        if let Some(user) = input.acting_for {
            fields.push(("For".to_owned(), truncate_str(user, 256)));
        }

        Self {
            headline,
            action_verb,
            fields,
            destructive,
            raw_detail: Some(raw_preview),
            arguments: None,
            arguments_clipped: false,
        }
        .escaped()
    }

    /// Builds a 4-slot [`ActionCard`] for a gated MCP tool call, honoring route/preset
    /// `[actions]` templates and MCP `title` / `destructiveHint` annotations.
    #[must_use]
    pub fn from_mcp_tool(input: &McpActionInput<'_>) -> Self {
        let tmpl = input
            .route_actions
            .and_then(|m| m.get(input.tool))
            .or_else(|| input.preset_actions.and_then(|m| m.get(input.tool)));

        let hint_destructive =
            input.annotations.destructive_hint == Some(true) || looks_destructive_name(input.tool);

        let (headline, action_verb, target_label, target_val, affects, destructive) =
            if let Some(t) = tmpl {
                let target_lbl = t
                    .target_label
                    .clone()
                    .unwrap_or_else(|| "Target".to_owned());
                let target_v = t
                    .target_path
                    .as_deref()
                    .and_then(|p| extract_json_string(input.arguments, p))
                    .or_else(|| extract_best_target(input.arguments).map(|(_, v)| v))
                    .unwrap_or_else(|| input.route.to_owned());
                let verb = t
                    .action_verb
                    .clone()
                    .unwrap_or_else(|| infer_verb_from_headline(&t.headline));
                let aff = t
                    .affects
                    .as_deref()
                    .map(|s| interpolate_template(s, input.arguments))
                    .unwrap_or_else(|| {
                        default_mcp_affects(input.route, t.destructive || hint_destructive)
                    });
                (
                    interpolate_template(&t.headline, input.arguments),
                    verb,
                    target_lbl,
                    target_v,
                    aff,
                    t.destructive || hint_destructive,
                )
            } else {
                let base_title = input
                    .title
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_else(|| humanize_identifier(input.tool));
                let hl = if base_title.ends_with('?') {
                    base_title
                } else {
                    format!("{base_title}?")
                };
                let verb = infer_verb_from_headline(&hl);
                let (target_lbl, target_v) = extract_best_target(input.arguments)
                    .unwrap_or_else(|| ("Target".to_owned(), input.route.to_owned()));
                let aff = default_mcp_affects(input.route, hint_destructive);
                (hl, verb, target_lbl, target_v, aff, hint_destructive)
            };

        let by_val = format!("{} via {}", input.actor, input.route);
        let args_pretty = serde_json::to_string_pretty(input.arguments).unwrap_or_default();
        let raw_detail = format!(
            "tool: {}.{}\nargs: {}",
            input.route,
            input.tool,
            truncate_str(&args_pretty, 512)
        );
        let fits =
            serde_json::to_string(input.arguments).is_ok_and(|c| c.len() <= MAX_ARGUMENTS_BYTES);

        Self {
            headline,
            action_verb,
            fields: vec![
                (target_label, target_val),
                ("Affects".to_owned(), affects),
                ("By".to_owned(), by_val),
            ],
            destructive,
            raw_detail: Some(raw_detail),
            arguments: fits.then(|| input.arguments.clone()),
            arguments_clipped: !fits,
        }
        .escaped()
    }

    /// Escapes control and bidi characters in every printed string: card text carries values
    /// the agent chose, which must not move the cursor, recolor, or fake extra card lines.
    fn escaped(mut self) -> Self {
        let lines = |s: &str| {
            s.split('\n')
                .map(escape_controls)
                .collect::<Vec<_>>()
                .join("\n")
        };
        self.headline = escape_controls(&self.headline);
        self.action_verb = escape_controls(&self.action_verb);
        for (k, v) in &mut self.fields {
            (*k, *v) = (escape_controls(k), escape_controls(v));
        }
        self.raw_detail = self.raw_detail.as_deref().map(lines);
        self
    }

    /// Serializes this card for persistence in `gates.display_summary`.
    #[must_use]
    pub fn encode_storage(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| self.headline.clone())
    }

    /// Decodes a `gates.display_summary` column (supports both structured JSON cards
    /// and legacy plain-text summary strings transparently).
    #[must_use]
    pub fn decode_storage(raw: &str) -> Self {
        if raw.trim_start().starts_with('{')
            && let Ok(card) = serde_json::from_str::<Self>(raw)
            && !card.headline.trim().is_empty()
        {
            return card.escaped();
        }
        let trimmed = raw.trim();
        let destructive = looks_destructive_name(trimmed);
        Self {
            headline: if trimmed.is_empty() {
                "Approve action?".to_owned()
            } else {
                trimmed.to_owned()
            },
            action_verb: infer_verb_from_headline(trimmed),
            fields: Vec::new(),
            destructive,
            raw_detail: None,
            arguments: None,
            arguments_clipped: false,
        }
        .escaped()
    }

    /// Renders the `latch`-native interactive gate prompt: open `┌` / `└` corner ticks
    /// with open whitespace between them, Swiss 2-column `Label   Value` alignment, and
    /// a solid inverted primary keycap (100% font-safe and width-independent).
    ///
    /// Automatically degrades to clean plain Swiss 2-column text when `color` is `false`.
    #[must_use]
    pub fn render_gate_prompt(&self, color: bool) -> String {
        let mut out = String::with_capacity(512);

        let label_w = self
            .fields
            .iter()
            .map(|(k, _)| k.len())
            .max()
            .unwrap_or(7)
            .clamp(7, 14);

        if !color {
            out.push_str(&self.headline);
            out.push('\n');
            if !self.fields.is_empty() {
                out.push('\n');
                for (k, v) in &self.fields {
                    out.push_str(&format!("  {k:<label_w$}  {v}\n"));
                }
            }
            out.push('\n');
            out.push_str(&format!(
                "  [y] {} once   [n] Deny   [d] Raw JSON\n",
                self.action_verb
            ));
            return out;
        }

        // ANSI 24-bit Dark-Cockpit tokens matching DESIGN.md
        const RESET: &str = "\x1b[0m";
        const BOLD_WHITE: &str = "\x1b[1;38;2;250;250;250m";
        const DIM_LABEL: &str = "\x1b[38;2;113;113;122m";
        const VALUE_FG: &str = "\x1b[38;2;228;228;231m";
        const AMBER_FG: &str = "\x1b[38;2;251;191;36m";
        const CORAL_FG: &str = "\x1b[38;2;248;113;113m";
        const AMBER_KEYCAP: &str = "\x1b[1;38;2;10;10;10;48;2;251;191;36m";
        const CORAL_KEYCAP: &str = "\x1b[1;38;2;10;10;10;48;2;248;113;113m";

        let (sig_fg, keycap) = if self.destructive {
            (CORAL_FG, CORAL_KEYCAP)
        } else {
            (AMBER_FG, AMBER_KEYCAP)
        };

        // Top open corner tick (font-safe, width-independent, zero vertical bar or block shades)
        out.push_str(&format!("{sig_fg}┌{RESET}\n"));

        // Plain-English headline
        out.push_str(&format!("  {BOLD_WHITE}{}{RESET}\n", self.headline));
        if !self.fields.is_empty() {
            out.push('\n');
            for (k, v) in &self.fields {
                let val_style = if self.destructive && k.eq_ignore_ascii_case("Affects") {
                    CORAL_FG
                } else {
                    VALUE_FG
                };
                out.push_str(&format!(
                    "  {DIM_LABEL}{k:<label_w$}{RESET}  {val_style}{v}{RESET}\n"
                ));
            }
        }

        // Action row: solid inverted primary keycap + quiet secondary options
        out.push('\n');
        out.push_str(&format!(
            "  {keycap} y {RESET} {BOLD_WHITE}{} once{RESET}    {DIM_LABEL}n{RESET} {VALUE_FG}Deny{RESET}    {DIM_LABEL}d{RESET} {DIM_LABEL}Raw JSON{RESET}\n",
            self.action_verb
        ));

        // Bottom open corner tick
        out.push_str(&format!("{sig_fg}└{RESET}\n"));
        out
    }

    /// Renders progressive-disclosure details on `[d]` / `-v`: the canonical digest
    /// and the request itself. MCP calls show their complete stored arguments, the
    /// exact values the upstream receives, rather than the clipped preview.
    #[must_use]
    pub fn render_details(&self, request_digest: &[u8; 32], color: bool) -> String {
        let mut hex = String::with_capacity(64);
        for b in request_digest {
            hex.push_str(&format!("{b:02x}"));
        }
        let mut out = if color {
            format!("\x1b[38;2;113;113;122m  Digest    \x1b[38;2;161;161;170m{hex}\x1b[0m\n")
        } else {
            format!("  Digest    {hex}\n")
        };
        let raw = self.raw_detail.clone().unwrap_or_default();
        // `from_mcp_tool` puts the `tool:` line first; the full arguments replace the preview.
        let text = match &self.arguments {
            Some(args) => format!(
                "{}\nargs: {}",
                raw.lines().next().unwrap_or_default(),
                serde_json::to_string_pretty(args).unwrap_or_default()
            ),
            None if self.arguments_clipped => format!("{raw}\nargs over 64 KiB: preview only"),
            None => raw,
        };
        for line in text.lines().map(escape_controls) {
            if color {
                out.push_str(&format!("\x1b[38;2;113;113;122m  {line}\x1b[0m\n"));
            } else {
                out.push_str(&format!("  {line}\n"));
            }
        }
        out
    }
}

/// Returns `true` if ANSI color output is permitted on stderr (`NO_COLOR` / non-TTY safe).
#[must_use]
pub fn stderr_supports_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("CLICOLOR").ok().as_deref() == Some("0") {
        return false;
    }
    if std::env::var("TERM").ok().as_deref() == Some("dumb") {
        return false;
    }
    std::io::stderr().is_terminal()
}

fn find_http_template<'a>(
    actions: Option<&'a BTreeMap<String, ActionTemplate>>,
    method: &str,
    path: &str,
) -> Option<&'a ActionTemplate> {
    let map = actions?;
    // An escaped spelling gets the same card as the plain path.
    let canonical = latch_kernel::CanonicalPath::parse(path).ok();
    let decoded = canonical.as_ref().map(latch_kernel::CanonicalPath::decoded);
    let path = decoded.as_deref().unwrap_or(path);
    let exact = format!("{} {}", method.to_ascii_uppercase(), path);
    if let Some(t) = map.get(&exact) {
        return Some(t);
    }
    // Prefix wildcard match (e.g. `DELETE /v1/files/*`).
    let method_up = method.to_ascii_uppercase();
    for (pattern, tmpl) in map {
        let Some((pm, pp)) = pattern.split_once(' ') else {
            continue;
        };
        if !pm.eq_ignore_ascii_case(&method_up) {
            continue;
        }
        if let Some(prefix) = pp.strip_suffix('*')
            && path.starts_with(prefix)
        {
            return Some(tmpl);
        }
    }
    None
}

fn extract_json_string(val: &Value, dot_path: &str) -> Option<String> {
    let mut cur = val;
    for seg in dot_path.split('.') {
        if seg.is_empty() {
            continue;
        }
        cur = cur.get(seg)?;
    }
    match cur {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(arr) => {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .take(3)
                .collect();
            if items.is_empty() {
                None
            } else {
                Some(items.join(", "))
            }
        }
        _ => None,
    }
}

fn interpolate_template(template: &str, json: &Value) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push('{');
            rest = after;
            break;
        };
        let key = &after[..close];
        if let Some(val) = extract_json_string(json, key) {
            out.push_str(&val);
        } else {
            out.push_str(key);
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

fn extract_best_target(json: &Value) -> Option<(String, String)> {
    const CANDIDATES: &[(&str, &str)] = &[
        ("to", "To"),
        ("recipient", "To"),
        ("email", "To"),
        ("domain", "Domain"),
        ("hostname", "Domain"),
        ("repo", "Repo"),
        ("repository", "Repo"),
        ("model", "Model"),
        ("channel", "Channel"),
        ("name", "Target"),
        ("id", "Target"),
        ("path", "Path"),
        ("url", "Target"),
    ];
    for &(key, label) in CANDIDATES {
        if let Some(val) = extract_json_string(json, key) {
            return Some((label.to_owned(), truncate_str(&val, 72)));
        }
    }
    None
}

fn infer_http_target(path: &str, json: &Value) -> String {
    extract_best_target(json)
        .map(|(_, v)| v)
        .unwrap_or_else(|| humanize_path_resource(path))
}

fn humanize_path_resource(path: &str) -> String {
    let segs: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && !matches!(*s, "v1" | "v2" | "v1beta" | "api"))
        .collect();
    if segs.is_empty() {
        return "resource".to_owned();
    }
    segs.join(" / ").replace(['_', '-'], " ")
}

fn humanize_identifier(raw: &str) -> String {
    let words: Vec<String> = raw
        .split(['_', '-', '.'])
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect();
    if words.is_empty() {
        return "Run action".to_owned();
    }
    let mut joined = words.join(" ");
    if let Some(first) = joined.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    joined
}

fn infer_verb_from_headline(headline: &str) -> String {
    let first = headline
        .split_whitespace()
        .next()
        .unwrap_or("Allow")
        .trim_end_matches('?');
    if first.is_empty() {
        "Allow".to_owned()
    } else {
        first.to_owned()
    }
}

fn looks_destructive_name(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("delete")
        || low.contains("remove")
        || low.contains("drop")
        || low.contains("destroy")
        || low.contains("revoke")
        || low.contains("charge")
        || low.contains("purchase")
        || low.contains("send")
}

fn default_http_affects(method: &str, route: &str, destructive: bool) -> String {
    if destructive || method.eq_ignore_ascii_case("DELETE") {
        format!("Irreversible change on {route}")
    } else {
        format!("Modifies state on {route}")
    }
}

fn default_mcp_affects(route: &str, destructive: bool) -> String {
    if destructive {
        format!("Cannot be undone on {route}")
    } else {
        format!("Calls external tool on {route}")
    }
}

/// Escapes C0/C1 control characters, bidi overrides and bidi marks as `\u{..}` / `\n` text.
pub(crate) fn escape_controls(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_action_card_uses_preset_template_and_roundtrips_storage() {
        let mut actions = BTreeMap::new();
        actions.insert(
            "DELETE /v1/dns/*".to_owned(),
            ActionTemplate {
                headline: "Delete DNS record?".to_owned(),
                action_verb: Some("Delete".to_owned()),
                target_label: Some("Domain".to_owned()),
                target_path: Some("domain".to_owned()),
                affects: Some("Removes live DNS routing".to_owned()),
                destructive: true,
            },
        );

        let card = ActionCard::from_http(&HttpActionInput {
            route: "porkbun",
            method: "DELETE",
            path: "/v1/%64ns/rec-42",
            query: None,
            acting_for: None,
            body: br#"{"domain":"example.com"}"#,
            actor: "codex",
            route_actions: None,
            preset_actions: Some(&actions),
        });

        assert_eq!(card.headline, "Delete DNS record?");
        assert_eq!(card.action_verb, "Delete");
        assert!(card.destructive);
        assert_eq!(
            card.fields[0],
            ("Domain".to_owned(), "example.com".to_owned())
        );
        assert_eq!(
            card.fields[1],
            ("Affects".to_owned(), "Removes live DNS routing".to_owned())
        );
        assert_eq!(
            card.fields[2],
            ("By".to_owned(), "codex via porkbun".to_owned())
        );

        let encoded = card.encode_storage();
        let decoded = ActionCard::decode_storage(&encoded);
        assert_eq!(decoded, card);

        // Plain-text NO_COLOR render contains zero ANSI escapes and zero middots.
        let plain = card.render_gate_prompt(false);
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('·'));
        assert!(plain.contains("Delete DNS record?"));
        assert!(plain.contains("Delete once"));

        // Color render uses latch open corner ticks (no generic `┃`, no block-shade `░▒▓█`).
        let colored = card.render_gate_prompt(true);
        assert!(colored.contains('┌'));
        assert!(colored.contains('└'));
        assert!(!colored.contains('┃'));
        assert!(!colored.contains('░'));
        assert!(!colored.contains('·'));
    }

    #[test]
    fn mcp_gate_card_keeps_full_arguments_past_the_preview() {
        let ids: Vec<String> = (0..55)
            .map(|i| format!("thread-{i:04}-{}", "x".repeat(30)))
            .collect();
        let args = serde_json::json!({"threadIds": ids, "addLabelIds": ["STARRED"]});
        let card = ActionCard::from_mcp_tool(&McpActionInput {
            route: "gmail",
            tool: "modify_threads",
            title: None,
            annotations: ToolAnnotations::default(),
            arguments: &args,
            actor: "codex",
            route_actions: None,
            preset_actions: None,
        });
        // The human preview is still clipped, but the stored arguments are complete.
        assert!(card.raw_detail.as_deref().unwrap().len() < 700);
        let decoded = ActionCard::decode_storage(&card.encode_storage());
        assert_eq!(decoded.arguments.as_ref(), Some(&args));
        assert!(!decoded.arguments_clipped);
        // The JSON gate listing serializes the card, so the field is real JSON there.
        let listed = serde_json::to_value(&decoded).unwrap();
        assert_eq!(listed["arguments"], args);

        // Over the cap nothing is stored, and the card says so.
        let big = serde_json::json!({"blob": "y".repeat(MAX_ARGUMENTS_BYTES)});
        let clipped = ActionCard::from_mcp_tool(&McpActionInput {
            route: "gmail",
            tool: "modify_threads",
            title: None,
            annotations: ToolAnnotations::default(),
            arguments: &big,
            actor: "codex",
            route_actions: None,
            preset_actions: None,
        });
        let listed =
            serde_json::to_value(ActionCard::decode_storage(&clipped.encode_storage())).unwrap();
        assert!(listed.get("arguments").is_none());
        assert_eq!(listed["arguments_clipped"], true);
    }

    #[test]
    fn mcp_action_card_honors_title_and_destructive_hint_and_legacy_fallback() {
        let card = ActionCard::from_mcp_tool(&McpActionInput {
            route: "executor-google",
            tool: "gmail_send",
            title: Some("Send email"),
            annotations: ToolAnnotations {
                read_only_hint: Some(false),
                destructive_hint: Some(true),
            },
            arguments: &serde_json::json!({"to": "alice@example.com", "subject": "Hello"}),
            actor: "codex",
            route_actions: None,
            preset_actions: None,
        });
        assert_eq!(card.headline, "Send email?");
        assert!(card.destructive);
        assert_eq!(
            card.fields[0],
            ("To".to_owned(), "alice@example.com".to_owned())
        );
        assert_eq!(
            card.fields[2],
            ("By".to_owned(), "codex via executor-google".to_owned())
        );

        // Backward-compatible decoding of legacy plain-text DB summaries.
        let legacy = ActionCard::decode_storage("Send email to alice?");
        assert_eq!(legacy.headline, "Send email to alice?");
        assert!(legacy.destructive);
    }
}
