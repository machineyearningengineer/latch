//! Argument rules: what one argument of a matching call may be.
//!
//! The kernel reads the argument from the frame itself (an MCP call's payload,
//! an HTTP request's query), so what is checked is what is sent. A rule only
//! refuses: it never rewrites a call and never makes one more permitted.
//!
//! Anything two programs could read differently is refused: a repeated name, a
//! name that differs only in case, `;` or `+` in a query, a query name that some
//! server reads as another, a payload that is not JSON. HTTP bodies are not read.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

use crate::hop::RequestFrame;
use crate::policy::{RequestTarget, RuleMatcher};
use crate::request::decode;

/// A value an argument may be fixed to. In a query, where every value is text,
/// the integer 5 is `5` and the boolean true is `true`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgumentValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
}

impl ArgumentValue {
    fn is_query_text(&self, text: &str) -> bool {
        match self {
            Self::Text(want) => want == text,
            Self::Integer(want) => want.to_string() == text,
            Self::Boolean(want) => (if *want { "true" } else { "false" }) == text,
        }
    }
}

/// Why an [`ArgumentPattern`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ArgumentPatternError {
    #[error("pattern is empty")]
    Empty,
    #[error("pattern has more than two '*' in a row")]
    Stars,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Literal(char),
    /// `*`: within one name.
    Name,
    /// `**`: anything.
    Any,
}

impl Token {
    const fn takes(self, c: char) -> bool {
        match self {
            Self::Literal(_) => false,
            Self::Name => {
                !matches!(c, '/' | '\\' | '?' | '#' | '@' | ':' | '%') && !c.is_whitespace()
            }
            Self::Any => true,
        }
    }
}

/// A pattern for the whole of a text argument.
///
/// `**` matches any text. `*` matches any text without whitespace or
/// `/ \ ? # @ : %`, so `https://*.example.com/**` stays on `example.com`.
/// Everything else matches itself. A value with a control character, a `.` or
/// `..` path segment, or an encoded `.`, `/` or `\` never matches: a reader
/// could resolve it to something the pattern does not cover.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArgumentPattern(String);

impl ArgumentPattern {
    pub fn parse(raw: &str) -> Result<Self, ArgumentPatternError> {
        if raw.is_empty() {
            return Err(ArgumentPatternError::Empty);
        }
        if raw.contains("***") {
            return Err(ArgumentPatternError::Stars);
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn tokens(&self) -> Vec<Token> {
        let mut out = Vec::new();
        let mut chars = self.0.chars().peekable();
        while let Some(c) = chars.next() {
            out.push(if c != '*' {
                Token::Literal(c)
            } else if chars.next_if_eq(&'*').is_some() {
                Token::Any
            } else {
                Token::Name
            });
        }
        out
    }

    #[must_use]
    pub fn matches(&self, value: &str) -> bool {
        if value.chars().any(char::is_control) || escapes_its_path(value) {
            return false;
        }
        let tokens = self.tokens();
        // `live[i]`: the text so far can be matched by the first `i` tokens.
        let mut live = vec![false; tokens.len() + 1];
        if let Some(start) = live.first_mut() {
            *start = true;
        }
        skip_wildcards(&tokens, &mut live);
        for c in value.chars() {
            let mut next = vec![false; live.len()];
            for (i, token) in tokens.iter().enumerate() {
                if !live.get(i).copied().unwrap_or(false) {
                    continue;
                }
                let to = match token {
                    Token::Literal(want) if *want == c => i + 1,
                    wild if wild.takes(c) => i,
                    _ => continue,
                };
                if let Some(slot) = next.get_mut(to) {
                    *slot = true;
                }
            }
            skip_wildcards(&tokens, &mut next);
            live = next;
        }
        live.last().copied().unwrap_or(false)
    }
}

/// A wildcard may match nothing.
fn skip_wildcards(tokens: &[Token], live: &mut [bool]) {
    for (i, token) in tokens.iter().enumerate() {
        if !matches!(token, Token::Literal(_))
            && live.get(i).copied().unwrap_or(false)
            && let Some(slot) = live.get_mut(i + 1)
        {
            *slot = true;
        }
    }
}

fn escapes_its_path(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["%2e", "%2f", "%5c"].iter().any(|e| lower.contains(e))
        || value
            .split(['/', '\\', '?', '#'])
            .any(|segment| matches!(segment, "." | ".."))
}

/// What the argument must be.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgumentCheck {
    /// One of these values exactly. One value fixes the argument.
    OneOf(BTreeSet<ArgumentValue>),
    /// Text matching at least one of these patterns.
    Matches(BTreeSet<ArgumentPattern>),
}

impl ArgumentCheck {
    fn allows_json(&self, value: &Json) -> bool {
        match (self, value) {
            (Self::OneOf(allowed), Json::Scalar(v)) => allowed.contains(v),
            (Self::Matches(patterns), Json::Scalar(ArgumentValue::Text(text))) => {
                patterns.iter().any(|p| p.matches(text))
            }
            _ => false,
        }
    }

    fn allows_query(&self, text: &str) -> bool {
        match self {
            Self::OneOf(allowed) => allowed.iter().any(|v| v.is_query_text(text)),
            Self::Matches(patterns) => patterns.iter().any(|p| p.matches(text)),
        }
    }
}

/// One rule on one argument of the calls `matcher` selects.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArgumentRule {
    /// Named in the refusal.
    pub name: String,
    pub matcher: RuleMatcher,
    /// The argument's name, or the names leading to a nested one. A query has
    /// no nesting, so there a longer path is refused.
    pub argument: Vec<String>,
    pub check: ArgumentCheck,
    /// Lets the call leave the argument out. Otherwise that is refused, since
    /// the server's default may be a value the rule forbids.
    pub optional: bool,
}

/// The rule that refused a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentViolation {
    pub rule: String,
    /// The argument's path, joined with dots. Never its value.
    pub argument: String,
}

/// An argument, as far as every reader would agree on it.
enum Found<T> {
    Missing,
    Unclear,
    Value(T),
}

impl ArgumentRule {
    /// Whether the call may go ahead as far as this rule is concerned.
    #[must_use]
    pub fn permits(&self, frame: &RequestFrame<'_>) -> bool {
        if !self.matcher.matches(&frame.target) {
            return true;
        }
        match &frame.target {
            RequestTarget::Http { .. } => match find_in_query(frame.query, &self.argument) {
                Found::Missing => self.optional,
                Found::Unclear => false,
                Found::Value(text) => self.check.allows_query(&text),
            },
            RequestTarget::McpTool { .. } => {
                let Ok(root) = serde_json::from_slice::<Json>(frame.canonical_payload) else {
                    return false;
                };
                match find_in_json(&root, &self.argument) {
                    Found::Missing => self.optional,
                    Found::Unclear => false,
                    Found::Value(value) => self.check.allows_json(value),
                }
            }
        }
    }

    pub(crate) fn violation(&self) -> ArgumentViolation {
        ArgumentViolation {
            rule: self.name.clone(),
            argument: self.argument.join("."),
        }
    }
}

fn find_in_json<'j>(root: &'j Json, path: &[String]) -> Found<&'j Json> {
    if path.is_empty() {
        return Found::Unclear;
    }
    let mut at = root;
    for name in path {
        let Json::Object(fields) = at else {
            return Found::Unclear;
        };
        let mut named = fields.iter().filter(|(k, _)| same_name(k, name));
        match (named.next(), named.next()) {
            (None, _) => return Found::Missing,
            (Some((key, value)), None) if key == name => at = value,
            _ => return Found::Unclear,
        }
    }
    Found::Value(at)
}

fn find_in_query(query: Option<&str>, path: &[String]) -> Found<String> {
    let [name] = path else {
        return Found::Unclear;
    };
    let Some(query) = query else {
        return Found::Missing;
    };
    // Some servers split on `;` too, and some read `+` as a space.
    if query.contains(';') {
        return Found::Unclear;
    }
    let mut found = Found::Missing;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_name, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let Ok(key) = String::from_utf8(decode(&raw_name.replace('+', " "))) else {
            return Found::Unclear;
        };
        if !reads_as(&key, name) {
            continue;
        }
        let value = String::from_utf8(decode(raw_value));
        match (value, &found) {
            (Ok(value), Found::Missing) if key == *name && !raw_value.contains('+') => {
                found = Found::Value(value);
            }
            _ => return Found::Unclear,
        }
    }
    found
}

/// Whether some server takes `key`, a decoded name in a query, for `name`.
fn reads_as(key: &str, name: &str) -> bool {
    let readings = query_name_readings(key);
    same_name(key, name)
        || readings.contains(&name.to_lowercase())
        || readings.contains(&php_name(name))
}

/// What servers may take a decoded name in a query for, in lower case. Two names that share one
/// may be the same parameter.
#[must_use]
pub fn query_name_readings(name: &str) -> [String; 3] {
    // PHP ends a name at a NUL.
    let name = name.split('\0').next().unwrap_or_default();
    // `name[]` and `name[0]` set `name` on many servers.
    let base = name.split('[').next().unwrap_or_default();
    [base.trim().to_lowercase(), php_name(base), php_name(name)]
}

/// PHP drops spaces before a name. It reads any other, a dot and a `[` that stays open as `_`.
fn php_name(name: &str) -> String {
    let name = name.trim_start_matches(' ');
    let (base, list) = name.split_at(name.find('[').unwrap_or(name.len()));
    let list = if list.contains(']') {
        list.to_owned()
    } else {
        list.replace([' ', '.', '['], "_")
    };
    (base.replace([' ', '.'], "_") + &list).to_lowercase()
}

/// Some readers ignore case in names, so names differing only in case clash.
fn same_name(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

/// JSON as rules read it: an object that repeats a name does not parse.
enum Json {
    Scalar(ArgumentValue),
    Object(Vec<(String, Self)>),
    /// Null, a list, or a number that is not an `i64`: no rule allows it.
    Other,
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
        Ok(Json::Scalar(ArgumentValue::Boolean(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
        Ok(Json::Scalar(ArgumentValue::Integer(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
        Ok(i64::try_from(v).map_or(Json::Other, |v| Json::Scalar(ArgumentValue::Integer(v))))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Json, E> {
        Ok(Json::Other)
    }

    fn visit_str<E>(self, v: &str) -> Result<Json, E> {
        Ok(Json::Scalar(ArgumentValue::Text(v.to_owned())))
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        while seq.next_element::<Json>()?.is_some() {}
        Ok(Json::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut seen = BTreeSet::new();
        let mut fields = Vec::new();
        while let Some((name, value)) = map.next_entry::<String, Json>()? {
            if !seen.insert(name.clone()) {
                return Err(A::Error::custom("repeated name"));
            }
            fields.push((name, value));
        }
        Ok(Json::Object(fields))
    }
}

#[cfg(test)]
#[path = "argument_tests.rs"]
mod tests;
