//! Tightens upstream input schemas and checks arguments before any upstream request.
//!
//! Latch rejects what it can prove wrong: undeclared keys, wrong types and credentials.
//! Rules it does not evaluate (`pattern`, `not`, exactly-one `oneOf`) stay in the advertised
//! schema for the upstream to enforce, so an unusual schema never costs a working tool.
use serde_json::{Value, json};
use std::cell::Cell;
use std::cmp::Ordering;

/// Encoded once more inside a search result, this still fits one reply.
const MAX_ESCAPED_BYTES: usize = 20_000;
const MAX_DEPTH: usize = 64;
/// Schemas come from upstreams, and unions of references can branch without end.
const MAX_STEPS: usize = 100_000;
/// Keywords that bring in fields a sibling `properties` does not declare.
const COMPOSED: [&str; 7] = [
    "anyOf",
    "oneOf",
    "allOf",
    "$ref",
    "if",
    "patternProperties",
    "dependentSchemas",
];

/// Keywords whose value maps names to schemas.
const NAMED: [&str; 5] = [
    "properties",
    "$defs",
    "definitions",
    "patternProperties",
    "dependentSchemas",
];

/// Field names that usually hold a credential. A guard against mistakes, not a guarantee:
/// a secret under an ordinary name still passes.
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
            "secretkey",
            "accesskey",
            "passphrase",
            "apitoken",
            "githubtoken",
            "sessiontoken",
            "idtoken",
            "cookie",
            "credential",
            "credentials",
        ]
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

/// A flag such as `byApiKey: boolean` cannot carry a credential.
fn holds_secret(schema: &Value) -> bool {
    let flag = |t: &Value| matches!(t.as_str(), Some("boolean" | "null"));
    match &schema["type"] {
        Value::Array(types) => !types.iter().all(flag),
        t => !flag(t),
    }
}

fn target<'a>(root: &'a Value, reference: &Value) -> Option<&'a Value> {
    root.pointer(reference.as_str()?.strip_prefix('#')?)
}

fn declares_fields(schema: &Value) -> bool {
    schema["properties"]
        .as_object()
        .is_some_and(|p| !p.is_empty())
}

/// Whether a node takes its fields from one reference or union only, so that can be closed.
fn single_source(schema: &Value) -> bool {
    !declares_fields(schema)
        && COMPOSED
            .iter()
            .filter(|k| schema.get(**k).is_some())
            .count()
            == 1
}

/// How the objects directly under a keyword relate to the object that holds it.
enum Under {
    Alone,
    Union,
    Shared,
    Definitions,
}

fn under(keyword: &str) -> Option<Under> {
    Some(match keyword {
        "properties" | "items" | "prefixItems" | "additionalProperties" | "patternProperties" => {
            Under::Alone
        }
        "anyOf" | "oneOf" => Under::Union,
        "allOf" | "if" | "then" | "else" | "dependentSchemas" => Under::Shared,
        "$defs" | "definitions" => Under::Definitions,
        _ => return None,
    })
}

/// Whether any reference adds its fields to an object that also gets fields elsewhere.
/// Closing the referenced schema would reject those other fields, so then only the root is
/// closed.
fn shares_reference(schema: &Value, shared: bool) -> bool {
    let Some(fields) = schema.as_object() else {
        return false;
    };
    if fields.contains_key("$ref") && (shared || !single_source(schema)) {
        return true;
    }
    fields.iter().any(|(keyword, value)| {
        let shared = match under(keyword) {
            None => return false,
            Some(Under::Alone | Under::Definitions) => false,
            Some(Under::Union) => shared || !single_source(schema),
            Some(Under::Shared) => true,
        };
        match value {
            Value::Array(subs) => subs.iter().any(|sub| shares_reference(sub, shared)),
            Value::Object(named) if NAMED.contains(&keyword.as_str()) => {
                named.values().any(|sub| shares_reference(sub, shared))
            }
            sub => shares_reference(sub, shared),
        }
    })
}

fn undeclared_required(schema: &Value) -> bool {
    schema["required"].as_array().is_some_and(|keys| {
        keys.iter().any(|k| {
            k.as_str()
                .is_none_or(|k| schema["properties"].get(k).is_none())
        })
    })
}

/// Closes a tool's input to undeclared keys, or says why the tool must stay hidden.
///
/// A root that declares fields accepts only those, even if the upstream would take others, so
/// that a mistyped name is caught here. One that declares nothing stays as free as it was.
pub(crate) fn strict(schema: &mut Value) -> Result<(), &'static str> {
    inline_root(schema);
    if schema["type"] != "object" {
        return Err("its input is not an object");
    }
    if COMPOSED.iter().any(|k| schema.get(k).is_some()) {
        return Err("its input has a union at the root");
    }
    if undeclared_required(schema) {
        return Err("it requires a field it does not declare");
    }
    let root = schema.clone();
    let nested = !shares_reference(&root, false);
    tighten(schema, &root, true, nested)?;
    let open = match schema.get("additionalProperties") {
        Some(extra) => *extra != false,
        None => schema.get("properties").is_none(),
    };
    if schema.get("properties").is_none() {
        schema["properties"] = json!({});
    }
    if declares_fields(schema) || !open {
        schema["additionalProperties"] = json!(false);
    }
    if json!(schema.to_string()).to_string().len() > MAX_ESCAPED_BYTES {
        return Err("its input schema is over 20 KB");
    }
    Ok(())
}

/// Some generators write the whole input as one reference beside its definitions. Puts the
/// fields it leads to at the root, and drops each definition that nothing refers to any more.
fn inline_root(schema: &mut Value) {
    let mut followed = Vec::new();
    while followed.len() < MAX_DEPTH
        && !["properties", "required", "additionalProperties"]
            .iter()
            .any(|k| schema.get(k).is_some())
        && let Some(reference) = schema.get("$ref").cloned()
        && let Some(Value::Object(found)) = target(schema, &reference).cloned()
        && let Some(fields) = schema.as_object_mut()
        && let Value::String(reference) = reference
    {
        fields.remove("$ref");
        for (keyword, value) in found {
            fields.entry(keyword).or_insert(value);
        }
        followed.push(reference);
    }
    for reference in followed {
        let Some((group, name)) = reference
            .strip_prefix("#/")
            .and_then(|path| path.split_once('/'))
            .filter(|(group, name)| {
                ["$defs", "definitions"].contains(group) && !name.contains(['/', '~', '%'])
            })
        else {
            continue;
        };
        let Some(unused) = schema[group].as_object_mut().and_then(|d| d.remove(name)) else {
            continue;
        };
        if refers(schema, &reference) {
            schema[group][name] = unused;
        }
    }
}

/// Whether a reference anywhere in `schema` leads to `definition` or into it.
fn refers(schema: &Value, definition: &str) -> bool {
    match schema {
        Value::Object(fields) => fields.iter().any(|(keyword, value)| {
            let into = value.as_str().and_then(|r| r.strip_prefix(definition));
            (keyword == "$ref" && into.is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
                || refers(value, definition)
        }),
        Value::Array(items) => items.iter().any(|item| refers(item, definition)),
        _ => false,
    }
}

fn tighten(
    schema: &mut Value,
    root: &Value,
    close: bool,
    nested: bool,
) -> Result<(), &'static str> {
    if schema.is_boolean() {
        return Ok(());
    }
    if !schema.is_object() {
        return Err("its input schema is malformed");
    }
    if schema["format"] == "password" || schema["writeOnly"] == true {
        return Err("it takes a credential");
    }
    if let Some(reference) = schema.get("$ref")
        && target(root, reference).is_none()
    {
        return Err("its input schema has an external reference");
    }
    let alone = close && single_source(schema);
    if close
        && declares_fields(schema)
        && !undeclared_required(schema)
        && schema.get("additionalProperties").is_none()
        && !COMPOSED.iter().any(|k| schema.get(k).is_some())
    {
        schema["additionalProperties"] = json!(false);
    }
    let Some(fields) = schema.as_object_mut() else {
        return Ok(());
    };
    for (keyword, value) in fields {
        let close = match under(keyword) {
            None => continue,
            Some(Under::Alone | Under::Definitions) => nested,
            Some(Under::Union) => alone,
            Some(Under::Shared) => false,
        };
        if NAMED.contains(&keyword.as_str()) {
            let Some(named) = value.as_object_mut() else {
                return Err("its input schema is malformed");
            };
            for (name, sub) in named {
                if keyword == "properties" && credential(name) && holds_secret(sub) {
                    return Err("it takes a credential");
                }
                tighten(sub, root, close, nested)?;
            }
        } else if let Value::Array(subs) = value {
            for sub in subs {
                tighten(sub, root, close, nested)?;
            }
        } else {
            tighten(value, root, close, nested)?;
        }
    }
    Ok(())
}

/// Checks a tool call's arguments. The error names the field, never its value.
pub(crate) fn check(schema: &Value, args: &Value) -> Result<(), String> {
    if let Some(path) = credential_in(args, "arguments") {
        return Err(format!(
            "{path} looks like a credential. Latch adds credentials itself"
        ));
    }
    Checker {
        root: schema,
        steps: Cell::new(0),
    }
    .matches(schema, args, "arguments", 0)
}

fn credential_in(value: &Value, path: &str) -> Option<String> {
    match value {
        Value::Object(fields) => fields.iter().find_map(|(key, value)| {
            let path = format!("{path}.{key}");
            if credential(key) && !(value.is_boolean() || value.is_null()) {
                return Some(path);
            }
            credential_in(value, &path)
        }),
        Value::Array(items) => items.iter().find_map(|item| credential_in(item, path)),
        _ => None,
    }
}

const WRONG_TYPE: &str = "must have type";
pub(crate) const UNDECLARED: &str = "is not a declared field";

fn is_type(kind: &Value, value: &Value) -> bool {
    match kind.as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("number") => value.is_number(),
        Some("integer") => {
            value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|n| n.fract() == 0.0)
        }
        Some("boolean") => value.is_boolean(),
        Some("null") => value.is_null(),
        _ => false,
    }
}

fn within(n: usize, min: &Value, max: &Value) -> bool {
    min.as_u64().is_none_or(|m| n as u64 >= m) && max.as_u64().is_none_or(|m| n as u64 <= m)
}

/// JSON Schema compares numbers by value, so `1` allows `1.0`.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(_), Value::Number(_)) => order(a, b) == Some(Ordering::Equal),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, a)| b.get(k).is_some_and(|b| same(a, b)))
        }
        _ => a == b,
    }
}

/// Compares two numbers. Whole ones compare exactly, past the 53 bits a float holds.
fn order(a: &Value, b: &Value) -> Option<Ordering> {
    #[allow(clippy::cast_possible_truncation)]
    let whole = |n: &Value| {
        let exact = n.as_i64().map(i128::from).or(n.as_u64().map(i128::from));
        let float = || n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 1e38);
        exact.or_else(|| float().map(|f| f as i128))
    };
    match (whole(a), whole(b)) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

struct Checker<'a> {
    root: &'a Value,
    steps: Cell<usize>,
}

impl Checker<'_> {
    fn spent(&self) -> bool {
        self.steps.get() > MAX_STEPS
    }

    fn matches(
        &self,
        schema: &Value,
        value: &Value,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        let fail = |why: &str| Err(format!("{path} {why}"));
        // Long lists and strings cost more to compare than a plain step.
        let listed = |key: &str| schema[key].as_array().map_or(0, Vec::len);
        self.steps.set(
            self.steps.get()
                + 1
                + listed("enum")
                + listed("required")
                + value.as_str().map_or(0, |text| text.len() / 64),
        );
        if depth > MAX_DEPTH || self.spent() {
            return fail("is too complex to check");
        }
        if let Some(any) = schema.as_bool() {
            return if any { Ok(()) } else { fail("is not allowed") };
        }
        let next =
            |sub: &Value, value: &Value, path: &str| self.matches(sub, value, path, depth + 1);

        if let Some(reference) = schema.get("$ref") {
            match target(self.root, reference) {
                Some(sub) => next(sub, value, path)?,
                None => return fail("has an unknown schema"),
            }
        }
        let typed = match schema.get("type") {
            Some(Value::Array(kinds)) => kinds.iter().any(|kind| is_type(kind, value)),
            Some(kind) => is_type(kind, value),
            None => true,
        };
        if !typed {
            let kinds = schema["type"].to_string().replace(['"', '[', ']'], "");
            return fail(&format!("{WRONG_TYPE} {}", kinds.replace(',', " or ")));
        }
        if schema["enum"]
            .as_array()
            .is_some_and(|choices| !choices.iter().any(|c| same(c, value)))
            || schema.get("const").is_some_and(|c| !same(c, value))
        {
            let choices = schema.get("enum").unwrap_or(&schema["const"]);
            if choices.as_array().is_none_or(|all| all.len() <= 30) {
                let choices = choices.to_string();
                if choices.len() <= 300 {
                    return fail(&format!("must be one of {choices}"));
                }
            }
            return fail("is not one of the values its schema allows");
        }
        let is = |bound: &str, wrong: &[Ordering]| {
            order(value, &schema[bound]).is_some_and(|found| wrong.contains(&found))
        };
        if is("minimum", &[Ordering::Less])
            || is("maximum", &[Ordering::Greater])
            || is("exclusiveMinimum", &[Ordering::Less, Ordering::Equal])
            || is("exclusiveMaximum", &[Ordering::Greater, Ordering::Equal])
        {
            return fail("is out of range");
        }
        if let Some(text) = value.as_str()
            && !within(
                text.chars().count(),
                &schema["minLength"],
                &schema["maxLength"],
            )
        {
            return fail("has the wrong length");
        }
        if let Some(items) = value.as_array() {
            if !within(items.len(), &schema["minItems"], &schema["maxItems"]) {
                return fail("has the wrong number of items");
            }
            // Older drafts write a tuple as an `items` array.
            let tuple = schema["prefixItems"]
                .as_array()
                .or(schema["items"].as_array());
            for (i, item) in items.iter().enumerate() {
                let sub = tuple
                    .and_then(|tuple| tuple.get(i))
                    .or_else(|| schema.get("items").filter(|sub| !sub.is_array()));
                if let Some(sub) = sub {
                    next(sub, item, &format!("{path}[{i}]"))?;
                }
            }
        }
        if let Some(fields) = value.as_object() {
            for key in schema["required"].as_array().into_iter().flatten() {
                if key.as_str().is_some_and(|key| !fields.contains_key(key)) {
                    return fail(&format!("needs {}", key.as_str().unwrap_or_default()));
                }
            }
            for (key, value) in fields {
                let path = format!("{path}.{key}");
                if let Some(sub) = schema["properties"].get(key) {
                    next(sub, value, &path)?;
                } else if schema.get("patternProperties").is_none()
                    && let Some(extra) = schema.get("additionalProperties")
                {
                    if *extra == false {
                        return Err(format!("{path} {UNDECLARED}"));
                    }
                    next(extra, value, &path)?;
                }
            }
        }
        for sub in schema["allOf"].as_array().into_iter().flatten() {
            next(sub, value, path)?;
        }
        for union in ["anyOf", "oneOf"] {
            if let Some(options) = schema[union].as_array() {
                self.matches_any(options, value, path, depth)?;
            }
        }
        Ok(())
    }

    fn matches_any(
        &self,
        options: &[Value],
        value: &Value,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        let mut reasons = Vec::new();
        for option in options {
            match self.matches(option, value, path, depth + 1) {
                Ok(()) => return Ok(()),
                Err(why) if self.spent() => return Err(why),
                Err(why) => reasons.push(why),
            }
        }
        // A shape of another type was not the one the caller meant.
        let other = format!("{path} {WRONG_TYPE}");
        reasons.retain(|why| !why.starts_with(&other));
        reasons.dedup();
        Err(match reasons.len() {
            1..=3 => reasons.join(", or "),
            _ => format!("{path} matches none of its allowed shapes"),
        })
    }
}

#[cfg(test)]
#[path = "schema_tests.rs"]
mod tests;
