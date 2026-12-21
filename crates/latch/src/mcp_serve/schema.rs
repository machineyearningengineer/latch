//! Tightens upstream input schemas and checks arguments before any upstream request.
//!
//! Latch rejects what it can prove wrong: undeclared keys, wrong types and credentials.
//! Rules it does not evaluate (`pattern`, `not`, exactly-one `oneOf`) stay in the advertised
//! schema for the upstream to enforce, so an unusual schema never costs a working tool.
use serde_json::{Value, json};

const MAX_SCHEMA_BYTES: usize = 24_000;
const MAX_DEPTH: usize = 64;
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

/// A flag or count such as `byApiKey: boolean` cannot carry a credential.
fn holds_text(schema: &Value) -> bool {
    let plain = |t: &Value| matches!(t.as_str(), Some("boolean" | "integer" | "number" | "null"));
    match &schema["type"] {
        Value::Array(types) => !types.iter().all(plain),
        t => !plain(t),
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

fn undeclared_required(schema: &Value) -> bool {
    schema["required"].as_array().is_some_and(|keys| {
        keys.iter().any(|k| {
            k.as_str()
                .is_none_or(|k| schema["properties"].get(k).is_none())
        })
    })
}

/// Closes a tool's input to undeclared keys, or says why the tool must stay hidden.
pub(crate) fn strict(schema: &mut Value) -> Result<(), &'static str> {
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
    // A definition reached through `allOf` shares its object with siblings, so closing it
    // would reject their fields.
    let close_defs = !root.to_string().contains("\"allOf\"");
    tighten(schema, &root, true, close_defs)?;
    if schema.get("properties").is_none() {
        schema["properties"] = json!({});
    }
    let open = schema
        .get("additionalProperties")
        .is_some_and(|extra| *extra != false);
    if declares_fields(schema) || !open {
        schema["additionalProperties"] = json!(false);
    }
    if schema.to_string().len() > MAX_SCHEMA_BYTES {
        return Err("its input schema is over 24 KB");
    }
    Ok(())
}

fn tighten(
    schema: &mut Value,
    root: &Value,
    close: bool,
    close_defs: bool,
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
    let declared = declares_fields(schema);
    if close
        && declared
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
        // Whether objects directly under this keyword stand alone or share a parent's fields.
        let alone = match keyword.as_str() {
            "properties" | "items" | "prefixItems" | "additionalProperties" => true,
            "$defs" | "definitions" => close_defs,
            "anyOf" | "oneOf" => close && !declared,
            "allOf" | "if" | "then" | "else" | "patternProperties" | "dependentSchemas" => false,
            _ => continue,
        };
        match (keyword.as_str(), value) {
            (
                "properties" | "$defs" | "definitions" | "patternProperties" | "dependentSchemas",
                value,
            ) => {
                let Some(named) = value.as_object_mut() else {
                    return Err("its input schema is malformed");
                };
                for (name, sub) in named {
                    if keyword == "properties" && credential(name) && holds_text(sub) {
                        return Err("it takes a credential");
                    }
                    tighten(sub, root, alone, close_defs)?;
                }
            }
            (_, Value::Array(subs)) => {
                for sub in subs {
                    tighten(sub, root, alone, close_defs)?;
                }
            }
            (_, sub) => tighten(sub, root, alone, close_defs)?,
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
    matches(schema, schema, args, "arguments", 0)
}

fn credential_in(value: &Value, path: &str) -> Option<String> {
    match value {
        Value::Object(fields) => fields.iter().find_map(|(key, value)| {
            let path = format!("{path}.{key}");
            if credential(key) && !(value.is_boolean() || value.is_number() || value.is_null()) {
                return Some(path);
            }
            credential_in(value, &path)
        }),
        Value::Array(items) => items.iter().find_map(|item| credential_in(item, path)),
        _ => None,
    }
}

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

fn matches(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), String> {
    let fail = |why: &str| Err(format!("{path} {why}"));
    if depth > MAX_DEPTH {
        return fail("is nested too deeply");
    }
    if let Some(any) = schema.as_bool() {
        return if any { Ok(()) } else { fail("is not allowed") };
    }
    let next = |sub: &Value, value: &Value, path: &str| matches(root, sub, value, path, depth + 1);

    if let Some(reference) = schema.get("$ref") {
        match target(root, reference) {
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
        return fail(&format!("must be {}", kinds.replace(',', " or ")));
    }
    if schema["enum"]
        .as_array()
        .is_some_and(|c| !c.contains(value))
        || schema.get("const").is_some_and(|c| c != value)
    {
        return fail("is not one of the allowed values");
    }
    if let Some(n) = value.as_f64()
        && (schema["minimum"].as_f64().is_some_and(|m| n < m)
            || schema["maximum"].as_f64().is_some_and(|m| n > m)
            || schema["exclusiveMinimum"].as_f64().is_some_and(|m| n <= m)
            || schema["exclusiveMaximum"].as_f64().is_some_and(|m| n >= m))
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
        if let Some(sub) = schema.get("items").filter(|sub| !sub.is_array()) {
            let skip = schema["prefixItems"].as_array().map_or(0, Vec::len);
            for (i, item) in items.iter().enumerate().skip(skip) {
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
                    return Err(format!("{path} is not a declared field"));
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
            let mut failures = options.iter().map(|sub| next(sub, value, path).err());
            let mut last = None;
            if !failures.any(|failure| {
                let matched = failure.is_none();
                last = failure;
                matched
            }) {
                return match (options.len(), last) {
                    (1, Some(only)) => Err(only),
                    _ => fail("matches none of its allowed shapes"),
                };
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "schema_tests.rs"]
mod tests;
