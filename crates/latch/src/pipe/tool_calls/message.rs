//! Reads a request's body for a JSON-RPC `tools/call`.
//!
//! What is judged must be what the upstream runs, and two JSON parsers can read one text in two
//! ways. So a call is taken only from a message with one reading, and it is sent on as latch
//! read it, not as it came.

use std::fmt;

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use latch_kernel::ToolName;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value, json};

const CALL: &str = "tools/call";

/// A `tools/call` with one reading.
#[derive(Debug)]
pub(crate) struct ToolCall {
    pub(super) tool: ToolName,
    pub(super) arguments: Value,
    /// The whole message, as it is judged and sent.
    pub(crate) message: Bytes,
    /// Whether it is one for certain. If not, it has no `jsonrpc`, and nothing says that the
    /// route has tools.
    pub(super) certain: bool,
}

type Refused = (StatusCode, String);

fn refused(why: &str) -> Refused {
    let why = format!("the request was not sent: {why}");
    (StatusCode::BAD_REQUEST, why)
}

/// How much of a request must be readable before it may pass.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Care {
    /// Nothing says that the route has tools: only a JSON-RPC call is taken for one.
    Plain,
    /// An MCP server, or a route with rules on its tools: all of it must be readable.
    Strict,
}

/// The call in a request, if it is one.
pub(super) fn read(
    query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
    care: Care,
) -> Result<Option<ToolCall>, Refused> {
    read_as(scan(body).unwrap_or_default(), query, headers, body, care)
}

fn read_as(
    found: Found,
    query: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
    care: Care,
) -> Result<Option<ToolCall>, Refused> {
    if care == Care::Plain {
        if !found.rpc {
            return Ok(if found.call { uncertain(body) } else { None });
        }
    } else if !found.call {
        let named = |text: &str| fold(text).contains(CALL);
        let in_query = query.is_some_and(|q| {
            url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| named(&k) || named(&v))
        });
        let mut methods = headers.get_all("mcp-method").iter();
        if in_query || methods.any(|v| v.to_str().is_ok_and(named)) {
            return Err(refused("it names tools/call outside its body"));
        }
        if body.is_empty() {
            return Ok(None);
        }
    }
    readable(headers)?;
    let Unique(message) = serde_json::from_slice(body).map_err(|_| unclear())?;
    let message = match message {
        Value::Object(message) => message,
        Value::Array(_) => return Err(refused("it is a batch; send each message alone")),
        _ => return Ok(None),
    };
    one_case(&message)?;
    if found.call {
        call(headers, message).map(Some)
    } else {
        Ok(None)
    }
}

/// The call in a body without `jsonrpc`, if it says nothing else.
fn uncertain(body: &[u8]) -> Option<ToolCall> {
    let Ok(Unique(Value::Object(message))) = serde_json::from_slice(body) else {
        return None;
    };
    one_case(&message).ok()?;
    let call = call(&HeaderMap::new(), message).ok()?;
    Some(ToolCall {
        certain: false,
        ..call
    })
}

/// What a request looks like before its route is known.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Looks {
    /// It may pass on any route.
    Harmless,
    /// A route with tools refuses it, or finds a call in it.
    Unsure,
    Call,
}

pub(crate) fn looks(query: Option<&str>, headers: &HeaderMap, body: &[u8]) -> Looks {
    let found = scan(body).unwrap_or_default();
    if found.rpc {
        return Looks::Call;
    }
    match read_as(found, query, headers, body, Care::Strict) {
        Ok(None) => Looks::Harmless,
        _ => Looks::Unsure,
    }
}

/// The MCP requests that only read.
const READS: [&str; 8] = [
    "initialize",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
];

/// Whether a body names one of them as its method. Only what [`looks`] harmless has no other reading.
pub(crate) fn mcp_read(body: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Message {
        #[serde(rename = "jsonrpc")]
        _jsonrpc: IgnoredAny,
        method: String,
    }
    serde_json::from_slice::<Message>(body).is_ok_and(|m| READS.contains(&&*m.method))
}

fn unclear() -> Refused {
    refused("its body is not JSON with one reading, so latch can't tell which tool it calls")
}

/// The one value of a header, in lower case.
fn one(headers: &HeaderMap, name: &str) -> Result<String, Refused> {
    let mut values = headers.get_all(name).iter();
    match (values.next().map(|v| v.to_str()), values.next()) {
        (None, _) => Ok(String::new()),
        (Some(Ok(value)), None) => Ok(value.trim().to_ascii_lowercase()),
        _ => Err(refused(&format!("its {name} header is not clear"))),
    }
}

fn unencoded(headers: &HeaderMap) -> Result<(), Refused> {
    match &*one(headers, "content-encoding")? {
        "" | "identity" => Ok(()),
        _ => Err(refused("its body is encoded; send it as it is")),
    }
}

/// Refuses a body that is not plain UTF-8 JSON by its own headers.
fn readable(headers: &HeaderMap) -> Result<(), Refused> {
    unencoded(headers)?;
    let kind = one(headers, "content-type")?;
    let mut parts = kind.split(';').map(str::trim);
    let json = parts.next() == Some("application/json");
    let utf8 = parts.all(|p| {
        p.split_once('=').is_some_and(|(k, v)| {
            k.trim() == "charset" && matches!(v.trim().trim_matches('"'), "utf-8" | "utf8")
        })
    });
    if !json || !utf8 {
        return Err(refused(
            "its content type must be application/json in UTF-8",
        ));
    }
    Ok(())
}

fn call(headers: &HeaderMap, mut message: Map<String, Value>) -> Result<ToolCall, Refused> {
    let known = ["jsonrpc", "id", "method", "params"];
    if message.get("method") != Some(&json!(CALL))
        || message.keys().any(|k| !known.contains(&k.as_str()))
    {
        return Err(unclear());
    }
    if message.values().any(inexact) {
        return Err(refused("a number in it is too large to pass on exactly"));
    }
    let Some(Value::Object(params)) = message.get_mut("params") else {
        return Err(refused("its tools/call has no params"));
    };
    let arguments = match params.get("arguments") {
        // Said outright, so that what is sent is what was judged.
        None | Some(Value::Null) => json!({}),
        Some(given @ Value::Object(_)) => given.clone(),
        Some(_) => {
            return Err(refused(
                "its tools/call has arguments that are not an object",
            ));
        }
    };
    params.insert("arguments".to_owned(), arguments.clone());
    // With both in place: an `Arguments` alone is not what was judged either.
    one_case(params)?;
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let Ok(tool) = ToolName::parse(name) else {
        return Err(refused("its tools/call names no valid tool"));
    };
    for (header, want) in [("mcp-method", CALL), ("mcp-name", tool.as_str())] {
        if headers
            .get_all(header)
            .iter()
            .any(|v| v.as_bytes() != want.as_bytes())
        {
            return Err(refused(&format!(
                "its {header} header does not match its body"
            )));
        }
    }
    let message = serde_json::to_vec(&message).map_err(|_| unclear())?;
    Ok(ToolCall {
        tool,
        arguments,
        message: message.into(),
        certain: true,
    })
}

/// Refuses two keys that a parser which ignores case reads as one.
fn one_case(map: &Map<String, Value>) -> Result<(), Refused> {
    let mut keys: Vec<_> = map.keys().map(|k| fold(k)).collect();
    keys.sort_unstable();
    let twice = keys.windows(2).any(|pair| pair[0] == pair[1]);
    if twice { Err(unclear()) } else { Ok(()) }
}

/// `text` as a parser that ignores case may read it. Upper case first: `ſ` is then an `s`.
fn fold(text: &str) -> String {
    text.trim().to_uppercase().to_lowercase()
}

/// Whether a number is one that JSON readers keep only roughly: an integer over 64 bits.
fn inexact(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.is_f64() && n.as_f64().is_some_and(|n| n.abs() >= 2f64.powi(63)),
        Value::Array(list) => list.iter().any(inexact),
        Value::Object(map) => map.values().any(inexact),
        _ => false,
    }
}

/// What a body holds, by any of its readings.
#[derive(Clone, Copy, Default)]
struct Found {
    /// Something in it has the method `tools/call`.
    call: bool,
    /// The whole body is one JSON-RPC message, or a batch, with such a call that names a tool.
    rpc: bool,
    /// The last thing read is an object with a string `name`.
    named: bool,
}

/// Looks through the top of each message in a body, or nothing if it is not JSON to its end.
fn scan(body: &[u8]) -> Option<Found> {
    let mut found = Found::default();
    let mut json = serde_json::Deserializer::from_slice(body);
    Messages(&mut found).deserialize(&mut json).ok()?;
    while json.end().is_err() {
        Messages(&mut found).deserialize(&mut json).ok()?;
        found.rpc = false;
    }
    Some(found)
}

/// Notes what one message, or a list of them, calls.
struct Messages<'a>(&'a mut Found);

impl<'de> DeserializeSeed<'de> for Messages<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, text: D) -> Result<(), D::Error> {
        text.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Messages<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut call, mut rpc, mut tool, mut named) = (false, false, false, false);
        while let Some(key) = map.next_key::<String>()? {
            match &*fold(&key) {
                "method" => call |= map.next_value::<Value>()?.as_str().is_some_and(is_call),
                "name" => named |= map.next_value::<Value>()?.is_string(),
                "params" => {
                    let mut params = Found::default();
                    map.next_value_seed(Messages(&mut params))?;
                    tool |= params.named;
                }
                name => {
                    rpc |= name == "jsonrpc";
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        self.0.call |= call;
        self.0.rpc |= call && rpc && tool;
        self.0.named = named;
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        while list.next_element_seed(Messages(self.0))?.is_some() {}
        self.0.named = false;
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

fn is_call(method: &str) -> bool {
    fold(method) == CALL
}

/// JSON in which no object has the same key twice.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(text: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut read = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<Unique>()?.0;
                    if read.insert(key, value).is_some() {
                        return Err(de::Error::custom("a key is there twice"));
                    }
                }
                Ok(Value::Object(read))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Value, A::Error> {
                let mut read = Vec::new();
                while let Some(item) = list.next_element::<Unique>()? {
                    read.push(item.0);
                }
                Ok(Value::Array(read))
            }

            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(v.into())
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
        }
        text.deserialize_any(Read).map(Self)
    }
}

#[cfg(test)]
#[path = "message_tests.rs"]
mod tests;
