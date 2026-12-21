//! Multi-version MCP JSON-RPC 2.0 wire types (`2024-11-05` .. `2025-11-25`) and SSE parsing.

use latch_kernel::ToolAnnotations;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// MCP protocol revisions `latch mcp serve` answers `initialize` with, newest first.
/// `2026-07-28` has no `initialize`; `server/discover` lists it ahead of these.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Default protocol version sent on first `initialize` handshake (broadest live compatibility).
pub const DEFAULT_INIT_PROTOCOL_VERSION: &str = "2025-11-25";

/// Normalized MCP tool definition returned by upstream servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "inputSchema", default = "default_empty_schema")]
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpToolAnnotationsWire>,
}

/// Wire representation of MCP tool annotations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpToolAnnotationsWire {
    #[serde(rename = "readOnlyHint", default)]
    pub read_only_hint: Option<bool>,
    #[serde(rename = "destructiveHint", default)]
    pub destructive_hint: Option<bool>,
    #[serde(rename = "openWorldHint", default)]
    pub open_world_hint: Option<bool>,
}

impl McpToolDef {
    /// Converts wire annotations into kernel [`ToolAnnotations`].
    #[must_use]
    pub fn kernel_annotations(&self) -> ToolAnnotations {
        match &self.annotations {
            Some(a) => ToolAnnotations {
                read_only_hint: a.read_only_hint,
                destructive_hint: a.destructive_hint,
            },
            None => ToolAnnotations::default(),
        }
    }
}

fn default_empty_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

/// Result of an MCP `tools/call` invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCallResult {
    #[serde(default)]
    pub content: Value,
    #[serde(rename = "isError", default)]
    pub is_error: bool,
    #[serde(
        rename = "structuredContent",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub structured_content: Option<Value>,
}

/// What an agent is told when a `tools/call` was sent but its reply was lost.
pub const OUTCOME_UNKNOWN_TEXT: &str =
    "Outcome unknown: the upstream may have acted. Check outcome before continuing.";

impl McpCallResult {
    /// Reads an upstream's `tools/call` result. The upstream answered, so it may have acted: a
    /// result that is not a tool result (no list of typed content blocks, a non-boolean
    /// `isError`) is `OutcomeUnknown`, never success and never resent. The reason is fixed,
    /// because a parse error could quote whatever the upstream echoed back.
    pub fn from_reply(raw: Value) -> Result<Self, super::McpError> {
        let unusable = || super::McpError::OutcomeUnknown("unusable tools/call result".to_owned());
        if !Self::is_usable(&raw) {
            return Err(unusable());
        }
        serde_json::from_value(raw).map_err(|_| unusable())
    }

    /// Whether `raw` has a tool result's shape: `content` blocks, a boolean `isError` if any.
    #[must_use]
    pub fn is_usable(raw: &Value) -> bool {
        Self::is_content(raw.get("content").unwrap_or(&Value::Null))
            && raw.get("isError").is_none_or(Value::is_boolean)
    }

    /// Whether `content` is a tool result's content: a list of blocks, each with a `type`.
    #[must_use]
    pub fn is_content(content: &Value) -> bool {
        content
            .as_array()
            .is_some_and(|blocks| blocks.iter().all(|b| b["type"].is_string()))
    }

    /// The result for a call that reached the upstream with no reply. It is never sent again.
    #[must_use]
    pub fn outcome_unknown(reason: &str) -> Self {
        Self {
            content: json!([{ "type": "text", "text": OUTCOME_UNKNOWN_TEXT }]),
            is_error: true,
            structured_content: Some(json!({ "outcome": "unknown", "reason": bounded(reason) })),
        }
    }

    /// Whether `value` is the wire form of [`Self::outcome_unknown`].
    #[must_use]
    pub fn is_outcome_unknown(value: &Value) -> bool {
        value["isError"] == true
            && value["structuredContent"]["outcome"] == "unknown"
            && value["content"][0]["text"] == OUTCOME_UNKNOWN_TEXT
    }
}

/// Longest reason an unknown outcome carries.
const MAX_REASON_BYTES: usize = 200;

fn bounded(reason: &str) -> &str {
    let mut end = reason.len().min(MAX_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    &reason[..end]
}

/// JSON-RPC 2.0 outbound request.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: &'static str,
    pub id: u64,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    #[must_use]
    pub fn new(id: u64, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 outbound notification (no `id`).
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: &'static str,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcNotification {
    #[must_use]
    pub fn new(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            method: method.into(),
            params,
        }
    }
}

/// Builds a fail-closed JSON-RPC error rejecting upstream server-initiated requests
/// (`sampling/createMessage`, `roots/list`, etc.).
#[must_use]
pub fn fail_closed_server_request_reply(id: &Value, method: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32601,
            "message": format!("upstream server request '{method}' denied by policy")
        }
    })
}

/// Builds the canonical `initialize` params object for a given MCP protocol version.
#[must_use]
pub fn initialize_params(protocol_version: &str) -> Value {
    json!({
        "protocolVersion": protocol_version,
        "capabilities": {},
        "clientInfo": {
            "name": latch_kernel::brand::APP_NAME,
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

/// Parsed Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Parses an SSE payload into discrete events (`event:` + joined `data:` lines).
#[must_use]
pub fn parse_sse_events(body: &str) -> Vec<SseEvent> {
    let mut events = Vec::new();
    let mut current_event: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !data_lines.is_empty() {
                events.push(SseEvent {
                    event: current_event.take(),
                    data: data_lines.join("\n"),
                });
                data_lines.clear();
            } else {
                current_event = None;
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            current_event = Some(ev.trim().to_owned());
        } else if let Some(d) = line.strip_prefix("data:") {
            data_lines.push(d.strip_prefix(' ').unwrap_or(d));
        }
    }

    if !data_lines.is_empty() {
        events.push(SseEvent {
            event: current_event,
            data: data_lines.join("\n"),
        });
    }

    events
}

/// Extracts JSON-RPC response object matching `request_id` from either a JSON body or SSE stream.
pub fn extract_jsonrpc_response(
    content_type: &str,
    body: &str,
    request_id: u64,
) -> Result<Value, String> {
    if content_type.contains("text/event-stream") {
        let events = parse_sse_events(body);
        let mut last_msg: Option<Value> = None;
        for ev in events {
            let trimmed = ev.data.trim();
            if trimmed.is_empty() || trimmed == "[DONE]" {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                if val.get("id").and_then(Value::as_u64) == Some(request_id) {
                    return Ok(val);
                }
                if val.get("result").is_some() || val.get("error").is_some() {
                    last_msg = Some(val);
                }
            }
        }
        last_msg.ok_or_else(|| "no JSON-RPC response in SSE stream".to_owned())
    } else {
        let val: Value =
            serde_json::from_str(body).map_err(|e| format!("invalid JSON-RPC response: {e}"))?;
        if let Some(arr) = val.as_array() {
            for item in arr {
                if item.get("id").and_then(Value::as_u64) == Some(request_id) {
                    return Ok(item.clone());
                }
            }
            arr.first()
                .cloned()
                .ok_or_else(|| "empty JSON-RPC batch response".to_owned())
        } else {
            Ok(val)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_extracts_jsonrpc_response_by_id() {
        let body = ": keepalive\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[]}}\n\n";
        let resp = extract_jsonrpc_response("text/event-stream", body, 7).unwrap();
        assert_eq!(resp["id"], 7);
        assert!(resp["result"]["tools"].is_array());
    }

    #[test]
    fn upstream_sampling_and_roots_fail_closed() {
        let reply = fail_closed_server_request_reply(&json!(42), "sampling/createMessage");
        assert_eq!(reply["id"], 42);
        assert_eq!(reply["error"]["code"], -32601);
    }
}
