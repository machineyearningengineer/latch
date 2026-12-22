//! Reading what an HTTP MCP server answered, and the headers each request carries.

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::Value;

use crate::pipe::mcp::McpError;
use crate::pipe::mcp::protocol::extract_jsonrpc_response;

/// Reads the response to a `tools/call`. `Unauthorized` and `SessionExpired` mark a refusal that
/// answered no request; the caller reports them without resending, then readies the next call.
pub(super) fn answer_to_call(
    status: StatusCode,
    has_session: bool,
    content_type: &str,
    body: &str,
    id: u64,
) -> Result<Value, McpError> {
    let answer = extract_jsonrpc_response(content_type, body, id)
        .ok()
        .filter(|msg| msg.get("id").and_then(Value::as_u64) == Some(id));
    if let Some(msg) = answer {
        // `"error": null` is no error: the call then stands on its result. An error that is no
        // JSON-RPC error answers nothing: the call may have run.
        match crate::pipe::mcp::reply_error(&msg) {
            crate::pipe::mcp::ReplyError::Error(emsg) => {
                return Err(McpError::Upstream(emsg.to_owned()));
            }
            crate::pipe::mcp::ReplyError::Malformed => {
                return Err(McpError::OutcomeUnknown(format!(
                    "HTTP {status} with a malformed error"
                )));
            }
            crate::pipe::mcp::ReplyError::None => {}
        }
        return match msg.get("result").filter(|r| r.is_object()) {
            Some(result) if status.is_success() => Ok(result.clone()),
            _ => Err(McpError::OutcomeUnknown(format!(
                "HTTP {status} with no usable result"
            ))),
        };
    }
    if status.is_success() {
        return Err(McpError::OutcomeUnknown(
            "the reply did not answer this call".to_owned(),
        ));
    }
    let lower = body.to_ascii_lowercase();
    if status == StatusCode::UNAUTHORIZED {
        return Err(McpError::Unauthorized);
    }
    let dead_session = status == StatusCode::NOT_FOUND
        || (status == StatusCode::BAD_REQUEST
            && lower.contains("session")
            && names_dead_session(&lower));
    if dead_session {
        // With no session to blame, the refusal may come from anything past the upstream's
        // door: the call may have run.
        return Err(if has_session {
            McpError::SessionExpired
        } else {
            McpError::OutcomeUnknown(format!("HTTP {status} without this call's answer"))
        });
    }
    // Only a client error refuses the request. A server error, or a redirect (an upstream may
    // act on a POST, then answer `303 See Other`), leaves the call possibly run.
    if !status.is_client_error() {
        return Err(McpError::OutcomeUnknown(format!("HTTP {status}")));
    }
    Err(McpError::Upstream(format!("HTTP {status}: {body}")))
}

pub(super) fn names_dead_session(lower: &str) -> bool {
    lower.contains("invalid") || lower.contains("expired") || lower.contains("not found")
}

pub(super) fn build_mcp_headers(
    auth_header: Option<&HeaderValue>,
    session_id: Option<&str>,
    protocol_ver: &str,
) -> Result<HeaderMap, McpError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(ver_val) = HeaderValue::from_str(protocol_ver) {
        headers.insert("mcp-protocol-version", ver_val);
    }
    if let Some(sid) = session_id {
        let sid_val = HeaderValue::from_str(sid)
            .map_err(|_| McpError::Protocol("invalid Mcp-Session-Id header".to_owned()))?;
        headers.insert("mcp-session-id", sid_val);
    }
    if let Some(auth) = auth_header {
        headers.insert(AUTHORIZATION, auth.clone());
    }
    Ok(headers)
}

pub(super) fn truncate_msg(s: &str, max: usize) -> &str {
    if s.len() <= max {
        s
    } else {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}
