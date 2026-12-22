//! Reading an HTTP MCP response body on a silence window, never a total deadline.

use std::time::Duration;

use serde_json::Value;

use crate::pipe::mcp::MAX_UPSTREAM_MESSAGE;
use crate::pipe::mcp::progress;
use crate::pipe::mcp::protocol::parse_sse_events;

/// Why a body could not be read whole.
pub(super) enum BodyError {
    /// The silence window passed with neither the answer nor progress on the request.
    Silent,
    /// Longer than [`MAX_UPSTREAM_MESSAGE`].
    TooLarge,
    /// The connection failed; the text names no URL.
    Read(String),
}

/// Reads the body answering request `id`. A plain body must arrive whole within `silence` of
/// its headers. A streamed one (SSE) ends at the event answering `id`, whatever follows it,
/// and may take as long as it needs while it keeps reporting progress on `id`: anything
/// else it sends, keep-alives included, does not count as being heard from.
pub(super) async fn read_body(
    resp: &mut reqwest::Response,
    streamed: bool,
    id: u64,
    silence: Duration,
) -> Result<String, BodyError> {
    let mut bytes = Vec::new();
    let mut heard = tokio::time::Instant::now();
    // Where the events not yet looked at start.
    let mut seen = 0;
    while let Some(chunk) = tokio::time::timeout_at(heard + silence, resp.chunk())
        .await
        .map_err(|_| BodyError::Silent)?
        .map_err(|e| BodyError::Read(e.without_url().to_string()))?
    {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > MAX_UPSTREAM_MESSAGE {
            return Err(BodyError::TooLarge);
        }
        if !streamed {
            continue;
        }
        let Some(end) = last_event_end(&bytes[seen..]).map(|end| seen + end) else {
            continue;
        };
        let events = parse_sse_events(&String::from_utf8_lossy(&bytes[seen..end]));
        seen = end;
        let mut answered = false;
        for event in events {
            let Ok(msg) = serde_json::from_str::<Value>(event.data.trim()) else {
                continue;
            };
            if progress::heard(&msg, id) {
                heard = tokio::time::Instant::now();
            }
            answered |= msg.get("id").and_then(Value::as_u64) == Some(id)
                && (msg.get("result").is_some() || msg.get("error").is_some());
        }
        if answered {
            bytes.truncate(end);
            break;
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The end of the last whole event in `bytes`, just past its blank line.
fn last_event_end(bytes: &[u8]) -> Option<usize> {
    let lf = bytes.windows(2).rposition(|w| w == b"\n\n").map(|i| i + 2);
    let crlf = bytes
        .windows(4)
        .rposition(|w| w == b"\r\n\r\n")
        .map(|i| i + 4);
    lf.max(crlf)
}
