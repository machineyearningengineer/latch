//! Reading an HTTP MCP response body on a silence window, never a total deadline.

use std::time::Duration;

use serde_json::Value;

use super::secrets::Secrets;
use crate::pipe::mcp::MAX_UPSTREAM_MESSAGE;
use crate::pipe::mcp::protocol::parse_sse_events;
use crate::pipe::mcp::{progress, reports_progress};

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
/// else it sends, keep-alives included, does not count as being heard from. With `forward`, a
/// call's progress goes on to the agent, scrubbed of the route's credentials first.
pub(super) async fn read_body(
    resp: &mut reqwest::Response,
    streamed: bool,
    id: u64,
    silence: Duration,
    forward: Option<&Secrets>,
) -> Result<String, BodyError> {
    let mut bytes = Vec::new();
    let mut heard = tokio::time::Instant::now();
    let source = progress::source();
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
            let Ok(mut msg) = serde_json::from_str::<Value>(event.data.trim()) else {
                continue;
            };
            if reports_progress(&msg, id) {
                heard = tokio::time::Instant::now();
                if let Some(secrets) = forward
                    && let Some(params) = msg.get_mut("params")
                    && secrets
                        .scrub_value("notifications/progress", params)
                        .is_ok()
                {
                    progress::upstream(&msg, source);
                }
            }
            // Nothing after the answer is the call's.
            if msg.get("id").and_then(Value::as_u64) == Some(id)
                && (msg.get("result").is_some() || msg.get("error").is_some())
            {
                answered = true;
                break;
            }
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;

    /// Reads `events` as an SSE answer to request 1, collecting the progress the agent hears.
    async fn heard(events: &[Value], forward: Option<&Secrets>) -> Vec<Value> {
        let body: String = events.iter().map(|e| format!("data: {e}\n\n")).collect();
        let mut resp = reqwest::Response::from(http::Response::new(body));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&sent);
        let reporter = progress::Reporter::new(move |v, _| into.lock().unwrap().push(v));
        let read = read_body(&mut resp, true, 1, Duration::from_secs(5), forward);
        assert!(progress::scope(Some(reporter), read).await.is_ok());
        sent.lock().unwrap().clone()
    }

    fn note(progress: u64, message: &str) -> Value {
        json!({"jsonrpc": "2.0", "method": "notifications/progress",
            "params": {"progressToken": 1, "progress": progress, "message": message}})
    }

    /// An upstream echoing its route's credential in progress never shows it to the agent,
    /// not even cut short where the message is bounded.
    #[tokio::test]
    async fn progress_never_carries_a_route_credential() {
        let secret = "sk-test-SECRETVALUE12345";
        let url = url::Url::parse(&format!("https://example.com/mcp?key={secret}")).unwrap();
        let secrets = Secrets::of(&url, None);
        let message = format!("{}{secret} done", "a".repeat(500));
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        let sent = heard(&[note(1, &message), answer], Some(&secrets)).await;
        assert_eq!(sent.len(), 1);
        let shown = sent[0]["message"].as_str().unwrap();
        assert!(!shown.contains("sk-test"), "{shown}");
    }

    /// Progress after the answer, even in the same chunk, is not the call's.
    #[tokio::test]
    async fn nothing_after_the_answer_is_forwarded() {
        let secrets = Secrets::of(&url::Url::parse("https://example.com/mcp").unwrap(), None);
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        let sent = heard(&[note(1, "a"), answer, note(2, "late")], Some(&secrets)).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        // Without `forward`, as for a listing, nothing is forwarded at all.
        let sent = heard(&[note(1, "a"), json!({"id": 1, "result": {}})], None).await;
        assert!(sent.is_empty());
    }
}
