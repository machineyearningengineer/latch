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
        let searched = bytes.len();
        bytes.extend_from_slice(&chunk);
        if bytes.len() > MAX_UPSTREAM_MESSAGE {
            return Err(BodyError::TooLarge);
        }
        if !streamed {
            continue;
        }
        let Some(end) = last_event_end(&bytes, seen, searched) else {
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

/// The end of the last whole event in `bytes` from `seen` on, just past its blank line. Bytes
/// before `searched` were searched before and held none, so a large event that arrives in many
/// chunks is not searched from its start each time.
fn last_event_end(bytes: &[u8], seen: usize, searched: usize) -> Option<usize> {
    // A blank line, four bytes at most, may have begun in the last three.
    let from = seen.max(searched.saturating_sub(3));
    let new = &bytes[from..];
    #[cfg(test)]
    tests::SEARCHED.with(|n| n.set(n.get() + new.len()));
    let lf = new.windows(2).rposition(|w| w == b"\n\n").map(|i| i + 2);
    let crlf = new
        .windows(4)
        .rposition(|w| w == b"\r\n\r\n")
        .map(|i| i + 4);
    lf.max(crlf).map(|end| from + end)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;

    thread_local! {
        /// How many bytes this thread's searches for the end of an event have covered.
        pub(super) static SEARCHED: Cell<usize> = const { Cell::new(0) };
    }

    /// Reads `events` as an SSE answer to request 1, collecting the progress the agent hears.
    async fn heard(events: &[Value], forward: Option<&Secrets>) -> Vec<Value> {
        let body: String = events.iter().map(|e| format!("data: {e}\n\n")).collect();
        read(&[body.as_bytes()], forward).await.1
    }

    /// Reads an SSE answer to request 1 that arrives in `chunks`: its body, and the progress
    /// the agent hears.
    async fn read(chunks: &[&[u8]], forward: Option<&Secrets>) -> (String, Vec<Value>) {
        let chunks: Vec<_> = chunks
            .iter()
            .map(|c| Ok::<_, std::io::Error>(c.to_vec()))
            .collect();
        let body = reqwest::Body::wrap_stream(futures_util::stream::iter(chunks));
        let mut resp = reqwest::Response::from(http::Response::new(body));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&sent);
        let reporter = progress::Reporter::new(move |v, _| into.lock().unwrap().push(v));
        let read = read_body(&mut resp, true, 1, Duration::from_secs(5), forward);
        let Ok(body) = progress::scope(Some(reporter), read).await else {
            panic!("the body was not read");
        };
        (body, sent.lock().unwrap().clone())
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

    /// Searching only what is new finds the same event ends, chunk by chunk, as searching
    /// everything since the last event: every text of up to seven bytes, cut in every way.
    #[test]
    fn an_event_end_is_found_however_the_text_is_cut() {
        for len in 1..=7_u32 {
            for text in 0..3_usize.pow(len) {
                let text: Vec<u8> = (0..len)
                    .map(|i| b"\r\nx"[text / 3_usize.pow(i) % 3])
                    .collect();
                // Bit `i` of `cuts` ends a chunk after byte `i`.
                for cuts in 0..1_usize << (len - 1) {
                    let (mut seen, mut searched) = (0, 0);
                    for to in 1..=text.len() {
                        if to < text.len() && (cuts >> (to - 1)) & 1 == 0 {
                            continue;
                        }
                        let expected = (seen..=to).rev().find(|&end| {
                            let events = &text[seen..end];
                            events.ends_with(b"\n\n") || events.ends_with(b"\r\n\r\n")
                        });
                        let found = last_event_end(&text[..to], seen, searched);
                        assert_eq!(found, expected, "{text:?} cut {cuts:b}, read to {to}");
                        seen = found.unwrap_or(seen);
                        searched = to;
                    }
                }
            }
        }
    }

    /// The answer ends the body wherever its bytes are cut, its blank line included.
    #[tokio::test]
    async fn the_answer_ends_the_body_wherever_it_is_cut() {
        let secrets = Secrets::of(&url::Url::parse("https://example.com/mcp").unwrap(), None);
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        for blank in ["\n\n", "\r\n\r\n"] {
            let body = format!("data: {}{blank}data: {answer}{blank}", note(1, "a"));
            let late = format!("data: {}{blank}", note(2, "late"));
            for cut in 1..body.len() {
                let (start, rest) = body.as_bytes().split_at(cut);
                let (got, sent) = read(&[start, rest, late.as_bytes()], Some(&secrets)).await;
                assert_eq!(got, body, "cut at {cut}");
                assert_eq!(sent.len(), 1, "cut at {cut}: {sent:?}");
            }
            let mut bytes: Vec<&[u8]> = body.as_bytes().chunks(1).collect();
            bytes.push(late.as_bytes());
            let (got, sent) = read(&bytes, Some(&secrets)).await;
            assert_eq!((got, sent.len()), (body, 1));
        }
    }

    /// Reading a large event costs in line with its size, not its size times its chunks.
    #[tokio::test]
    async fn a_large_event_is_searched_once() {
        let text = "a".repeat(256 * 1024);
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {"text": text}});
        let body = format!("data: {answer}\n\n");
        let chunks: Vec<&[u8]> = body.as_bytes().chunks(1024).collect();
        SEARCHED.set(0);
        let (got, _) = read(&chunks, None).await;
        assert!(got == body, "the body changed");
        let (searched, most) = (SEARCHED.get(), body.len() + 3 * chunks.len());
        assert!(
            (body.len()..=most).contains(&searched),
            "searched {searched} bytes of {}",
            body.len()
        );
    }
}
