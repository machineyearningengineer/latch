//! The lease channel (SEAM C1): reads and negotiates each request, for the adapter of an agent
//! session (`pipe::mcp::stdio`) and for one that connects by itself (`daemon::lease_sock`).
//! [`LeaseIssuer`] decides it.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

use super::leases::{LeaseIssuer, Wanted};
use crate::custody::oauth::now_unix_ms;
use crate::pipe::mcp::session::valid_agent;
use crate::pipe::mcp::stdio::io::{Line, read_line};

const GENERATION: &str = "seam/v1";
const CAPABILITY: &str = "seam.lease";

/// What latch speaks here, in its order.
const CAPABILITIES: [&str; 2] = ["seam.core", CAPABILITY];

/// Longest request line, without its newline (SEAM, Wire).
const MAX_LINE: usize = 1024 * 1024;

/// Who asks on a channel.
pub(crate) enum Asker {
    /// The agent session its process serves, or no session.
    Fronted(Arc<LeaseIssuer>, Option<[u8; 16]>),
    /// A program of this OS user, for the agent it names. It gets one answer per connection.
    Direct(Arc<LeaseIssuer>),
}

/// Answers requests in turn. The first that cannot be read or negotiated closes the channel, as
/// does any answer to a direct caller.
pub(crate) async fn answer(channel: UnixStream, asker: Arc<Asker>) {
    let (read, mut write) = channel.into_split();
    let (mut read, mut partial) = (BufReader::new(read), Vec::new());
    loop {
        let request = match read_line(&mut read, &mut partial, MAX_LINE + 1).await {
            Ok(Line::Whole(line)) => decode(&line),
            Ok(Line::TooLong) => Err("parse.too_large"),
            Ok(Line::Closed) | Err(_) => return,
        };
        // The store is on disk.
        let asker = Arc::clone(&asker);
        let answered = tokio::task::spawn_blocking(move || reply(request, &asker, now_unix_ms()));
        let Ok((reply, open)) = answered.await else {
            return;
        };
        let mut line = reply.to_string();
        line.push('\n');
        if write.write_all(line.as_bytes()).await.is_err() || !open {
            return;
        }
    }
}

/// The reply, and whether the channel stays open for another request.
fn reply(request: Result<LeaseRequest, &'static str>, asker: &Asker, now_ms: i64) -> (Value, bool) {
    let negotiated = request.and_then(|request| {
        if request.generation != GENERATION {
            return Err("meaning.version_mismatch");
        }
        if !request.capabilities.iter().any(|c| c == CAPABILITY) {
            return Err("meaning.no_common_capability");
        }
        Ok(request)
    });
    match negotiated {
        Ok(request) => {
            let id = request.request_id;
            let wanted = Wanted {
                session_key: request.session_key,
                agent: request.agent,
                identities: request.identities,
                scopes: request.scopes,
            };
            let (issued, open) = match asker {
                Asker::Fronted(issuer, session) => {
                    (issuer.issue_fronted(*session, &wanted, now_ms), true)
                }
                Asker::Direct(issuer) => (issuer.issue_direct(&wanted, now_ms), false),
            };
            let reply = match issued {
                Ok(issued) => json!({
                    "type": "lease",
                    "request_id": id,
                    "capabilities": CAPABILITIES
                        .iter()
                        .filter(|c| request.capabilities.iter().any(|asked| asked == *c))
                        .collect::<Vec<_>>(),
                    "lease_id": issued.lease_id,
                    "expires_at_ms": issued.expires_at_ms,
                    "lease": issued.envelope,
                }),
                Err(refused) => {
                    json!({"type": "refused", "request_id": id, "reason": refused.as_str()})
                }
            };
            (reply, open)
        }
        Err(tag) => (
            json!({"type": "error", "tag": tag, "supported": [GENERATION]}),
            false,
        ),
    }
}

/// `LeaseRequest` of `seam/v1`. `latch-seam`, which defines it, is not published, so latch
/// reads it here and its tests hold the two together.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseRequest {
    r#type: String,
    generation: String,
    tool: Tool,
    capabilities: Vec<String>,
    request_id: String,
    session_key: String,
    #[serde(default, deserialize_with = "present")]
    agent: Option<String>,
    #[serde(default, deserialize_with = "present")]
    identities: Option<Vec<String>>,
    scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    version: String,
}

/// A member that may be absent but not null.
fn present<'de, D, T>(from: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(from).map(Some)
}

/// Reads one request strictly: unknown, repeated and null members are refused, and so is any
/// value the contract's patterns do not allow. The error is a SEAM tag.
fn decode(line: &[u8]) -> Result<LeaseRequest, &'static str> {
    if line.strip_suffix(b"\n").unwrap_or(line).len() > MAX_LINE {
        return Err("parse.too_large");
    }
    let shape: Value = serde_json::from_slice(line).map_err(|_| "parse.malformed")?;
    const INVALID: &str = "schema.invalid";
    // Serde would take a struct written as an array.
    if !shape.is_object() || !shape["tool"].is_object() {
        return Err(INVALID);
    }
    let request: LeaseRequest = serde_json::from_slice(line).map_err(|_| INVALID)?;
    let ok = request.r#type == "lease_request"
        && generation(&request.generation)
        && name(&request.tool.name, 32, lower, |c| {
            lower(c) || digit(c) || c == b'-'
        })
        && name(&request.tool.version, 64, version, version)
        && list(&request.capabilities, 0, 64, |c| {
            name(c, 64, lower, |c| {
                lower(c) || digit(c) || b"_.-".contains(&c)
            })
        })
        && name(&request.request_id, 64, opaque, opaque)
        && public_key(&request.session_key)
        && request.agent.as_deref().is_none_or(valid_agent)
        && request.identities.as_deref().is_none_or(|ids| {
            list(ids, 1, 64, |id| {
                let first = |c| lower(c) || digit(c);
                name(id, 63, first, |c| first(c) || c == b'-')
            })
        })
        && list(&request.scopes, 1, 2, |s| s == "act" || s == "observe");
    ok.then_some(request).ok_or(INVALID)
}

fn lower(c: u8) -> bool {
    c.is_ascii_lowercase()
}

fn digit(c: u8) -> bool {
    c.is_ascii_digit()
}

fn version(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b".+-".contains(&c)
}

fn opaque(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-".contains(&c)
}

fn name(text: &str, max: usize, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    text.len() <= max && text.bytes().next().is_some_and(first) && text.bytes().skip(1).all(rest)
}

fn generation(text: &str) -> bool {
    text.strip_prefix("seam/v")
        .is_some_and(|n| name(n, 4, |c| (b'1'..=b'9').contains(&c), digit))
}

/// Canonical unpadded base64url of 32 bytes.
fn public_key(text: &str) -> bool {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    engine.decode(text).is_ok_and(|key| key.len() == 32)
}

/// Between `min` and `max` items, each valid and none twice.
fn list(items: &[String], min: usize, max: usize, valid: impl Fn(&str) -> bool) -> bool {
    let unique: std::collections::BTreeSet<_> = items.iter().collect();
    (min..=max).contains(&items.len())
        && unique.len() == items.len()
        && items.iter().all(|item| valid(item))
}

#[cfg(test)]
#[path = "lease_wire_tests.rs"]
mod tests;
