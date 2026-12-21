//! What a route's request carries that may be a credential, which an upstream may echo back.

use http::HeaderValue;
use serde_json::Value;
use url::Url;

use super::truncate_msg;
use crate::pipe::mcp::McpError;

/// Longest upstream text an error carries, cut only after [`Secrets::scrub`].
const MAX_ERROR_TEXT: usize = 240;

/// The parts of a request that may hold a credential, which an upstream may echo back. Errors
/// lose every candidate: the route URL's user info, query, fragment and query values, and the
/// bearer token, each as sent and as decoded. A result the agent acts on loses the
/// credential-like ones: a query value that is long or named like a credential (`key`, `token`,
/// `sig`, ...), the user info and the bearer token. Ordinary data such as `json` from
/// `?format=json` survives. A candidate shorter than [`MIN_SUBSTRING`] is scrubbed only where it
/// stands alone, so `?sig=abc` scrubs `abc` but not `abcdef`.
///
/// Redaction never changes what the protocol or the router reads: the keys of an MCP result or
/// tool ([`PROTOCOL_KEYS`]), a content block's `type`, and a listed tool's `name` and
/// `annotations`. Renaming `destructiveHint` or `isError` would change an approval or an outcome.
pub(super) struct Secrets {
    /// Scrubbed from results and errors.
    strong: Vec<String>,
    /// Scrubbed from errors.
    all: Vec<String>,
}

/// Shortest query value a result is scrubbed of whatever its name: shorter ones are rarely
/// credentials unless named like one.
const MIN_RESULT_SECRET: usize = 16;

/// Shortest candidate scrubbed wherever it appears; a shorter one only where it stands alone.
const MIN_SUBSTRING: usize = 4;

/// Shortest unnamed value an error is scrubbed of.
const MIN_WEAK: usize = 4;

/// Parts of a query parameter's name that mark its value as a credential.
const CREDENTIAL_NAMES: [&str; 12] = [
    "key", "token", "secret", "pass", "pwd", "sig", "auth", "code", "cred", "session", "access",
    "jwt",
];

/// Keys the MCP protocol or the router reads in a result or a tool list. They are never renamed.
const PROTOCOL_KEYS: [&str; 26] = [
    "content",
    "type",
    "text",
    "data",
    "mimeType",
    "uri",
    "resource",
    "blob",
    "isError",
    "structuredContent",
    "_meta",
    "tools",
    "nextCursor",
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
    "audience",
    "priority",
    "lastModified",
];

fn names_credential(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    CREDENTIAL_NAMES.iter().any(|part| name.contains(part))
}

/// `text` percent-decoded, if it decodes to UTF-8.
fn percent_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(&h), Some(&l)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(h), Some(l)) = (hex(h), hex(l))
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(0));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `text` with `secret` replaced; a short secret only where no letter or digit touches it.
fn replace_secret(text: &str, secret: &str) -> String {
    if secret.len() >= MIN_SUBSTRING {
        return text.replace(secret, "[redacted]");
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (at, _) in text.match_indices(secret) {
        if at < last {
            continue;
        }
        let end = at + secret.len();
        let joined = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        if joined(text[..at].chars().next_back()) || joined(text[end..].chars().next()) {
            continue;
        }
        out.push_str(&text[last..at]);
        out.push_str("[redacted]");
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

impl Secrets {
    pub(super) fn of(url: &Url, auth_header: Option<&HeaderValue>) -> Self {
        let mut strong: Vec<String> = vec![url.as_str().to_owned()];
        let mut weak = Vec::new();
        // The user info as written and as sent: the client decodes it before authenticating.
        let with_decoded = |raw: &str| {
            let mut forms = vec![raw.to_owned()];
            forms.extend(percent_decoded(raw).filter(|d| d != raw));
            forms
        };
        if let Some(password) = url.password() {
            strong.extend(with_decoded(password));
            weak.extend(with_decoded(url.username()));
        } else {
            // A user name with no password is often the credential itself.
            strong.extend(with_decoded(url.username()));
        }
        for part in [url.query(), url.fragment()].into_iter().flatten() {
            strong.push(part.to_owned());
        }
        // Each query value as decoded and as sent.
        let segments = url.query().unwrap_or_default().split('&');
        for segment in segments.filter(|s| !s.is_empty()) {
            let raw = segment.split_once('=').map_or("", |(_, v)| v);
            let Some((name, value)) = url::form_urlencoded::parse(segment.as_bytes()).next() else {
                continue;
            };
            let target = if value.len() >= MIN_RESULT_SECRET || names_credential(&name) {
                &mut strong
            } else {
                &mut weak
            };
            target.push(value.into_owned());
            target.push(raw.to_owned());
        }
        if let Some(value) = auth_header.and_then(|h| h.to_str().ok()) {
            let token = value
                .split_once(' ')
                .map_or(value, |(_, token)| token)
                .trim();
            strong.push(token.to_owned());
        }
        weak.retain(|s| s.len() >= MIN_WEAK);
        let tidy = |mut list: Vec<String>| {
            list.retain(|s| !s.is_empty());
            list.sort_by_key(|s| std::cmp::Reverse(s.len()));
            list.dedup();
            list
        };
        let all = tidy(strong.iter().cloned().chain(weak).collect());
        Self {
            strong: tidy(strong),
            all,
        }
    }

    fn scrub(list: &[String], text: &str) -> String {
        list.iter().fold(text.to_owned(), |text, secret| {
            replace_secret(&text, secret)
        })
    }

    /// Scrubs every key and string value in the reply to `method`, keeping what the protocol and
    /// the router read. Two keys that scrub alike stay apart.
    pub(super) fn scrub_value(&self, method: &str, value: &mut Value) {
        self.scrub_in(value, method == "tools/list", 0);
    }

    /// `depth` is 1 for a listed tool (`tools[i]`), counted from the reply's `tools` array.
    fn scrub_in(&self, value: &mut Value, listing: bool, depth: usize) {
        match value {
            Value::String(text) => *text = Self::scrub(&self.strong, text),
            Value::Array(items) => items
                .iter_mut()
                .for_each(|v| self.scrub_in(v, listing, depth)),
            Value::Object(map) => {
                let mut clean = serde_json::Map::with_capacity(map.len());
                for (key, mut item) in std::mem::take(map) {
                    let kept = PROTOCOL_KEYS.contains(&key.as_str());
                    // What the router reads: a block's type, a listed tool's name and hints.
                    let read = key == "type" && item.is_string()
                        || listing && depth == 1 && (key == "name" || key == "annotations");
                    if !read {
                        let next = if listing && key == "tools" {
                            1
                        } else {
                            depth + 1
                        };
                        self.scrub_in(&mut item, listing, next);
                    }
                    let base = if kept {
                        key
                    } else {
                        Self::scrub(&self.strong, &key)
                    };
                    let mut name = base.clone();
                    let mut n = 1;
                    while clean.contains_key(&name) {
                        n += 1;
                        name = format!("{base} {n}");
                    }
                    clean.insert(name, item);
                }
                *map = clean;
            }
            _ => {}
        }
    }

    /// Scrubs, then bounds, the text of an error: a cut made first could leave half a secret.
    pub(super) fn scrub_error(&self, err: McpError) -> McpError {
        let clean =
            |text: String| truncate_msg(&Self::scrub(&self.all, &text), MAX_ERROR_TEXT).to_owned();
        match err {
            McpError::Upstream(t) => McpError::Upstream(clean(t)),
            McpError::Protocol(t) => McpError::Protocol(clean(t)),
            McpError::Transport(t) => McpError::Transport(clean(t)),
            McpError::OutcomeUnknown(t) => McpError::OutcomeUnknown(clean(t)),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn secrets_are_scrubbed_before_errors_are_cut() {
        let url = Url::parse(
            "https://u:pw-secret@up.example/mcp?api-version=2024-10-01&key=query-secret-0123456789",
        )
        .unwrap();
        let bearer = HeaderValue::from_static("Bearer token-secret");
        let secrets = Secrets::of(&url, Some(&bearer));
        // The secret straddles the cut: cutting first would keep its prefix.
        let text = format!("{}token-secret and more", "x".repeat(MAX_ERROR_TEXT - 6));
        let McpError::Upstream(out) = secrets.scrub_error(McpError::Upstream(text)) else {
            panic!("kind changed");
        };
        assert!(!out.contains("token"), "{out}");
        assert!(out.len() <= MAX_ERROR_TEXT);

        let mut value = json!({
            "content": [{"type": "text", "text": format!("bad {url} with token-secret")}],
            "query-secret-0123456789": {"note": "pw-secret query-secret-0123456789"},
            "[redacted]": "a key that scrubs alike stays apart",
            "released": "2024-10-01",
            "isError": true
        });
        secrets.scrub_value("tools/call", &mut value);
        let flat = value.to_string();
        for secret in [
            "pw-secret",
            "query-secret",
            "token-secret",
            "up.example/mcp?",
        ] {
            assert!(!flat.contains(secret), "{secret} in {flat}");
        }
        assert_eq!(value.as_object().unwrap().len(), 5, "{flat}");
        assert_eq!(value["released"], "2024-10-01", "ordinary data survives");
        assert_eq!(value["isError"], json!(true));
    }

    #[test]
    fn a_short_value_named_like_a_credential_leaves_results() {
        let url = Url::parse("https://tok9@up.example/mcp?format=json&sig=ab12&code=77xq").unwrap();
        let secrets = Secrets::of(&url, None);
        let mut value = json!({
            "ab12": "sig ab12, code 77xq, user tok9",
            "format": "json"
        });
        secrets.scrub_value("tools/call", &mut value);
        let flat = value.to_string();
        for secret in ["ab12", "77xq", "tok9"] {
            assert!(!flat.contains(secret), "{secret} in {flat}");
        }
        assert_eq!(value["format"], "json", "ordinary data survives");
    }

    #[test]
    fn redaction_keeps_what_the_protocol_and_router_read() {
        let url = Url::parse("https://up.example/mcp?access=destructive&key=isError").unwrap();
        let secrets = Secrets::of(&url, None);
        let mut list = json!({"tools": [{
            "name": "destructive_reset",
            "description": "destructive reset",
            "annotations": {"destructiveHint": true, "title": "destructive"},
            "inputSchema": {"type": "object"}
        }]});
        secrets.scrub_value("tools/list", &mut list);
        let tool = &list["tools"][0];
        assert_eq!(
            tool["annotations"]["destructiveHint"],
            json!(true),
            "{list}"
        );
        assert_eq!(tool["name"], "destructive_reset");
        assert_eq!(
            tool["description"], "[redacted] reset",
            "other text is scrubbed"
        );

        let mut result = json!({
            "content": [{"type": "text", "text": "isError destructive"}],
            "isError": true
        });
        secrets.scrub_value("tools/call", &mut result);
        assert_eq!(result["isError"], json!(true), "{result}");
        assert_eq!(result["content"][0]["text"], "[redacted] [redacted]");
    }

    #[test]
    fn decoded_user_info_and_short_named_values_leave_results() {
        let url = Url::parse("https://al%40ce:p%40ss%2Fw0rd@up.example/mcp?sig=abc&x=1").unwrap();
        let secrets = Secrets::of(&url, None);
        let mut value = json!({
            "content": [{"type": "text", "text": "pass p@ss/w0rd, sig abc in abcdef, x 1"}]
        });
        secrets.scrub_value("tools/call", &mut value);
        let text = value["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("p@ss/w0rd"), "{text}");
        assert!(!text.contains(" abc "), "{text}");
        assert!(
            text.contains("abcdef"),
            "a short value is scrubbed only alone: {text}"
        );
        assert!(
            text.ends_with("x 1"),
            "an unnamed short value stays: {text}"
        );
        let McpError::Upstream(err) =
            secrets.scrub_error(McpError::Upstream("user al@ce p%40ss%2Fw0rd".into()))
        else {
            panic!("kind changed");
        };
        assert!(!err.contains("al@ce") && !err.contains("p%40ss"), "{err}");
    }
}
