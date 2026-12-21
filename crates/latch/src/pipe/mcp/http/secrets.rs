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
/// bearer token. A result the agent acts on loses the credential-like ones, in keys and values:
/// a query value that is long or named like a credential (`key`, `token`, `sig`, ...). Ordinary
/// data such as `json` from `?format=json` survives.
pub(super) struct Secrets {
    /// Scrubbed from results and errors.
    strong: Vec<String>,
    /// Scrubbed from errors.
    all: Vec<String>,
}

/// Shortest query value a result is scrubbed of whatever its name: shorter ones are rarely
/// credentials unless named like one.
const MIN_RESULT_SECRET: usize = 16;

/// Parts of a query parameter's name that mark its value as a credential.
const CREDENTIAL_NAMES: [&str; 12] = [
    "key", "token", "secret", "pass", "pwd", "sig", "auth", "code", "cred", "session", "access",
    "jwt",
];

fn names_credential(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    CREDENTIAL_NAMES.iter().any(|part| name.contains(part))
}

impl Secrets {
    pub(super) fn of(url: &Url, auth_header: Option<&HeaderValue>) -> Self {
        let mut strong: Vec<String> = vec![url.as_str().to_owned()];
        let mut weak = Vec::new();
        strong.extend(url.password().map(str::to_owned));
        if url.password().is_none() {
            // A user name with no password is often the credential itself.
            strong.push(url.username().to_owned());
        } else {
            weak.push(url.username().to_owned());
        }
        for part in [url.query(), url.fragment()].into_iter().flatten() {
            strong.push(part.to_owned());
        }
        for (name, value) in url.query_pairs() {
            if value.len() >= MIN_RESULT_SECRET || names_credential(&name) {
                strong.push(value.into_owned());
            } else {
                weak.push(value.into_owned());
            }
        }
        if let Some(value) = auth_header.and_then(|h| h.to_str().ok()) {
            let token = value
                .split_once(' ')
                .map_or(value, |(_, token)| token)
                .trim();
            strong.push(token.to_owned());
        }
        let tidy = |mut list: Vec<String>| {
            list.retain(|s| s.len() >= 4);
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
            text.replace(secret.as_str(), "[redacted]")
        })
    }

    /// Scrubs every key and string value in a result. Two keys that scrub alike stay apart.
    pub(super) fn scrub_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = Self::scrub(&self.strong, text),
            Value::Array(items) => items.iter_mut().for_each(|v| self.scrub_value(v)),
            Value::Object(map) => {
                let mut clean = serde_json::Map::with_capacity(map.len());
                for (key, mut item) in std::mem::take(map) {
                    self.scrub_value(&mut item);
                    let base = Self::scrub(&self.strong, &key);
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
        secrets.scrub_value(&mut value);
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
        secrets.scrub_value(&mut value);
        let flat = value.to_string();
        for secret in ["ab12", "77xq", "tok9"] {
            assert!(!flat.contains(secret), "{secret} in {flat}");
        }
        assert_eq!(value["format"], "json", "ordinary data survives");
    }
}
