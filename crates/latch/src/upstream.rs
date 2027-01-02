//! Upstream HTTP transport boundary requiring an unforgeable [`AuthorizedHop`].
//!
//! Both the local loopback HTTP proxy (`pipe/http_proxy`) and the Remote Hub proxy (`hub/proxy`)
//! MUST dispatch outbound requests exclusively through [`AuthorizedHttpClient::build_request`],
//! making unauthorized upstream HTTP requests unrepresentable at compile time.
//!
//! The MCP pipe (`pipe/mcp/http`) sends through [`AuthorizedHttpClient::mcp_call`], which needs
//! the call's hop, and [`AuthorizedHttpClient::mcp_control`], for the few messages that run no
//! tool and so have no hop: [`McpControl`] names each of them.

mod own_query;

use std::collections::HashSet;
use std::time::Duration;

use http::StatusCode;
use latch_kernel::{AuthorizedHop, RequestTarget, query_name_readings};
use serde::Serialize;
use serde_json::Value;
use url::Url;

pub(crate) use self::own_query::OwnQuery;
use crate::crypto::CustodyError;
use crate::safe_http::{build_safe_client_without_deadline, build_safe_streaming_client};

/// How long an upstream may send nothing before latch ends the request, on a laptop and on a Hub.
pub(crate) const UPSTREAM_SILENCE: Duration = Duration::from_secs(300);

/// An MCP message latch sends on its own account. None of them runs a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpControl {
    Initialize,
    Initialized,
    ListTools,
    /// Ends the wait for a call that was authorized and sent.
    Cancelled,
}

impl McpControl {
    pub(crate) const fn method(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::Initialized => "notifications/initialized",
            Self::ListTools => "tools/list",
            Self::Cancelled => "notifications/cancelled",
        }
    }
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

/// SSRF-hardened upstream HTTP client whose sole request builder requires a kernel-minted
/// [`AuthorizedHop`].
#[derive(Debug, Clone)]
pub struct AuthorizedHttpClient {
    inner: reqwest::Client,
}

impl AuthorizedHttpClient {
    /// Builds an SSRF-hardened HTTP/2 client (no redirects, no ambient proxy, TLS 1.2+ rustls).
    /// A request may last as long as its upstream is never silent for `silence`.
    pub fn new(silence: Duration) -> Result<Self, CustodyError> {
        Ok(Self {
            inner: build_safe_streaming_client(silence)?,
        })
    }

    /// Constructs an outbound request strictly bound to a verified [`AuthorizedHop`].
    pub fn build_request<'frame>(
        &self,
        hop: &AuthorizedHop<'frame>,
        method: reqwest::Method,
        url: Url,
    ) -> reqwest::RequestBuilder {
        if let RequestTarget::Http {
            method: hop_method, ..
        } = &hop.frame().target
        {
            debug_assert_eq!(
                method.as_str(),
                hop_method.as_str(),
                "outbound HTTP method must match AuthorizedHop frame method"
            );
        }
        self.inner.request(method, url)
    }

    /// Like [`Self::new`] with no deadline on a whole request; the caller bounds silence.
    pub(crate) fn without_deadline() -> Result<Self, CustodyError> {
        Ok(Self {
            inner: build_safe_client_without_deadline()?,
        })
    }

    /// The `tools/call` that `hop` authorizes, as request `id`. `None` if `params` name another
    /// tool or carry other arguments than the ones authorized.
    pub(crate) fn mcp_call(
        &self,
        hop: &AuthorizedHop<'_>,
        url: Url,
        id: u64,
        params: Option<Value>,
    ) -> Option<reqwest::RequestBuilder> {
        let RequestTarget::McpTool { tool, .. } = &hop.frame().target else {
            return None;
        };
        let asked = params.as_ref()?;
        let arguments = serde_json::to_vec(asked.get("arguments")?).ok()?;
        if asked.get("name")?.as_str()? != tool.as_str()
            || arguments != hop.frame().canonical_payload
        {
            return None;
        }
        let call = JsonRpcRequest::new(id, "tools/call", params);
        Some(self.inner.post(url).json(&call))
    }

    /// A message that runs no tool: request `id`, or a notification without one.
    pub(crate) fn mcp_control(
        &self,
        message: McpControl,
        url: Url,
        id: Option<u64>,
        params: Option<Value>,
    ) -> reqwest::RequestBuilder {
        let post = self.inner.post(url);
        match id {
            Some(id) => post.json(&JsonRpcRequest::new(id, message.method(), params)),
            None => post.json(&JsonRpcNotification::new(message.method(), params)),
        }
    }
}

/// The URL of a route, if it can be read and names a host.
pub(crate) fn base_url(url: &str) -> Option<Url> {
    Url::parse(url).ok().filter(Url::has_host)
}

/// The URL for a request to `path` on the route `key` at `base`. Without a host in `base`, the first
/// part of `path` would be read as one. A query in `base` is sent with every request, before the
/// request's own, and a request to `/` then goes to `base` as it is, as in `latch mcp`.
pub(crate) fn join_url(
    key: &str,
    base: &str,
    path: &str,
    query: Option<&str>,
) -> Result<Url, (StatusCode, String)> {
    let unreadable = || {
        let why = format!("the URL of route '{key}' can't be read; correct it in the config");
        (StatusCode::BAD_GATEWAY, why)
    };
    let read = base_url(base).ok_or_else(unreadable)?;
    let own = read.query().unwrap_or_default();
    let at = base.split(['?', '#']).next().unwrap_or(base);
    let mut url = if path == "/" && !own.is_empty() {
        at.to_owned()
    } else {
        format!("{}{path}", at.trim_end_matches('/'))
    };
    let query = match query {
        None | Some("") if !own.is_empty() => Some(own.to_owned()),
        Some(query) if !own.is_empty() => {
            if let Some(name) = set_by_both(own, query) {
                let why = format!(
                    "the request was not sent: it has '{name}' in its query, and the URL of route '{key}' sets it already"
                );
                return Err((StatusCode::BAD_REQUEST, why));
            }
            Some(format!("{own}&{query}"))
        }
        query => query.map(str::to_owned),
    };
    if let Some(query) = query {
        url = format!("{url}?{query}");
    }
    Url::parse(&url).map_err(|_| unreadable())
}

/// A parameter of `query` that `own` has too. A server may take either, and the route's own may be
/// a limit. Names are compared as argument rules compare them, and some servers split on `;` too.
fn set_by_both(own: &str, query: &str) -> Option<String> {
    let names = |query: &str| -> Vec<[String; 3]> {
        let split = query.contains(';').then(|| query.replace(';', "&"));
        let queries = [Some(query), split.as_deref()].into_iter().flatten();
        let pairs = queries.flat_map(|query| url::form_urlencoded::parse(query.as_bytes()));
        pairs.map(|(name, _)| query_name_readings(&name)).collect()
    };
    let own: HashSet<String> = names(own).into_iter().flatten().collect();
    let mut names = names(query).into_iter();
    let [name, ..] = names.find(|name| name.iter().any(|name| own.contains(name)))?;
    Some(name)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::collections::BTreeSet;

    use ed25519_dalek::SigningKey;
    use latch_kernel::{
        EvalContext, LeaseChain, LeaseId, PublicKeyBytes, RequestFrame, RootGrant, RootGrantSpec,
        RouteKey, RouteScope, ToolName, authorize_hop,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn a_request_never_names_the_host_its_route_lacks() {
        for base in [
            "https://",
            "https:",
            "https:///",
            "https:////",
            "http://\\",
            "",
            "a.example",
        ] {
            let refused = join_url("web", base, "/evil.example/x", None)
                .unwrap_err()
                .1;
            assert!(refused.contains("'web' can't be read"), "{base}: {refused}");
        }
        for (base, query, url) in [
            ("https://a.example", None, "https://a.example/b/x"),
            (
                "https://a.example/",
                Some("c=d"),
                "https://a.example/b/x?c=d",
            ),
            (
                "http://a.example:81/v1//",
                None,
                "http://a.example:81/v1/b/x",
            ),
            ("https:a.example", None, "https://a.example/b/x"),
        ] {
            let joined = join_url("web", base, "/b/x", query).unwrap();
            assert_eq!(joined.as_str(), url);
        }
    }

    #[test]
    fn a_routes_own_query_is_sent_with_every_request() {
        for (base, path, query, url) in [
            ("https://a.example/m?k", "/", None, "/m?k"),
            ("https://a.example/m?k", "/", Some(""), "/m?k"),
            (
                "https://a.example/m/?k=1#f",
                "/",
                Some("c=d"),
                "/m/?k=1&c=d",
            ),
            ("https://a.example/m/?k=a/b?c", "/x", None, "/m/x?k=a/b?c"),
            ("https://a.example?k=1&", "/x/", Some("c"), "/x/?k=1&&c"),
            ("https://a.example?k", "/", None, "/?k"),
            // Without one, the path is put at the end.
            ("https://a.example/m", "/", None, "/m/"),
            ("https://a.example/m", "/", Some(""), "/m/?"),
            ("https://a.example/m?", "/x", Some("c"), "/m/x?c"),
            ("https://a.example/m#f?k", "/x", None, "/m/x"),
        ] {
            let joined = join_url("web", base, path, query).unwrap();
            let joined = joined.as_str().strip_prefix("https://a.example").unwrap();
            assert_eq!(joined, url, "{base} {path} {query:?}");
        }
        for query in [
            "k=2",
            "c&K",
            "%6B=2",
            "c=d&k",
            "k[]=2",
            "k%5B0%5D=2",
            "c=1;k=2",
            "+k=2",
            "k%20=2",
        ] {
            for base in ["https://a.example/m?k=1", "https://a.example/m?\tk[]=1 "] {
                let (status, why) = join_url("web", base, "/x", Some(query)).unwrap_err();
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert!(why.contains("it has 'k'"), "{query}: {why}");
            }
        }
        // PHP puts `_` for a space, a dot and a `[` that stays open.
        let spellings = [
            "a_b", "a.b", "a%20b", "a+b", "a[b", "A.b[]", "+a_b[0]", "a.b%00c",
        ];
        for own in spellings {
            for name in spellings {
                let base = format!("https://a.example/m?{own}=1");
                let refused = join_url("web", &base, "/x", Some(&format!("c&{name}=2")));
                assert_eq!(
                    refused.unwrap_err().0,
                    StatusCode::BAD_REQUEST,
                    "{own} {name}"
                );
            }
        }
        for (own, name) in [
            ("k%20[0]", "k_[1]"),
            ("k_[1]", "k%20[0]"),
            ("a...", "a_[."),
            ("a.b%20", "a_b%20"),
            ("%09a.b", "%09a_b"),
            ("a;b", "a%3Bb"),
            ("a%3Bb", "a;b"),
        ] {
            let base = format!("https://a.example/m?{own}=1");
            join_url("web", &base, "/x", Some(name)).unwrap_err();
        }
        // PHP tells these apart.
        let base = "https://a.example/m?date_range[from]=1";
        join_url("web", base, "/x", Some("date[range_from]=2")).unwrap();
        // Only the name counts.
        for query in ["kk=1", "c=k", "c[k]=1", "c=1;d=k", "k.c=1", "c_k", "k-"] {
            join_url("web", "https://a.example/m?k=1", "/x", Some(query)).unwrap();
        }
        for base in ["https://?k=/a.example", "https:?k", "https://#a.example"] {
            let refused = join_url("web", base, "/evil.example/x", None)
                .unwrap_err()
                .1;
            assert!(refused.contains("'web' can't be read"), "{base}: {refused}");
        }
    }

    /// The body of a request the client built.
    fn body(request: reqwest::RequestBuilder) -> Value {
        let request = request.build().unwrap();
        serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap()
    }

    /// Only the tool and arguments a hop authorized go out as a call.
    #[test]
    fn an_mcp_call_is_the_one_its_hop_authorizes() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let pk = PublicKeyBytes(key.verifying_key().to_bytes());
        let id = LeaseId([1; 16]);
        let root = RootGrant::mint(
            &key,
            RootGrantSpec {
                root_lease_id: id,
                jti: id,
                holder_pk: pk,
                expires_at_ms: 10,
                budget_micros: None,
                routes: RouteScope::All,
                read_only_only: false,
                needs: BTreeSet::new(),
            },
        );
        let lease = LeaseChain::from_root(root).verify(&pk, &pk, 1, |_, _| false);
        let route = RouteKey::parse("demo").unwrap();
        let config: crate::config::UserConfig =
            toml::from_str("[routes.demo]\nkind = \"http\"\n").unwrap();
        let policy = config.routes["demo"].compile_policy(&route, None);
        let payload = br#"{"to":"a"}"#;
        let target = RequestTarget::McpTool {
            route,
            tool: ToolName::parse("send").unwrap(),
            annotations: Default::default(),
        };
        let frame = RequestFrame::new(target, payload);
        let ctx = EvalContext::default();
        let hop = authorize_hop(&lease.unwrap(), &policy, None, &frame, &ctx, None).unwrap();

        let client = AuthorizedHttpClient::without_deadline().unwrap();
        let url = Url::parse("https://mcp.example/").unwrap();
        let call = |params: Value| client.mcp_call(&hop, url.clone(), 1, Some(params));
        let sent =
            body(call(json!({"name": "send", "arguments": {"to": "a"}, "_meta": {}})).unwrap());
        assert_eq!(
            (&sent["method"], &sent["id"]),
            (&json!("tools/call"), &json!(1))
        );
        assert!(call(json!({"name": "delete", "arguments": {"to": "a"}})).is_none());
        assert!(call(json!({"name": "send", "arguments": {"to": "b"}})).is_none());
        assert!(call(json!({"name": "send"})).is_none());
        assert!(client.mcp_call(&hop, url.clone(), 1, None).is_none());

        let listing = client.mcp_control(McpControl::ListTools, url.clone(), Some(2), None);
        assert_eq!(body(listing)["method"], "tools/list");
        let cancel = body(client.mcp_control(McpControl::Cancelled, url, None, Some(json!({}))));
        assert_eq!(cancel["method"], "notifications/cancelled");
        assert!(cancel.get("id").is_none());
    }
}
