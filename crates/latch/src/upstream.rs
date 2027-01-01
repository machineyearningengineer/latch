//! Upstream HTTP transport boundary requiring an unforgeable [`AuthorizedHop`].
//!
//! Both the local loopback HTTP proxy (`pipe/http_proxy`) and the Remote Hub proxy (`hub/proxy`)
//! MUST dispatch outbound requests exclusively through [`AuthorizedHttpClient::build_request`],
//! making unauthorized upstream HTTP requests unrepresentable at compile time.
//!
//! The MCP pipe (`pipe/mcp/http`) sends through [`AuthorizedHttpClient::mcp_call`], which needs
//! the call's hop, and [`AuthorizedHttpClient::mcp_control`], for the few messages that run no
//! tool and so have no hop: [`McpControl`] names each of them.

use std::time::Duration;

use latch_kernel::{AuthorizedHop, RequestTarget};
use serde::Serialize;
use serde_json::Value;
use url::Url;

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
/// part of `path` would be read as one.
pub(crate) fn join_url(
    key: &str,
    base: &str,
    path: &str,
    query: Option<&str>,
) -> Result<Url, String> {
    let mut url = format!("{}{path}", base.trim_end_matches('/'));
    if let Some(query) = query {
        url = format!("{url}?{query}");
    }
    base_url(base)
        .and_then(|_| Url::parse(&url).ok())
        .ok_or_else(|| format!("the URL of route '{key}' can't be read; correct it in the config"))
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
            let refused = join_url("web", base, "/evil.example/x", None).unwrap_err();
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
