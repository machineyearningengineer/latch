//! Sends a request to a Hub so that one which may be a tool call is held to its route's rules.
//!
//! A Hub up to 0.4.0 holds no raw call to them. So whatever may be one goes to a path which only
//! a later Hub knows. What a Hub said before is never relied on, as it may have been put back to
//! an older version since.

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use latch_kernel::brand::APP_NAME;
use serde_json::Value;

use super::{HubH2Client, PairedHubSession, TunnelError};
use crate::compat::{HEADER_TOOL_RULES, HUB_CALL_PATH, HUB_UP_PATH, version_in};
use crate::pipe::tool_calls::{Looks, Refused, looks};
use crate::tool_rules::is_mcp;

pub(super) struct Sender<'a> {
    pub(super) hub: &'a PairedHubSession,
    pub(super) key: &'a SigningKey,
    pub(super) chain: &'a str,
    pub(super) route: &'a str,
}

fn failed(e: &TunnelError) -> Refused {
    (StatusCode::BAD_GATEWAY, e.to_string())
}

impl Sender<'_> {
    pub(super) async fn send(
        &self,
        client: &mut HubH2Client,
        method: Method,
        route_path: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Response<Incoming>, Refused> {
        let query = route_path.split_once('?').map(|(_, query)| query);
        let looks = looks(query, &headers, &body);
        let body = (!body.is_empty()).then_some(body);
        if looks != Looks::Harmless {
            let at = format!("{HUB_CALL_PATH}{route_path}");
            let (method, headers, body) = (method.clone(), headers.clone(), body.clone());
            let resp = client
                .send_dpop_request(self.key, self.chain, method, &at, body, headers)
                .await
                .map_err(|e| failed(&e))?;
            if resp.status() != StatusCode::NOT_FOUND
                || resp.headers().contains_key(HEADER_TOOL_RULES)
            {
                return Ok(resp);
            }
            if looks == Looks::Call || self.has_tools(client).await? {
                let (alias, version) = (&self.hub.alias, version_in(resp.headers()));
                let why = format!(
                    "the request was not sent: it may be a tool call, and hub '{alias}' runs {APP_NAME} {version}, which does not hold those to their rules. Update {APP_NAME} there"
                );
                return Err((StatusCode::FORBIDDEN, why));
            }
        }
        let at = format!("{HUB_UP_PATH}{route_path}");
        client
            .send_dpop_request(self.key, self.chain, method, &at, body, headers)
            .await
            .map_err(|e| failed(&e))
    }

    /// Whether the older Hub at the end of this connection says that the route has tools.
    async fn has_tools(&self, client: &mut HubH2Client) -> Result<bool, Refused> {
        let (at, none) = ("/v1/meta/pull", HeaderMap::new());
        let resp = client
            .send_dpop_request(self.key, self.chain, Method::GET, at, None, none)
            .await
            .map_err(|e| failed(&e))?;
        let unknown = || {
            let why = "the request was not sent: the hub did not say whether its route has tools";
            (StatusCode::BAD_GATEWAY, why.to_owned())
        };
        let body = resp.into_body().collect().await.map_err(|_| unknown())?;
        let said: Value = serde_json::from_slice(&body.to_bytes()).map_err(|_| unknown())?;
        let routes = said["routes"].as_array().ok_or_else(unknown)?;
        let route = routes.iter().find(|r| r["key"] == self.route);
        let route = route.ok_or_else(unknown)?;
        let text = |name: &str| route[name].as_str().unwrap_or_default();
        let blocked = route["blocked_tools"].as_array();
        Ok(blocked.is_some_and(|b| !b.is_empty()) || is_mcp(None, text("kind"), text("url")))
    }
}
