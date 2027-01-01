//! Where a server has people sign in: RFC 9728 and RFC 8414 metadata.

use std::borrow::Cow;
use std::time::Duration;

use latch_kernel::brand::APP_NAME;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::custody::CustodyError;
use crate::custody::http::{client_for, read_limited};
use crate::custody::new_url::shown;

const TIMEOUT: Duration = Duration::from_secs(15);

/// The largest answer that is read, here and from a server's other sign-in endpoints.
pub(super) const MAX_ANSWER: usize = 256 * 1024;

/// Discovered OAuth 2.1 server endpoints pinned to an issuer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredOAuth {
    /// What the server calls itself, if that covers the route's URL (RFC 9728 `resource`).
    pub resource: Option<String>,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    pub client_id_metadata_document_supported: bool,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ProtectedResourceMeta {
    #[serde(default, deserialize_with = "if_well_formed")]
    resource: Option<String>,
    authorization_servers: Option<Vec<String>>,
    scopes_supported: Option<serde_json::Value>,
}

/// A field that login can do without. In the wrong form it is left out, so that it doesn't cost
/// the endpoints beside it.
fn if_well_formed<'de, D, T>(from: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(from)?;
    Ok(serde_json::from_value(value).ok())
}

#[derive(Debug, Deserialize)]
struct AuthServerMeta {
    issuer: Option<String>,
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    #[serde(default, deserialize_with = "if_well_formed")]
    scopes_supported: Option<Vec<String>>,
    #[serde(default)]
    client_id_metadata_document_supported: bool,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// What was at a metadata address.
enum Found<T> {
    It(T),
    /// The server says there is nothing, or has a web page there.
    Nothing,
    /// It could be there: the server could not be asked, or its answer can't be used.
    Unknown,
}

async fn metadata<T: DeserializeOwned>(address: &str, allow_loopback: bool) -> Found<T> {
    let answer = async {
        let url = Url::parse(address).ok()?;
        let client = client_for(&url, TIMEOUT, allow_loopback).await.ok()?;
        client.get(url).send().await.ok()
    };
    let Some(answer) = answer.await else {
        return Found::Unknown;
    };
    if matches!(answer.status().as_u16(), 404 | 405 | 410) {
        return Found::Nothing;
    }
    if !answer.status().is_success() {
        return Found::Unknown;
    }
    let Ok(body) = read_limited(answer, MAX_ANSWER).await else {
        return Found::Unknown;
    };
    match serde_json::from_slice(&body) {
        Ok(found) => Found::It(found),
        Err(_) if body.trim_ascii_start().starts_with(b"<") => Found::Nothing,
        Err(_) => Found::Unknown,
    }
}

/// Discovers OAuth 2.1 metadata for a protected MCP resource URL via RFC 9728 + RFC 8414.
pub async fn discover_oauth(
    resource_url: &str,
    www_authenticate_resource_meta: Option<&str>,
    allow_loopback: bool,
) -> Result<DiscoveredOAuth, CustodyError> {
    look(resource_url, www_authenticate_resource_meta, allow_loopback)
        .await?
        .ok_or_else(|| not_found(resource_url))
}

fn not_found(resource_url: &str) -> CustodyError {
    CustodyError::OAuth(format!(
        "could not discover OAuth metadata for {}",
        shown(resource_url).unwrap_or_else(|| "a URL that can't be read".to_owned())
    ))
}

/// As [`discover_oauth`]. None if the server has no metadata, which is not the same as not finding
/// out.
async fn look(
    resource_url: &str,
    hint: Option<&str>,
    allow_loopback: bool,
) -> Result<Option<DiscoveredOAuth>, CustodyError> {
    let parsed_resource =
        Url::parse(resource_url).map_err(|e| CustodyError::OAuth(format!("invalid URL: {e}")))?;

    // 1. Try RFC 9728 Protected Resource Metadata.
    let mut prm_candidates = Vec::new();
    if let Some(hint) = hint {
        prm_candidates.push(hint.to_owned());
    }
    let origin = parsed_resource.origin().ascii_serialization();
    let path = parsed_resource.path().trim_matches('/');
    if !path.is_empty() {
        prm_candidates.push(format!(
            "{origin}/.well-known/oauth-protected-resource/{path}"
        ));
    }
    prm_candidates.push(format!("{origin}/.well-known/oauth-protected-resource"));

    let mut auth_server_issuer: Option<String> = None;
    let mut prm_scopes: Option<Vec<String>> = None;
    let mut resource = None;
    // Whether anything says that the server may have a sign-in.
    let mut may_have = hint.is_some();

    for candidate in prm_candidates {
        let found = metadata::<ProtectedResourceMeta>(&candidate, allow_loopback).await;
        may_have |= !matches!(found, Found::Nothing);
        if let Found::It(meta) = found {
            if let Some(servers) = meta.authorization_servers
                && let Some(first) = servers.into_iter().next()
            {
                auth_server_issuer = Some(first);
            }
            if let Some(scopes) = meta.scopes_supported {
                // A malformed list still says that the server has its own, so none are asked for
                // rather than all that the sign-in server has. An empty one says nothing.
                prm_scopes = match serde_json::from_value::<Vec<String>>(scopes) {
                    Ok(scopes) => (!scopes.is_empty()).then_some(scopes),
                    Err(_) => Some(Vec::new()),
                };
            }
            if auth_server_issuer.is_some() {
                resource = meta.resource.filter(|r| covers(r, &parsed_resource));
                break;
            }
        }
    }

    let issuer_base = auth_server_issuer.unwrap_or_else(|| origin.clone());
    let issuer_url = Url::parse(&issuer_base)
        .map_err(|e| CustodyError::OAuth(format!("invalid issuer URL: {e}")))?;
    let issuer_origin = issuer_url.origin().ascii_serialization();
    let issuer_path = issuer_url.path().trim_matches('/');

    // 2. Try RFC 8414 Authorization Server Metadata + OIDC fallback.
    let mut as_candidates = Vec::new();
    if !issuer_path.is_empty() {
        as_candidates.push(format!(
            "{issuer_origin}/.well-known/oauth-authorization-server/{issuer_path}"
        ));
        as_candidates.push(format!(
            "{issuer_origin}/.well-known/openid-configuration/{issuer_path}"
        ));
        as_candidates.push(format!(
            "{issuer_origin}/{issuer_path}/.well-known/openid-configuration"
        ));
    }
    as_candidates.push(format!(
        "{issuer_origin}/.well-known/oauth-authorization-server"
    ));
    as_candidates.push(format!("{issuer_origin}/.well-known/openid-configuration"));

    for candidate in as_candidates {
        let found = metadata::<AuthServerMeta>(&candidate, allow_loopback).await;
        may_have |= !matches!(found, Found::Nothing);
        if let Found::It(meta) = found {
            // Prefer resource-scoped PRM scopes over broad authorization-server scopes
            // (e.g., executor-google PRM scopes `mcp offline_access` vs AS `mcp executor desktop offline_access`).
            let scopes = prm_scopes.unwrap_or_else(|| meta.scopes_supported.unwrap_or_default());
            return Ok(Some(DiscoveredOAuth {
                resource,
                issuer: meta.issuer.unwrap_or(issuer_base),
                authorization_endpoint: meta.authorization_endpoint,
                token_endpoint: meta.token_endpoint,
                registration_endpoint: meta.registration_endpoint,
                scopes_supported: scopes,
                client_id_metadata_document_supported: meta.client_id_metadata_document_supported,
                token_endpoint_auth_methods_supported: meta.token_endpoint_auth_methods_supported,
            }));
        }
    }

    if may_have {
        return Err(not_found(resource_url));
    }
    Ok(None)
}

/// Whether `resource`, as a server names itself, is `url` or a parent of it on the same origin.
/// Any other name could ask for a token meant for somewhere else. So could one with a query the
/// URL doesn't have. A name has no user info, nor a fragment (RFC 8707).
///
/// The sign-in server gets the name as it was written. It must be written as `Url` writes it, or
/// that server could read another host in it: to some, `https://a\@b/` is on `b`.
fn covers(resource: &str, url: &Url) -> bool {
    Url::parse(resource).is_ok_and(|r| {
        let parent = r.path().trim_end_matches('/');
        let plain = r.as_str() == resource || r.as_str().strip_suffix('/') == Some(resource);
        plain
            && r.origin() == url.origin()
            && r.username().is_empty()
            && r.password().is_none()
            && r.fragment().is_none()
            && (r.query().is_none() || r.query() == url.query())
            && url
                .path()
                .strip_prefix(parent)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// What a server answers to someone who is not signed in.
#[derive(Default)]
struct Challenge {
    /// From an RFC 9728 `WWW-Authenticate: Bearer ...` header.
    metadata: Option<String>,
    scope: Option<String>,
    /// It lets them in.
    open: bool,
}

async fn challenge(resource_url: &str, allow_loopback: bool) -> Option<Challenge> {
    let url = Url::parse(resource_url).ok()?;
    let client = client_for(&url, TIMEOUT, allow_loopback).await.ok()?;
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": APP_NAME, "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let answer = client
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .json(&body)
        .send()
        .await
        .ok()?;
    let header = answer.headers().get(http::header::WWW_AUTHENTICATE);
    let header = header.and_then(|v| v.to_str().ok()).map(str::to_owned);
    let asked = |key: &str| extract_auth_param(header.as_deref()?, key);
    Some(Challenge {
        metadata: asked("resource_metadata"),
        scope: asked("scope"),
        open: header.is_none() && answer.status().is_success() && has_result(answer).await,
    })
}

/// Whether `answer` is a JSON-RPC result. An event stream can stay open after it.
async fn has_result(mut answer: reqwest::Response) -> bool {
    let (mut read, result) = (Vec::new(), b"\"result\"");
    while read.len() < MAX_ANSWER
        && let Ok(Some(part)) = answer.chunk().await
    {
        read.extend_from_slice(&part);
        if read.windows(result.len()).any(|part| part == result) {
            return true;
        }
    }
    false
}

fn extract_auth_param(header: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = header.find(&needle)? + needle.len();
    let rest = &header[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// Asks the server at `resource_url` how to sign in to it. `scopes_supported` are then those its own
/// challenge names, if it has one. None if it answers without a sign-in and has no metadata for one.
pub(crate) async fn find_login(
    resource_url: &str,
    allow_loopback: bool,
) -> Result<Option<DiscoveredOAuth>, CustodyError> {
    let asked = challenge(resource_url, allow_loopback).await;
    let asked = asked.unwrap_or_default();
    let found = look(resource_url, asked.metadata.as_deref(), allow_loopback).await?;
    let Some(mut found) = found else {
        return if asked.open {
            Ok(None)
        } else {
            Err(not_found(resource_url))
        };
    };
    let scope = asked.scope.unwrap_or_default();
    if !scope.trim().is_empty() {
        found.scopes_supported = scope.split_whitespace().map(str::to_owned).collect();
    }
    Ok(Some(found))
}

/// As [`find_login`], for a route that signs in.
pub(crate) async fn discover_login(
    resource_url: &str,
    allow_loopback: bool,
) -> Result<DiscoveredOAuth, CustodyError> {
    find_login(resource_url, allow_loopback)
        .await?
        .ok_or_else(|| not_found(resource_url))
}

impl DiscoveredOAuth {
    /// What to call the server whose route has the URL `url`. A provider may refuse any other
    /// spelling, such as the route's URL with its query.
    pub(super) fn resource_of<'a>(&'a self, url: &'a str) -> &'a str {
        self.resource.as_deref().unwrap_or(url)
    }

    /// The sign-in page for the route with the URL `url`, without latch's request in it. It may
    /// have a part of that already if it is what latch sends. Otherwise it is refused: which of
    /// the two the server would heed is not known.
    pub(crate) fn sign_in_page(&self, url: &str) -> Result<Url, CustodyError> {
        const OURS: [&str; 11] = [
            "response_type",
            "response_mode",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "resource",
            "code_challenge",
            "code_challenge_method",
            // Either stands for all of the others (RFC 9101).
            "request",
            "request_uri",
        ];
        let invalid =
            |why: &str| CustodyError::OAuth(format!("invalid authorization_endpoint: {why}"));
        let page = Url::parse(&self.authorization_endpoint).map_err(|e| invalid(&e.to_string()))?;
        // It is opened on this machine, where another kind of address can start a program.
        if !matches!(page.scheme(), "https" | "http") {
            return Err(invalid("not a web page"));
        }
        let conflicts = |(name, value): (Cow<'_, str>, Cow<'_, str>)| match &*name {
            "response_type" => value != "code",
            "resource" => value != self.resource_of(url),
            _ => OURS.iter().any(|ours| ours.eq_ignore_ascii_case(&name)),
        };
        if page.query_pairs().any(conflicts) {
            return Err(invalid("it has another sign-in request in it"));
        }
        Ok(page)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A server's name for itself is used for the route it covers, and only then.
    #[test]
    fn a_name_covers_its_url_and_what_is_below_it() {
        let url = Url::parse("https://h.example/a/mcp?oauth=initialize").unwrap();
        for (name, used) in [
            ("https://h.example/a/mcp", true),
            ("https://h.example/a/mcp/", true),
            ("https://h.example/a/mcp?oauth=initialize", true),
            ("https://h.example", true),
            ("https://h.example/a/mc", false),
            ("https://h.example/a/mcp/../../b", false),
            ("https://h.example:8443/a/mcp", false),
            ("http://h.example/a/mcp", false),
            ("https://h.example@evil.example/a/mcp", false),
            ("https://h.example/a/mcp?tenant=b", false),
            ("https://h.example/a/mcp#part", false),
            ("https://user@h.example/a/mcp", false),
            ("https://:word@h.example/a/mcp", false),
            (r"https://h.example\@evil.example/../a/mcp", false),
            (r"https://h.example\a\mcp", false),
            ("https:h.example/a/mcp", false),
            ("https://h.exa\tmple/a/mcp", false),
            (" https://h.example/a/mcp", false),
            ("https://@h.example/a/mcp", false),
            ("a/mcp", false),
        ] {
            assert_eq!(covers(name, &url), used, "{name}");
        }
    }

    /// An address may have a part of the request in it, if it is the part that latch sends.
    #[test]
    fn a_sign_in_page_never_has_another_request_in_it() {
        let url = "https://h.example/mcp";
        for (query, used) in [
            ("", true),
            ("?audience=x", true),
            ("?response_type=code", true),
            ("?resource=https%3A%2F%2Fh.example%2Fmcp", true),
            ("?response_type=token", false),
            ("?response_type=code&response_type=token", false),
            ("?Response_Type=code", false),
            ("?resource=https://other.example", false),
            ("?scope=write", false),
            ("?client_id=x", false),
            ("?request_uri=x", false),
        ] {
            let found = serde_json::from_value::<DiscoveredOAuth>(serde_json::json!({
                "issuer": "https://h.example",
                "authorization_endpoint": format!("https://h.example/authorize{query}"),
                "token_endpoint": "https://h.example/token",
                "scopes_supported": [],
                "client_id_metadata_document_supported": false,
            }));
            assert_eq!(found.unwrap().sign_in_page(url).is_ok(), used, "{query}");
        }
    }
}
