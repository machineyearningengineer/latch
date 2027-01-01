//! OAuth 2.1 discovery (RFC 9728 / RFC 8414), DCR (RFC 7591), static overrides, CIMD, and PKCE login.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch_kernel::brand::APP_NAME;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use zeroize::Zeroizing;

use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::client_auth::{
    self, SecretSource, TokenError, non_empty_token, repeated, static_client_auth, token_request,
};
use crate::custody::crypto::MasterKey;
use crate::custody::http::{build_safe_client, validate_outbound_url};
use crate::custody::new_url::{ConfigLock, reload_daemon, same_url, shown};
use crate::custody::{AuthPrompt, CustodyError, OAuthStaticConfig, OAuthTokenSet};
use crate::store::{AccountRow, Store};

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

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

#[derive(Deserialize)]
struct DcrResponse {
    client_id: String,
    client_secret: Option<String>,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    #[serde(deserialize_with = "non_empty_token")]
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    token_type: Option<String>,
    scope: Option<String>,
}

/// Discovers OAuth 2.1 metadata for a protected MCP resource URL via RFC 9728 + RFC 8414.
pub async fn discover_oauth(
    resource_url: &str,
    www_authenticate_resource_meta: Option<&str>,
    allow_loopback: bool,
) -> Result<DiscoveredOAuth, CustodyError> {
    let client = build_safe_client(Duration::from_secs(15))?;
    let parsed_resource =
        Url::parse(resource_url).map_err(|e| CustodyError::OAuth(format!("invalid URL: {e}")))?;

    // 1. Try RFC 9728 Protected Resource Metadata.
    let mut prm_candidates = Vec::new();
    if let Some(hint) = www_authenticate_resource_meta {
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

    for candidate in prm_candidates {
        if let Ok(url) = Url::parse(&candidate)
            && validate_outbound_url(&url, allow_loopback).await.is_ok()
            && let Ok(resp) = client.get(url).send().await
            && resp.status().is_success()
            && let Ok(meta) = resp.json::<ProtectedResourceMeta>().await
        {
            if let Some(servers) = meta.authorization_servers
                && let Some(first) = servers.into_iter().next()
            {
                auth_server_issuer = Some(first);
            }
            if let Some(scopes) = meta.scopes_supported {
                // A malformed list still says that the server has its own, so none are asked for
                // rather than all that the sign-in server has.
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
        if let Ok(url) = Url::parse(&candidate)
            && validate_outbound_url(&url, allow_loopback).await.is_ok()
            && let Ok(resp) = client.get(url).send().await
            && resp.status().is_success()
            && let Ok(meta) = resp.json::<AuthServerMeta>().await
        {
            // Prefer resource-scoped PRM scopes over broad authorization-server scopes
            // (e.g., executor-google PRM scopes `mcp offline_access` vs AS `mcp executor desktop offline_access`).
            let scopes = prm_scopes.unwrap_or_else(|| meta.scopes_supported.unwrap_or_default());
            return Ok(DiscoveredOAuth {
                resource,
                issuer: meta.issuer.unwrap_or(issuer_base),
                authorization_endpoint: meta.authorization_endpoint,
                token_endpoint: meta.token_endpoint,
                registration_endpoint: meta.registration_endpoint,
                scopes_supported: scopes,
                client_id_metadata_document_supported: meta.client_id_metadata_document_supported,
                token_endpoint_auth_methods_supported: meta.token_endpoint_auth_methods_supported,
            });
        }
    }

    Err(CustodyError::OAuth(format!(
        "could not discover OAuth metadata for {}",
        shown(resource_url).unwrap_or_else(|| "a URL that can't be read".to_owned())
    )))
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

/// Probes `resource_url` without credentials to extract `resource_metadata` and `scope`
/// hints from an RFC 9728 `WWW-Authenticate: Bearer ...` challenge header.
async fn probe_www_authenticate(
    resource_url: &str,
    allow_loopback: bool,
) -> (Option<String>, Option<String>) {
    let Ok(url) = Url::parse(resource_url) else {
        return (None, None);
    };
    if validate_outbound_url(&url, allow_loopback).await.is_err() {
        return (None, None);
    }
    let Ok(client) = build_safe_client(Duration::from_secs(10)) else {
        return (None, None);
    };
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": latch_kernel::brand::APP_NAME, "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let Ok(resp) = client
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .json(&body)
        .send()
        .await
    else {
        return (None, None);
    };
    let Some(hdr) = resp
        .headers()
        .get(http::header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
    else {
        return (None, None);
    };
    (
        extract_auth_param(hdr, "resource_metadata"),
        extract_auth_param(hdr, "scope"),
    )
}

fn extract_auth_param(header: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = header.find(&needle)? + needle.len();
    let rest = &header[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// Asks the server at `resource_url` how to sign in to it. `scopes_supported` are then those its own
/// challenge names, if it has one.
pub(crate) async fn discover_login(
    resource_url: &str,
    allow_loopback: bool,
) -> Result<DiscoveredOAuth, CustodyError> {
    let (www_prm, www_scope) = probe_www_authenticate(resource_url, allow_loopback).await;
    let mut found = discover_oauth(resource_url, www_prm.as_deref(), allow_loopback).await?;
    if let Some(scope) = www_scope {
        found.scopes_supported = scope.split_whitespace().map(str::to_owned).collect();
    }
    Ok(found)
}

/// Runs an interactive OAuth 2.1 PKCE login flow for `account` and seals the resulting tokens.
/// `client_secret` is the one just entered for a static client, sealed with them. `config` is where
/// the route is, if another command could change its URL meanwhile: then nothing is stored.
#[allow(clippy::too_many_arguments)]
pub async fn run_interactive_login(
    store: &mut Store,
    master_key: &MasterKey,
    account: &AccountRow,
    resource_url: &str,
    static_cfg: &OAuthStaticConfig,
    client_secret: Option<Zeroizing<String>>,
    prompt: &dyn AuthPrompt,
    allow_loopback: bool,
    config: Option<&StatePaths>,
) -> Result<OAuthTokenSet, CustodyError> {
    if client_secret.is_some() && static_cfg.client_id.is_none() {
        return Err(CustodyError::OAuth(format!(
            "a client secret needs its client_id: set it under [routes.{}.oauth]",
            account.route_key
        )));
    }
    let discovered = discover_login(resource_url, allow_loopback).await?;
    // A provider may refuse any other spelling, such as the route's URL with its query.
    let resource = discovered.resource.as_deref().unwrap_or(resource_url);

    // Bind local loopback callback listener (honoring static redirect_url port/path like porkbun).
    let (listener, redirect_uri, expected_path) =
        bind_callback_listener(static_cfg.redirect_url.as_deref()).await?;

    let mut auth_method = static_cfg
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| client_auth::NONE.to_owned());
    let mut static_auth = None;

    // Resolve client_id: static override -> CIMD -> RFC 7591 Dynamic Client Registration.
    let (client_id, client_secret) = if let Some(static_id) = &static_cfg.client_id {
        let auth = static_client_auth(
            store,
            master_key,
            account,
            static_id,
            static_cfg,
            &discovered,
            client_secret,
            prompt,
        )?;
        if auth.source == SecretSource::Entered {
            let to = Url::parse(&discovered.token_endpoint)
                .map_err(|e| CustodyError::OAuth(format!("invalid token_endpoint: {e}")))?;
            prompt.confirm_secret_destination(
                &account.route_key,
                &to.origin().ascii_serialization(),
            )?;
        }
        auth_method.clone_from(&auth.method);
        let secret = auth.secret.clone();
        static_auth = Some(auth);
        (static_id.clone(), secret)
    } else if let Some(cimd) = &static_cfg.cimd_url
        && discovered.client_id_metadata_document_supported
    {
        (cimd.clone(), None)
    } else if let Some(reg_url) = &discovered.registration_endpoint {
        let (id, secret) =
            register_dynamic_client(reg_url, &redirect_uri, &auth_method, allow_loopback).await?;
        (id, secret.map(Zeroizing::new))
    } else {
        return Err(CustodyError::OAuth(
            "OAuth server has no registration_endpoint and no static client_id was configured"
                .to_owned(),
        ));
    };

    // PKCE S256 verifier + random state.
    let verifier = Zeroizing::new(random_urlsafe(32)?);
    let challenge = pkce_s256_challenge(&verifier);
    let state = random_urlsafe(24)?;

    let now_ms = now_unix_ms();
    let sealed_verifier = master_key.seal(
        format!("oauth_pending:{state}").as_bytes(),
        verifier.as_bytes(),
    )?;
    store.put_oauth_pending(
        &state,
        &account.route_key,
        &sealed_verifier,
        now_ms + 300_000,
    )?;

    let mut auth_url = Url::parse(&discovered.authorization_endpoint)
        .map_err(|e| CustodyError::OAuth(format!("invalid authorization_endpoint: {e}")))?;
    // It is opened on this machine, where another kind of address can start a program.
    if !matches!(auth_url.scheme(), "https" | "http") {
        return Err(CustodyError::OAuth(
            "invalid authorization_endpoint: not a web page".to_owned(),
        ));
    }
    {
        let mut q = auth_url.query_pairs_mut();
        q.append_pair("response_type", "code");
        q.append_pair("client_id", &client_id);
        q.append_pair("redirect_uri", &redirect_uri);
        q.append_pair("code_challenge", &challenge);
        q.append_pair("code_challenge_method", "S256");
        q.append_pair("state", &state);
        if let Some(scope) = &static_cfg.requested_scope {
            q.append_pair("scope", scope);
        } else if !discovered.scopes_supported.is_empty() {
            q.append_pair("scope", &discovered.scopes_supported.join(" "));
        }
        q.append_pair("resource", resource);
    }

    prompt.present_auth_url(&account.route_key, auth_url.as_str())?;

    let (code, returned_state) = wait_for_callback(listener, &expected_path, resource_url).await?;
    if returned_state != state {
        return Err(CustodyError::OAuth("OAuth state mismatch".to_owned()));
    }

    let pending = store
        .take_oauth_pending(&state, now_unix_ms())?
        .ok_or_else(|| CustodyError::OAuth("OAuth pending state missing or expired".to_owned()))?;
    let unsealed_verifier = master_key.unseal(
        format!("oauth_pending:{state}").as_bytes(),
        &pending.pkce_verifier_ct,
    )?;
    let verifier_str = std::str::from_utf8(unsealed_verifier.as_slice())
        .map_err(|_| CustodyError::Crypto("invalid PKCE verifier bytes".to_owned()))?;

    let token_set = exchange_authorization_code(
        &discovered.token_endpoint,
        &client_id,
        client_secret.as_ref().map(|s| s.as_str()),
        &auth_method,
        &redirect_uri,
        &code,
        verifier_str,
        resource,
        &discovered.issuer,
        allow_loopback,
    )
    .await
    .map_err(|e| match &static_auth {
        Some(auth) => auth.explain(e),
        None => e,
    })?;

    let serialized = Zeroizing::new(
        serde_json::to_vec(&token_set)
            .map_err(|e| CustodyError::OAuth(format!("token serialize failed: {e}")))?,
    );
    let sealed = master_key.seal(&account.id, &serialized)?;
    // Held until the login is stored. Not before: a person may take minutes to sign in.
    let now = config
        .map(|paths| unchanged(paths, &account.route_key, resource_url))
        .transpose()?;
    store.replace_secret(account.id, &sealed, now_unix_ms())?;

    // Pin discovered RFC 9728 issuer + token_origin onto the account row.
    let token_origin = Url::parse(&discovered.token_endpoint)
        .ok()
        .map(|u| u.origin().ascii_serialization());
    // `account` is from before the sign-in: another command may have changed the rest of its route.
    let mut row = account.clone();
    if let Some((_lock, route)) = &now {
        row.kind.clone_from(&route.kind);
        row.destination_origin = route.destination_origin();
        row.config_json = serde_json::to_string(route).unwrap_or(row.config_json);
    }
    let _ = store.upsert_account(&crate::store::UpsertAccount {
        owner_id: row.owner_id,
        route_key: &row.route_key,
        kind: &row.kind,
        destination_origin: &row.destination_origin,
        issuer: Some(&discovered.issuer),
        token_origin: token_origin.as_deref(),
        config_json: &row.config_json,
        now_ms: now_unix_ms(),
    });

    Ok(token_set)
}

/// Keeps the config as it is, if `route` still signs in with OAuth at the URL `url` in it, and
/// returns the route. A running daemon has loaded it by then, as it would else send the login to
/// the URL it had before.
fn unchanged(
    paths: &StatePaths,
    route: &str,
    url: &str,
) -> Result<(ConfigLock, RouteConfig), CustodyError> {
    let not_stored = |why: &str| CustodyError::OAuth(format!("the login was not stored: {why}"));
    let lock = ConfigLock::take(paths).map_err(|e| not_stored(&e.to_string()))?;
    // Its error can quote the file, and so a secret in it.
    let mut config = UserConfig::load(&paths.config_file).map_err(|_| {
        let file = paths.config_file.display();
        not_stored(&format!(
            "the config can't be read. Correct {file}, then log in again"
        ))
    })?;
    let now = config.routes.remove(route);
    let same = |now: &RouteConfig| now.url.as_deref().is_some_and(|now| same_url(now, url));
    let Some(now) = now.filter(same) else {
        let why = format!("the URL of '{route}' changed during the sign-in. Log in again");
        return Err(not_stored(&why));
    };
    if now.kind != "oauth2" {
        let why = format!(
            "'{route}' stopped using OAuth during the sign-in. If it should use it, set its kind to \"oauth2\", then log in again"
        );
        return Err(not_stored(&why));
    }
    reload_daemon(paths).map_err(|why| {
        not_stored(&format!(
            "the running daemon did not load the config ({why}). Run: {APP_NAME} up --restart, then log in again"
        ))
    })?;
    Ok((lock, now))
}

async fn register_dynamic_client(
    registration_endpoint: &str,
    redirect_uri: &str,
    auth_method: &str,
    allow_loopback: bool,
) -> Result<(String, Option<String>), CustodyError> {
    let url = Url::parse(registration_endpoint)
        .map_err(|e| CustodyError::OAuth(format!("invalid registration_endpoint: {e}")))?;
    validate_outbound_url(&url, allow_loopback).await?;

    let client = build_safe_client(Duration::from_secs(15))?;
    let body = serde_json::json!({
        "client_name": latch_kernel::brand::APP_NAME,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
    });
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| CustodyError::Http(format!("DCR failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(CustodyError::OAuth(format!(
            "dynamic client registration returned HTTP {}",
            resp.status()
        )));
    }
    let reg: DcrResponse = resp
        .json()
        .await
        .map_err(|e| CustodyError::OAuth(format!("DCR response parse failed: {e}")))?;
    Ok((reg.client_id, reg.client_secret))
}

#[allow(clippy::too_many_arguments)]
async fn exchange_authorization_code(
    token_endpoint: &str,
    client_id: &str,
    client_secret: Option<&str>,
    auth_method: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
    resource_url: &str,
    issuer: &str,
    allow_loopback: bool,
) -> Result<OAuthTokenSet, CustodyError> {
    let url = Url::parse(token_endpoint)
        .map_err(|e| CustodyError::OAuth(format!("invalid token_endpoint: {e}")))?;
    validate_outbound_url(&url, allow_loopback).await?;

    let client = build_safe_client(Duration::from_secs(20))?;
    let form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
        ("resource", resource_url),
    ];
    let request = token_request(
        client.post(url),
        form,
        client_id,
        client_secret,
        auth_method,
    );

    let resp = request
        .send()
        .await
        .map_err(|e| CustodyError::Http(format!("token exchange failed: {e}")))?;
    let status = resp.status();
    let raw_body = Zeroizing::new(
        resp.text()
            .await
            .map_err(|e| CustodyError::Http(format!("token body read failed: {e}")))?,
    );
    let refusal = TokenError::parse(&raw_body);
    if !status.is_success() || refusal.is_some() {
        let detail = refusal.map_or_else(String::new, |e| {
            let read = as_read(resource_url);
            let sent = [code, code_verifier, resource_url, &read];
            let detail = e.describe(client_id, client_secret, &sent);
            format!(": {detail}")
        });
        return Err(CustodyError::OAuth(format!(
            "token exchange failed (HTTP {status}){detail}"
        )));
    }
    let parsed: TokenEndpointResponse = serde_json::from_str(&raw_body)
        .map_err(|e| CustodyError::OAuth(format!("token JSON parse failed: {e}")))?;

    let now_ms = now_unix_ms();
    let expires_at_ms = parsed
        .expires_in
        .map(|secs| now_ms.saturating_add(i64::try_from(secs).unwrap_or(3600) * 1000));

    Ok(OAuthTokenSet {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        expires_at_ms,
        token_type: parsed.token_type.unwrap_or_else(|| "Bearer".to_owned()),
        scope: parsed.scope,
        client_id: client_id.to_owned(),
        client_secret: client_secret.map(str::to_owned),
        token_endpoint: token_endpoint.to_owned(),
        token_endpoint_auth_method: auth_method.to_owned(),
        issuer: issuer.to_owned(),
    })
}

/// `url` as a URL library writes it: a provider may repeat it so, not as it was sent.
fn as_read(url: &str) -> String {
    Url::parse(url).map_or_else(|_| String::new(), String::from)
}

async fn bind_callback_listener(
    configured_redirect: Option<&str>,
) -> Result<(TcpListener, String, String), CustodyError> {
    if let Some(raw) = configured_redirect {
        let parsed = Url::parse(raw)
            .map_err(|e| CustodyError::OAuth(format!("invalid redirect_url: {e}")))?;
        let port = parsed.port().unwrap_or(0);
        let path = parsed.path().to_owned();
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(bind_addr).await?;
        let actual_port = listener.local_addr()?.port();
        // A provider compares this with the URL registered for the client, so keep its host.
        let host = match parsed.host_str() {
            Some("localhost") => "localhost",
            _ => "127.0.0.1",
        };
        let uri = format!("http://{host}:{actual_port}{path}");
        Ok((listener, uri, path))
    } else {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let port = listener.local_addr()?.port();
        let path = "/callback".to_owned();
        let uri = format!("http://127.0.0.1:{port}{path}");
        Ok((listener, uri, path))
    }
}

async fn wait_for_callback(
    listener: TcpListener,
    expected_path: &str,
    resource_url: &str,
) -> Result<(String, String), CustodyError> {
    let deadline = tokio::time::Instant::now() + CALLBACK_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(CustodyError::OAuth("OAuth login timed out".to_owned()));
        }

        let (mut stream, _) = tokio::time::timeout(remaining, listener.accept())
            .await
            .map_err(|_| CustodyError::OAuth("OAuth login timed out".to_owned()))??;

        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            continue;
        }
        let req = String::from_utf8_lossy(&buf[..n]);
        let first_line = req.lines().next().unwrap_or_default();
        let target = first_line.split_whitespace().nth(1).unwrap_or_default();
        let full = format!("http://127.0.0.1{target}");
        let Ok(url) = Url::parse(&full) else {
            continue;
        };
        if url.path() != expected_path {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
            continue;
        }

        let mut code = None;
        let mut state = None;
        let mut error = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(err) = error {
            let body = "Login declined. You may close this tab.";
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let err = repeated(err, &[resource_url, &as_read(resource_url)]);
            return Err(CustodyError::OAuth(format!("authorization error: {err}")));
        }

        if let (Some(c), Some(s)) = (code, state) {
            let body = "Signed in. You may close this tab.";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok((c, s));
        }
    }
}

/// Computes `BASE64URL(SHA256(verifier))` for PKCE S256.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn random_urlsafe(num_bytes: usize) -> Result<String, CustodyError> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| CustodyError::Crypto(format!("rng failed: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// Current Unix epoch time in milliseconds.
#[must_use]
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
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
}
