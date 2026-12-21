//! Streamable HTTP + legacy `/sse` MCP client with persistent `upstream_sessions` pinning.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Value, json};
use url::Url;

use crate::config::RouteConfig;
use crate::custody::CustodyError;
use crate::custody::crypto::MasterKey;
use crate::custody::http::{build_safe_client, sensitive_bearer_header, validate_outbound_url};
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::RefreshCoordinator;
use crate::pipe::mcp::McpError;
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, JsonRpcNotification, JsonRpcRequest, McpCallResult, McpToolDef,
    extract_jsonrpc_response, initialize_params,
};
use crate::store::Store;

const HTTP_RPC_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_CLIENT_KEY: &str = "default";

/// Multi-version HTTP MCP client supporting Streamable HTTP + persistent `Mcp-Session-Id`.
pub struct HttpMcpClient {
    client: reqwest::Client,
    refresh: RefreshCoordinator,
    next_id: AtomicU64,
}

impl HttpMcpClient {
    pub fn new(refresh: RefreshCoordinator) -> Result<Self, McpError> {
        let client = build_safe_client(HTTP_RPC_TIMEOUT)?;
        Ok(Self {
            client,
            refresh,
            next_id: AtomicU64::new(1),
        })
    }

    /// Lists tools from a remote HTTP or OAuth2 MCP server.
    pub async fn list_tools(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        route_key: &str,
        cfg: &RouteConfig,
    ) -> Result<Vec<McpToolDef>, McpError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..32 {
            let params = match &cursor {
                Some(c) => Some(json!({ "cursor": c })),
                None => Some(json!({})),
            };
            let result = self
                .rpc_with_session(
                    db_path,
                    master_key,
                    owner_id,
                    route_key,
                    cfg,
                    "tools/list",
                    params,
                )
                .await?;
            let tools_val = result.get("tools").cloned().unwrap_or_else(|| json!([]));
            let page: Vec<McpToolDef> = serde_json::from_value(tools_val)
                .map_err(|e| McpError::Protocol(format!("invalid tools/list response: {e}")))?;
            all.extend(page);

            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        Ok(all)
    }

    /// Invokes `tools/call` on a remote HTTP or OAuth2 MCP server.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_tool(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        route_key: &str,
        cfg: &RouteConfig,
        tool_name: &str,
        arguments: Value,
    ) -> Result<McpCallResult, McpError> {
        let raw = self
            .rpc_with_session(
                db_path,
                master_key,
                owner_id,
                route_key,
                cfg,
                "tools/call",
                Some(json!({ "name": tool_name, "arguments": arguments })),
            )
            .await?;

        // The server answered, so it may have acted: an unusable answer is still not resent. The
        // reason is fixed: the parse error could quote whatever the upstream echoed back.
        McpCallResult::from_reply(raw)
    }

    #[allow(clippy::too_many_arguments)]
    async fn rpc_with_session(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        route_key: &str,
        cfg: &RouteConfig,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        let raw_url = cfg
            .url
            .as_deref()
            .ok_or_else(|| McpError::Config(format!("HTTP route '{route_key}' missing 'url'")))?;
        let url = Url::parse(raw_url)
            .map_err(|e| McpError::Config(format!("invalid URL for '{route_key}': {e}")))?;
        let allow_loopback = cfg.allows_loopback();
        let mut auth_header = self
            .resolve_auth_header(
                db_path,
                master_key,
                owner_id,
                route_key,
                cfg,
                allow_loopback,
                false,
            )
            .await?;
        validate_outbound_url(&url, allow_loopback).await?;
        let acts = method == "tools/call";

        // Attempt once, retrying with forced single-flight OAuth refresh if server returns HTTP 401
        // on an early-revoked/rotated access token. A `tools/call` is never resent: the refresh
        // only readies the next call.
        for attempt in 0..2 {
            match self
                .rpc_with_session_inner(
                    db_path,
                    route_key,
                    &url,
                    auth_header.as_ref(),
                    method,
                    params.clone(),
                )
                .await
            {
                // An upstream may echo its request URL or credential back in any text.
                Ok(mut val) => {
                    Secrets::of(&url, auth_header.as_ref()).scrub_value(&mut val);
                    return Ok(val);
                }
                Err(McpError::Unauthorized) if acts => {
                    if cfg.kind == "oauth2" {
                        let refreshed = self
                            .resolve_auth_header(
                                db_path,
                                master_key,
                                owner_id,
                                route_key,
                                cfg,
                                allow_loopback,
                                true,
                            )
                            .await;
                        // The call's answer stands: a failed refresh only means the next call
                        // asks again.
                        if refreshed.is_err() {
                            tracing::debug!(route = route_key, "OAuth refresh after a 401 failed");
                        }
                    }
                    // Not resent: the refresh readies the next call, and the agent learns to log in.
                    return Err(McpError::Unauthorized);
                }
                Err(McpError::Unauthorized) if attempt == 0 && cfg.kind == "oauth2" => {
                    auth_header = self
                        .resolve_auth_header(
                            db_path,
                            master_key,
                            owner_id,
                            route_key,
                            cfg,
                            allow_loopback,
                            true,
                        )
                        .await?;
                }
                Err(err) => return Err(Secrets::of(&url, auth_header.as_ref()).scrub_error(err)),
            }
        }
        Err(McpError::Unauthorized)
    }

    async fn rpc_with_session_inner(
        &self,
        db_path: &Path,
        route_key: &str,
        url: &Url,
        auth_header: Option<&HeaderValue>,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        // Load pinned upstream session (e.g., executor-google sticky approval session).
        let pinned = {
            let store = Store::open(db_path)?;
            store.get_upstream_session(route_key, DEFAULT_CLIENT_KEY)?
        };

        let (session_id, protocol_ver) = match pinned {
            Some(row) => (Some(row.session_id), row.protocol_ver),
            None => {
                self.initialize_session(db_path, route_key, url, auth_header)
                    .await?
            }
        };

        match self
            .post_jsonrpc(
                url,
                auth_header,
                session_id.as_deref(),
                &protocol_ver,
                method,
                params.clone(),
            )
            .await
        {
            Ok((result, maybe_new_sid)) => {
                if let Some(new_sid) = maybe_new_sid
                    && session_id.as_deref() != Some(new_sid.as_str())
                {
                    // The answer stands even if the new session cannot be pinned.
                    let pinned = Store::open(db_path).and_then(|store| {
                        store.upsert_upstream_session(
                            route_key,
                            DEFAULT_CLIENT_KEY,
                            &new_sid,
                            &protocol_ver,
                            now_unix_ms(),
                        )
                    });
                    if let Err(error) = pinned {
                        tracing::warn!(%error, route_key, "could not pin the upstream MCP session");
                    }
                }
                Ok(result)
            }
            Err(McpError::SessionExpired) => {
                // Auto-reinit on expired Mcp-Session-Id (HTTP 404 or session error) and retry once.
                let store = Store::open(db_path)?;
                let _ = store.delete_upstream_session(route_key, DEFAULT_CLIENT_KEY);
                drop(store);
                // A `tools/call` is never resent, even after a refusal: a reply that names no
                // request may still follow a call that acted. The next call starts a fresh session.
                if method == "tools/call" {
                    return Err(McpError::OutcomeUnknown(
                        "the upstream MCP session ended during the call; it was not resent"
                            .to_owned(),
                    ));
                }

                let (fresh_sid, fresh_ver) = self
                    .initialize_session(db_path, route_key, url, auth_header)
                    .await?;
                let (result, _) = self
                    .post_jsonrpc(
                        url,
                        auth_header,
                        fresh_sid.as_deref(),
                        &fresh_ver,
                        method,
                        params,
                    )
                    .await?;
                Ok(result)
            }
            Err(err) => Err(err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_auth_header(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        route_key: &str,
        cfg: &RouteConfig,
        allow_loopback: bool,
        force_refresh: bool,
    ) -> Result<Option<HeaderValue>, McpError> {
        if cfg.kind != "oauth2" {
            return Ok(None);
        }
        let account = {
            let store = Store::open(db_path)?;
            store.get_account(owner_id, route_key)?
        };
        let Some(acct) = account else {
            return Err(McpError::Custody(CustodyError::AuthRequired {
                route_key: route_key.to_owned(),
            }));
        };
        let token = self
            .refresh
            .get_or_refresh_bearer(
                db_path,
                master_key,
                acct.id,
                route_key,
                allow_loopback,
                force_refresh,
            )
            .await?;
        let hv = sensitive_bearer_header(&token)?;
        Ok(Some(hv))
    }

    async fn initialize_session(
        &self,
        db_path: &Path,
        route_key: &str,
        url: &Url,
        auth_header: Option<&HeaderValue>,
    ) -> Result<(Option<String>, String), McpError> {
        let (init_result, session_id) = self
            .post_jsonrpc(
                url,
                auth_header,
                None,
                DEFAULT_INIT_PROTOCOL_VERSION,
                "initialize",
                Some(initialize_params(DEFAULT_INIT_PROTOCOL_VERSION)),
            )
            .await?;

        let protocol_ver = init_result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_INIT_PROTOCOL_VERSION)
            .to_owned();

        // Send notifications/initialized (ignore 202/204/405).
        let _ = self
            .post_notification(
                url,
                auth_header,
                session_id.as_deref(),
                &protocol_ver,
                "notifications/initialized",
                Some(json!({})),
            )
            .await;

        if let Some(sid) = &session_id {
            let store = Store::open(db_path)?;
            store.upsert_upstream_session(
                route_key,
                DEFAULT_CLIENT_KEY,
                sid,
                &protocol_ver,
                now_unix_ms(),
            )?;
        }

        Ok((session_id, protocol_ver))
    }

    async fn post_notification(
        &self,
        url: &Url,
        auth_header: Option<&HeaderValue>,
        session_id: Option<&str>,
        protocol_ver: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), McpError> {
        let headers = build_mcp_headers(auth_header, session_id, protocol_ver)?;
        let notif = JsonRpcNotification::new(method, params);
        let _ = self
            .client
            .post(url.clone())
            .headers(headers)
            .json(&notif)
            .send()
            .await;
        Ok(())
    }

    async fn post_jsonrpc(
        &self,
        url: &Url,
        auth_header: Option<&HeaderValue>,
        session_id: Option<&str>,
        protocol_ver: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<(Value, Option<String>), McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = JsonRpcRequest::new(id, method, params);
        let headers = build_mcp_headers(auth_header, session_id, protocol_ver)?;
        // A `tools/call` may act before its reply is lost. Past the connect, report that as
        // `OutcomeUnknown` so nothing sends it again. Errors never name the URL: it may hold
        // credentials.
        let acts = method == "tools/call";
        let lost = |what: String| {
            if acts {
                McpError::OutcomeUnknown(what)
            } else {
                McpError::Transport(what)
            }
        };

        let resp = self
            .client
            .post(url.clone())
            .headers(headers)
            .json(&req)
            .send()
            .await
            .map_err(|e| {
                let connect = e.is_connect();
                let what = format!("HTTP POST failed: {}", e.without_url());
                if connect {
                    McpError::Transport(what)
                } else {
                    lost(what)
                }
            })?;

        let status = resp.status();
        let resp_sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_owned();

        if !acts {
            if status == StatusCode::UNAUTHORIZED {
                return Err(McpError::Unauthorized);
            }
            if status == StatusCode::NOT_FOUND && session_id.is_some() {
                return Err(McpError::SessionExpired);
            }
        }

        let body = resp
            .text()
            .await
            .map_err(|e| lost(format!("response read failed: {}", e.without_url())))?;

        if acts {
            let result = answer_to_call(status, session_id.is_some(), &content_type, &body, id)?;
            return Ok((result, resp_sid));
        }

        if !status.is_success() {
            let lower = body.to_ascii_lowercase();
            if session_id.is_some()
                && (lower.contains("session") || status == StatusCode::BAD_REQUEST)
                && names_dead_session(&lower)
            {
                return Err(McpError::SessionExpired);
            }
            return Err(McpError::Upstream(format!("HTTP {status}: {body}")));
        }

        let msg = extract_jsonrpc_response(&content_type, &body, id).map_err(McpError::Protocol)?;
        if let Some(err) = msg.get("error") {
            let emsg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream JSON-RPC error");
            let lower = emsg.to_ascii_lowercase();
            if session_id.is_some() && lower.contains("session") && names_dead_session(&lower) {
                return Err(McpError::SessionExpired);
            }
            return Err(McpError::Upstream(emsg.to_owned()));
        }

        Ok((msg.get("result").cloned().unwrap_or(Value::Null), resp_sid))
    }
}

/// Reads the response to a `tools/call`. `Unauthorized` and `SessionExpired` mark a refusal that
/// answered no request; the caller reports them without resending, then readies the next call.
fn answer_to_call(
    status: StatusCode,
    has_session: bool,
    content_type: &str,
    body: &str,
    id: u64,
) -> Result<Value, McpError> {
    let answer = extract_jsonrpc_response(content_type, body, id)
        .ok()
        .filter(|msg| msg.get("id").and_then(Value::as_u64) == Some(id));
    if let Some(msg) = answer {
        if let Some(err) = msg.get("error") {
            let emsg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream JSON-RPC error");
            return Err(McpError::Upstream(emsg.to_owned()));
        }
        return match msg.get("result").filter(|r| r.is_object()) {
            Some(result) if status.is_success() => Ok(result.clone()),
            _ => Err(McpError::OutcomeUnknown(format!(
                "HTTP {status} with no usable result"
            ))),
        };
    }
    if status.is_success() {
        return Err(McpError::OutcomeUnknown(
            "the reply did not answer this call".to_owned(),
        ));
    }
    let lower = body.to_ascii_lowercase();
    if status == StatusCode::UNAUTHORIZED {
        return Err(McpError::Unauthorized);
    }
    let dead_session = status == StatusCode::NOT_FOUND
        || (status == StatusCode::BAD_REQUEST
            && lower.contains("session")
            && names_dead_session(&lower));
    if dead_session {
        // With no session to blame, the refusal may come from anything past the upstream's
        // door: the call may have run.
        return Err(if has_session {
            McpError::SessionExpired
        } else {
            McpError::OutcomeUnknown(format!("HTTP {status} without this call's answer"))
        });
    }
    if status.is_server_error() {
        return Err(McpError::OutcomeUnknown(format!("HTTP {status}")));
    }
    Err(McpError::Upstream(format!("HTTP {status}: {body}")))
}

/// Longest upstream text an error carries, cut only after [`Secrets::scrub`].
const MAX_ERROR_TEXT: usize = 240;

/// The parts of a request that may hold a credential, which an upstream may echo back. Errors
/// lose every candidate: the route URL's user info, query, fragment and query values, and the
/// bearer token. A result the agent acts on loses the credential-like ones, in keys and values:
/// a query value that is long or named like a credential (`key`, `token`, `sig`, ...). Ordinary
/// data such as `json` from `?format=json` survives.
struct Secrets {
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
    fn of(url: &Url, auth_header: Option<&HeaderValue>) -> Self {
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
    fn scrub_value(&self, value: &mut Value) {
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
    fn scrub_error(&self, err: McpError) -> McpError {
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

fn names_dead_session(lower: &str) -> bool {
    lower.contains("invalid") || lower.contains("expired") || lower.contains("not found")
}

fn build_mcp_headers(
    auth_header: Option<&HeaderValue>,
    session_id: Option<&str>,
    protocol_ver: &str,
) -> Result<HeaderMap, McpError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(ver_val) = HeaderValue::from_str(protocol_ver) {
        headers.insert("mcp-protocol-version", ver_val);
    }
    if let Some(sid) = session_id {
        let sid_val = HeaderValue::from_str(sid)
            .map_err(|_| McpError::Protocol("invalid Mcp-Session-Id header".to_owned()))?;
        headers.insert("mcp-session-id", sid_val);
    }
    if let Some(auth) = auth_header {
        headers.insert(AUTHORIZATION, auth.clone());
    }
    Ok(headers)
}

fn truncate_msg(s: &str, max: usize) -> &str {
    if s.len() <= max {
        s
    } else {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = "application/json";

    fn error_for(id: Value) -> String {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "Session expired"}})
            .to_string()
    }

    /// An error that answers this call is final; a refusal that names no request is told apart,
    /// so the caller can ready the next call (it never resends this one).
    #[test]
    fn a_call_reply_is_told_from_a_refusal() {
        let answered = error_for(json!(7));
        let refused = error_for(Value::Null);
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::NOT_FOUND,
        ] {
            let res = answer_to_call(status, true, JSON, &answered, 7);
            assert!(
                matches!(res, Err(McpError::Upstream(_))),
                "{status}: {res:?}"
            );
        }
        assert!(matches!(
            answer_to_call(StatusCode::UNAUTHORIZED, true, JSON, &refused, 7),
            Err(McpError::Unauthorized)
        ));
        assert!(matches!(
            answer_to_call(StatusCode::UNAUTHORIZED, false, JSON, "", 7),
            Err(McpError::Unauthorized)
        ));
        for status in [StatusCode::BAD_REQUEST, StatusCode::NOT_FOUND] {
            let res = answer_to_call(status, true, JSON, &refused, 7);
            assert!(
                matches!(res, Err(McpError::SessionExpired)),
                "{status}: {res:?}"
            );
        }
        let res = answer_to_call(StatusCode::INTERNAL_SERVER_ERROR, true, JSON, "", 7);
        assert!(matches!(res, Err(McpError::OutcomeUnknown(_))), "{res:?}");
        let ok = json!({"jsonrpc": "2.0", "id": 7, "result": {"content": []}}).to_string();
        assert!(answer_to_call(StatusCode::OK, true, JSON, &ok, 7).is_ok());
    }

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
