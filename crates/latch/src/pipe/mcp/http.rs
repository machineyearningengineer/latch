//! Streamable HTTP + legacy `/sse` MCP client with persistent `upstream_sessions` pinning.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};
use serde_json::{Value, json};
use url::Url;

use crate::config::RouteConfig;
use crate::custody::CustodyError;
use crate::custody::crypto::MasterKey;
use crate::custody::http::{
    build_safe_client_without_deadline, sensitive_bearer_header, validate_outbound_url,
};
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::RefreshCoordinator;
use crate::pipe::mcp::McpError;
use crate::pipe::mcp::protocol::{
    DEFAULT_INIT_PROTOCOL_VERSION, JsonRpcNotification, JsonRpcRequest, McpCallResult, McpToolDef,
    extract_jsonrpc_response, initialize_params,
};
use crate::store::Store;

mod body;
mod cancel;
pub(crate) use cancel::{CANCEL_WAIT, drain_cancels, note_route_revoked};
mod reply;
mod secrets;
use reply::{answer_to_call, build_mcp_headers, names_dead_session};
use secrets::Secrets;

/// Where a request goes, and how long it may hear nothing back.
struct Target {
    url: Url,
    silence: Duration,
    /// What a call's cancel checks before it is sent on the call's behalf.
    standing: cancel::Standing,
}
/// The upstream session shared by callers outside an agent session, and by listing.
const DEFAULT_CLIENT_KEY: &str = "default";

/// The client an upstream `Mcp-Session-Id` is pinned for: an agent session's own, by its lease,
/// or the shared default.
fn client_key(session: Option<[u8; 16]>) -> String {
    session.map_or_else(
        || DEFAULT_CLIENT_KEY.to_owned(),
        |id| uuid::Uuid::from_bytes(id).to_string(),
    )
}

/// Held while a client's `initialize` runs. Set once the route answered one with no session:
/// a stateless server pins nothing, so later callers need not wait on each other.
type OpeningLock = Arc<tokio::sync::Mutex<bool>>;

/// Multi-version HTTP MCP client supporting Streamable HTTP + persistent `Mcp-Session-Id`.
/// Each agent session pins its own upstream session, never shared with another.
pub struct HttpMcpClient {
    client: reqwest::Client,
    refresh: RefreshCoordinator,
    next_id: AtomicU64,
    /// One `initialize` at a time per route and client, so concurrent first calls share it.
    opening: std::sync::Mutex<HashMap<(String, String), OpeningLock>>,
    /// Upstream sessions kept for cancels not yet sent.
    holds: cancel::Holds,
}

impl HttpMcpClient {
    pub fn new(refresh: RefreshCoordinator) -> Result<Self, McpError> {
        // No deadline on a whole call: each request times out on silence instead.
        let client = build_safe_client_without_deadline()?;
        Ok(Self {
            client,
            refresh,
            next_id: AtomicU64::new(first_request_id()),
            opening: std::sync::Mutex::default(),
            holds: cancel::Holds::default(),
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
                    DEFAULT_CLIENT_KEY,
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
        self.call_tool_with_meta(
            db_path, master_key, owner_id, route_key, None, cfg, tool_name, arguments, None,
        )
        .await
    }

    /// [`Self::call_tool`] for an agent session, if any, with the caller's allowlisted `_meta`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_tool_with_meta(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        route_key: &str,
        session: Option<[u8; 16]>,
        cfg: &RouteConfig,
        tool_name: &str,
        arguments: Value,
        meta: Option<&super::caller_meta::UpstreamMeta>,
    ) -> Result<McpCallResult, McpError> {
        let mut params = json!({ "name": tool_name, "arguments": arguments });
        super::caller_meta::UpstreamMeta::attach(meta, &mut params);
        let raw = self
            .rpc_with_session(
                db_path,
                master_key,
                owner_id,
                route_key,
                &client_key(session),
                cfg,
                "tools/call",
                Some(params),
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
        client: &str,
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
        // Before anything waits: a revoke from here on stops the call's cancel.
        let revokes = cancel::route_revokes(route_key);
        let (mut auth_header, source) = self
            .resolve_auth_source(
                db_path,
                master_key,
                owner_id,
                route_key,
                cfg,
                allow_loopback,
            )
            .await?;
        validate_outbound_url(&url, allow_loopback).await?;
        let acts = method == "tools/call";
        let to = Target {
            url: url.clone(),
            silence: cfg.silence(),
            standing: cancel::Standing {
                db: db_path.to_owned(),
                owner: owner_id,
                route: route_key.to_owned(),
                client: client.to_owned(),
                allow_loopback,
                revokes,
                secret: source,
            },
        };

        // Attempt once, retrying with forced single-flight OAuth refresh if server returns HTTP 401
        // on an early-revoked/rotated access token. A `tools/call` is never resent: the refresh
        // only readies the next call.
        for attempt in 0..2 {
            match self
                .rpc_with_session_inner(
                    db_path,
                    route_key,
                    client,
                    &to,
                    auth_header.as_ref(),
                    method,
                    params.clone(),
                )
                .await
            {
                // An upstream may echo its request URL or credential back in any text.
                Ok(mut val) => {
                    // Judged as sent: scrubbing may change a value's type (a numeric credential
                    // becomes text), which must never make an unusable result usable.
                    if acts && !McpCallResult::is_usable(&val) {
                        return Err(McpError::OutcomeUnknown(
                            "unusable tools/call result".to_owned(),
                        ));
                    }
                    Secrets::of(&url, auth_header.as_ref()).scrub_value(method, &mut val)?;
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

    #[allow(clippy::too_many_arguments)]
    async fn rpc_with_session_inner(
        &self,
        db_path: &Path,
        route_key: &str,
        client: &str,
        to: &Target,
        auth_header: Option<&HeaderValue>,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        // The client's pinned upstream session (e.g., executor-google sticky approval session).
        let (session_id, protocol_ver) = self
            .session_for(db_path, route_key, client, to, auth_header)
            .await?;

        match self
            .post_jsonrpc(
                to,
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
                    // The answer stands even if the new session cannot be pinned. It replaces
                    // only the session it was sent under: one pinned since stays.
                    let pinned = Store::open(db_path).and_then(|store| {
                        store.repin_upstream_session(
                            route_key,
                            client,
                            session_id.as_deref(),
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
                // Best effort: a store error must not replace an unknown outcome below.
                // Only this session: another call may already have pinned a fresh one.
                if let (Ok(store), Some(expired)) = (Store::open(db_path), session_id.as_deref()) {
                    let _ = store.delete_upstream_session_if(route_key, client, expired);
                }
                // A `tools/call` is never resent, even after a refusal: a reply that names no
                // request may still follow a call that acted. The next call starts a fresh session.
                if method == "tools/call" {
                    return Err(McpError::OutcomeUnknown(
                        "the upstream MCP session ended during the call; it was not resent"
                            .to_owned(),
                    ));
                }

                let (fresh_sid, fresh_ver) = self
                    .session_for(db_path, route_key, client, to, auth_header)
                    .await?;
                let (result, _) = self
                    .post_jsonrpc(
                        to,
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
        let route = (owner_id, route_key, cfg, allow_loopback);
        let (header, _) = self
            .resolve_bearer(db_path, master_key, route, force_refresh)
            .await?;
        Ok(header)
    }

    /// The route's bearer, if it has one, with the stored secret, sealed, it came from.
    async fn resolve_auth_source(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        route_key: &str,
        cfg: &RouteConfig,
        allow_loopback: bool,
    ) -> Result<(Option<HeaderValue>, Option<Vec<u8>>), McpError> {
        let route = (owner_id, route_key, cfg, allow_loopback);
        self.resolve_bearer(db_path, master_key, route, false).await
    }

    async fn resolve_bearer(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        (owner_id, route_key, cfg, allow_loopback): ([u8; 16], &str, &RouteConfig, bool),
        force_refresh: bool,
    ) -> Result<(Option<HeaderValue>, Option<Vec<u8>>), McpError> {
        if cfg.kind != "oauth2" {
            return Ok((None, None));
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
        let (token, source) = self
            .refresh
            .bearer_and_source(
                db_path,
                master_key,
                acct.id,
                route_key,
                allow_loopback,
                force_refresh,
            )
            .await?;
        let hv = sensitive_bearer_header(&token)?;
        Ok((Some(hv), Some(source)))
    }

    /// The client's pinned upstream session, or a new one. Concurrent first calls wait for one
    /// `initialize` and share its session.
    async fn session_for(
        &self,
        db_path: &Path,
        route_key: &str,
        client: &str,
        to: &Target,
        auth_header: Option<&HeaderValue>,
    ) -> Result<(Option<String>, String), McpError> {
        let pinned = || -> Result<_, McpError> {
            let row = Store::open(db_path)?.get_upstream_session(route_key, client)?;
            Ok(row.map(|row| (Some(row.session_id), row.protocol_ver)))
        };
        if let Some(session) = pinned()? {
            return Ok(session);
        }
        let lock = {
            let mut opening = self
                .opening
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                opening
                    .entry((route_key.to_owned(), client.to_owned()))
                    .or_default(),
            )
        };
        let mut opening = lock.lock().await;
        if let Some(session) = pinned()? {
            return Ok(session);
        }
        if *opening {
            drop(opening);
            return self
                .initialize_session(db_path, route_key, client, to, auth_header)
                .await;
        }
        let opened = self
            .initialize_session(db_path, route_key, client, to, auth_header)
            .await?;
        *opening = opened.0.is_none();
        Ok(opened)
    }

    /// An agent session attached again: its upstream sessions stay.
    pub(crate) fn resume_session(&self, session: [u8; 16]) {
        self.holds.resume(&client_key(Some(session)));
    }

    /// Forgets an ended agent session's upstream sessions on every route.
    pub(crate) fn end_session(&self, db_path: &Path, session: [u8; 16]) {
        let client = client_key(Some(session));
        self.opening
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(_, owner), _| *owner != client);
        // A cancel still to be sent for one of its calls keeps them until it is.
        if !self.holds.may_forget(&client) {
            return;
        }
        if let Err(error) =
            Store::open(db_path).and_then(|store| store.delete_client_upstream_sessions(&client))
        {
            tracing::warn!(%error, "could not clear an ended session's upstream sessions");
        }
    }

    async fn initialize_session(
        &self,
        db_path: &Path,
        route_key: &str,
        client: &str,
        to: &Target,
        auth_header: Option<&HeaderValue>,
    ) -> Result<(Option<String>, String), McpError> {
        let (init_result, session_id) = self
            .post_jsonrpc(
                to,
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
                to,
                auth_header,
                session_id.as_deref(),
                &protocol_ver,
                "notifications/initialized",
                Some(json!({})),
            )
            .await;

        if let Some(sid) = &session_id {
            let store = Store::open(db_path)?;
            store.upsert_upstream_session(route_key, client, sid, &protocol_ver, now_unix_ms())?;
        }

        Ok((session_id, protocol_ver))
    }

    async fn post_notification(
        &self,
        to: &Target,
        auth_header: Option<&HeaderValue>,
        session_id: Option<&str>,
        protocol_ver: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), McpError> {
        let (url, silence) = (&to.url, to.silence);
        let headers = build_mcp_headers(auth_header, session_id, protocol_ver)?;
        let notif = JsonRpcNotification::new(method, params);
        let sent = self
            .client
            .post(url.clone())
            .headers(headers)
            .json(&notif)
            .send();
        let _ = tokio::time::timeout(silence, sent).await;
        Ok(())
    }

    async fn post_jsonrpc(
        &self,
        to: &Target,
        auth_header: Option<&HeaderValue>,
        session_id: Option<&str>,
        protocol_ver: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<(Value, Option<String>), McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let headers = build_mcp_headers(auth_header, session_id, protocol_ver)?;
        // Dropped before its answer once it was sent, a call is cancelled upstream.
        let dispatched = Arc::new(AtomicBool::new(false));
        let mut abandoned = (method == "tools/call").then(|| cancel::Abandoned {
            client: self.client.clone(),
            url: to.url.clone(),
            headers,
            id,
            armed: true,
            dispatched: Arc::clone(&dispatched),
            check: super::dispatch_check(),
            standing: to.standing.clone(),
            bearer: auth_header.is_some(),
            session: session_id.map(str::to_owned),
            hold: self.holds.hold(&to.standing.client, &to.standing.db),
        });
        let answered = self
            .post_request(
                to,
                (auth_header, session_id, protocol_ver),
                method,
                params,
                id,
                &dispatched,
            )
            .await;
        if let Some(abandoned) = abandoned.as_mut() {
            abandoned.armed = false;
        }
        answered
    }

    /// [`Self::post_jsonrpc`] as request `id`, setting `dispatched` once a `tools/call` leaves.
    async fn post_request(
        &self,
        to: &Target,
        (auth_header, session_id, protocol_ver): (Option<&HeaderValue>, Option<&str>, &str),
        method: &str,
        params: Option<Value>,
        id: u64,
        dispatched: &AtomicBool,
    ) -> Result<(Value, Option<String>), McpError> {
        let (url, silence) = (&to.url, to.silence);
        let req = JsonRpcRequest::new(id, method, super::ask_progress(method, params, id));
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

        if acts {
            super::mark_dispatch()?;
            dispatched.store(true, Ordering::SeqCst);
        }
        let silent = || {
            lost(format!(
                "the upstream went silent for {}s",
                silence.as_secs()
            ))
        };
        let sent = self
            .client
            .post(url.clone())
            .headers(headers)
            .json(&req)
            .send();
        let mut resp = tokio::time::timeout(silence, sent)
            .await
            .map_err(|_| silent())?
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

        let streamed = content_type.contains("text/event-stream");
        let body = body::read_body(&mut resp, streamed, id, silence)
            .await
            .map_err(|e| match e {
                body::BodyError::Silent => silent(),
                body::BodyError::TooLarge => lost("response too large".to_owned()),
                body::BodyError::Read(e) => lost(format!("response read failed: {e}")),
            })?;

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
        let error = match super::reply_error(&msg) {
            super::ReplyError::None => None,
            super::ReplyError::Error(emsg) => Some(emsg),
            super::ReplyError::Malformed => {
                return Err(McpError::Protocol("malformed JSON-RPC error".to_owned()));
            }
        };
        if let Some(emsg) = error {
            let lower = emsg.to_ascii_lowercase();
            if session_id.is_some() && lower.contains("session") && names_dead_session(&lower) {
                return Err(McpError::SessionExpired);
            }
            return Err(McpError::Upstream(emsg.to_owned()));
        }

        Ok((msg.get("result").cloned().unwrap_or(Value::Null), resp_sid))
    }
}

/// Where this process's request ids start: at random, below 2^40 so any JSON reader keeps them
/// exact. Two processes calling one server without a session of their own never cancel each
/// other's calls by a shared id.
fn first_request_id() -> u64 {
    let mut seed = [0u8; 8];
    let _ = getrandom::fill(&mut seed);
    (u64::from_le_bytes(seed) >> 24).max(1)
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
}
