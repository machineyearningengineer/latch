//! Authenticated loopback HTTP/2 reverse proxy (`127.0.0.1:4731`) with `<100 ms` stream abort.

mod calls;
pub(crate) mod helpers;
mod leases;
mod oidc;
pub(crate) mod stalled;

pub use helpers::{ProxyBody, RevokeCheck};
pub(crate) use leases::Share;
pub use leases::{HttpProxyState, MintLeaseRequest, MintedLease};

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, REFERER, SET_COOKIE, WWW_AUTHENTICATE,
};
use http::{Request, Response, StatusCode};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use latch_kernel::{
    AllowedHeaders, AuthorizeError, AuthorizedHop, CanonicalPath, HttpMethod, RequestFrame,
    RequestTarget, RouteKey, Verdict, authorize_hop,
};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use crate::action_card::{ActionCard, HttpActionInput};
use crate::budget::{BudgetError, BudgetReservation, ScopeCap};
use crate::config::UserConfig;
use crate::custody::http::validate_outbound_url;
use crate::custody::oauth::now_unix_ms;
use crate::open_limit::Permit;
use crate::pipe::http_proxy::helpers::{
    acting_for, current_eval_context, error_response, expired, extract_sse_usage_incremental,
    header_pairs, is_allowed_loopback_host, load_route_auth_header, parse_capability_route,
    record_http_audit, renewed_auth_header, send_last, unless_ended, wait_ended, wait_revoked,
};
use crate::pipe::http_proxy::leases::ActiveLease;
use crate::pipe::http_proxy::stalled::{StreamExecutor, until_stalled};
use crate::pipe::renewing::{self, Rejected};
use crate::pipe::tool_calls::Carrier;
use crate::presets::{TokenUsage, extract_usage};
use crate::store::m2::BudgetScopeKind;
use crate::upstream::join_url;

const FORBIDDEN_BROWSER_HEADERS: &[&str] = &[
    "origin",
    "referer",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "sec-fetch-user",
];

/// Binds the authenticated loopback HTTP/1.1 + HTTP/2 server on `bind_addr` (e.g. `127.0.0.1:4731`).
pub async fn bind_http_proxy(
    bind_addr: SocketAddr,
    state: Arc<HttpProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding HTTP proxy on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        continue;
                    };
                    let st = Arc::clone(&state);
                    let mut stop = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let closing = stop.clone();
                        let svc = service_fn(move |req| {
                            let st = Arc::clone(&st);
                            let mut closing = closing.clone();
                            async move {
                                let Some(active) = st.admit(&mut closing).await else {
                                    return Ok::<_, std::convert::Infallible>(error_response(
                                        StatusCode::SERVICE_UNAVAILABLE, "daemon restarting"));
                                };
                                let response = handle_request(req, st, Arc::clone(&active)).await;
                                Ok(response.map(|body| body.holding(active)))
                            }
                        });
                        let builder = AutoServerBuilder::new(StreamExecutor);
                        tokio::select! {
                            _ = stop.changed() => {}
                            _ = until_stalled(builder.serve_connection(io, svc)) => {}
                        }
                    });
                }
            }
        }
    });

    Ok((local_addr, handle))
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<HttpProxyState>,
    active: Share,
) -> Response<ProxyBody> {
    let start = Instant::now();

    let Some(host_val) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return error_response(StatusCode::FORBIDDEN, "missing Host header");
    };
    if !is_allowed_loopback_host(host_val) {
        return error_response(StatusCode::FORBIDDEN, "disallowed Host header");
    }

    for &hdr in FORBIDDEN_BROWSER_HEADERS {
        if req.headers().contains_key(hdr) {
            return error_response(
                StatusCode::FORBIDDEN,
                "browser-originated requests are rejected",
            );
        }
    }

    let raw_path = req.uri().path().to_owned();
    let raw_query = req.uri().query().map(str::to_owned);
    let bearer_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_owned);

    let Some((token, hub_alias, route_raw, upstream_path_raw)) =
        parse_capability_route(&raw_path, bearer_header.as_deref())
    else {
        return error_response(StatusCode::UNAUTHORIZED, "missing or malformed lease route");
    };

    let Some(active_lease) = state.lookup_lease(&token) else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "invalid, expired, or revoked lease",
        );
    };

    let Ok(method) = HttpMethod::parse(req.method().as_str()) else {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "unsupported HTTP method");
    };
    let Ok(route_key) = RouteKey::parse(&route_raw) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid route key");
    };
    let Ok(canonical_path) = CanonicalPath::parse(&upstream_path_raw) else {
        return error_response(StatusCode::BAD_REQUEST, "disallowed path or traversal");
    };

    let caller_headers = req.headers().clone();
    let (open, mut body_bytes) = match active_lease.admit(&state, req.into_body()).await {
        Ok(admitted) => admitted,
        Err((status, msg)) => return error_response(status, &msg),
    };

    // What is forwarded is what is authorized: the digest binds the query
    // and these headers, and dispatch reads both back from the hop (#62).
    let Ok(forwarded) = AllowedHeaders::from_caller(header_pairs(&caller_headers)) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid or too many request headers",
        );
    };
    let to_hub = active_lease.ephemeral_hub_session.is_some() || hub_alias != "local";
    let refuse = async |verdict: Verdict, (status, why): (StatusCode, String)| {
        let (id, code) = (active_lease.lease_id, i64::from(status.as_u16()));
        let (route, usage) = (route_key.as_str(), TokenUsage::default());
        record_http_audit(&state, id, route, None, verdict, code, start, usage, 0).await;
        error_response(status, &why)
    };
    let cfg = (!to_hub).then(|| UserConfig::load(&state.paths.config_file));
    let mut cfg = match cfg.transpose() {
        Ok(cfg) => cfg,
        Err(e) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let carrier = Carrier {
        method,
        query: raw_query.as_deref(),
        headers: &caller_headers,
        body: &body_bytes,
    };
    let call = calls::read(&active_lease, &route_key, cfg.as_ref(), &carrier);
    if let (Ok(Some(call)), false) = (&call, to_hub) {
        body_bytes = call.message.clone();
    }
    let frame = RequestFrame::http(
        RequestTarget::Http {
            route: route_key.clone(),
            method,
            path: canonical_path.clone(),
        },
        raw_query.as_deref(),
        &forwarded,
        &body_bytes,
    )
    .acting_for(acting_for(&caller_headers, to_hub));
    let ctx = current_eval_context(&active_lease.verified);

    let hop = match authorize_hop(
        &active_lease.verified,
        &active_lease.policy,
        None,
        &frame,
        &ctx,
        None,
    ) {
        Ok(h) => h,
        Err(AuthorizeError::GateRequired { .. }) if !matches!(call, Ok(None)) => {
            let caller = calls::caller(&active_lease, &route_key);
            let why = call.err().unwrap_or_else(|| caller.needs_approval(""));
            return refuse(Verdict::Gate, why).await;
        }
        Err(AuthorizeError::GateRequired { request_digest }) => {
            cfg = None; // Read again after the wait.
            let route_actions = UserConfig::load(&state.paths.config_file)
                .ok()
                .and_then(|c| c.routes.get(route_key.as_str()).map(|r| r.actions.clone()));
            let preset_actions = state
                .presets
                .provider(route_key.as_str())
                .map(|p| &p.actions);
            let card = ActionCard::from_http(&HttpActionInput {
                route: route_key.as_str(),
                method: method.as_str(),
                path: canonical_path.as_str(),
                query: frame.query,
                acting_for: frame.acting_for,
                body: &body_bytes,
                actor: "agent",
                route_actions: route_actions.as_ref(),
                preset_actions,
            });
            let summary = card.encode_storage();
            match state
                .gates
                .wait_for_approval(
                    active_lease.lease_id,
                    route_key.as_str(),
                    request_digest,
                    &summary,
                    active_lease.gate_wait_timeout,
                )
                .await
            {
                Ok(proof) => match authorize_hop(
                    &active_lease.verified,
                    &active_lease.policy,
                    None,
                    &frame,
                    &ctx,
                    Some(&proof),
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        return refuse(Verdict::Deny, (StatusCode::FORBIDDEN, e.to_string())).await;
                    }
                },
                Err(e) => {
                    return refuse(Verdict::Gate, (StatusCode::FORBIDDEN, e.to_string())).await;
                }
            }
        }
        Err(e) => return refuse(Verdict::Deny, (StatusCode::FORBIDDEN, e.to_string())).await,
    };

    let call = match call {
        Ok(call) => call,
        Err(why) => return refuse(Verdict::Deny, why).await,
    };
    if *active_lease.revoke_rx.borrow()
        || active_lease.verified.expires_at_ms() <= u64::try_from(now_unix_ms()).unwrap_or(u64::MAX)
    {
        return error_response(StatusCode::FORBIDDEN, "lease expired or revoked");
    }
    if hub_alias != active_lease.hub_alias {
        return error_response(
            StatusCode::FORBIDDEN,
            "lease is not authorized for this hub target",
        );
    }

    // A Hub gets the caller's path as written, so it judges the bytes it
    // would send: canonical form can name a different S3 object.
    if let Some(sess) = active_lease.ephemeral_hub_session.as_ref() {
        let Some(run) = active_lease.hub_run.as_deref() else {
            return error_response(StatusCode::FORBIDDEN, "missing run identity");
        };
        let eff_budget = hop.effective_budget_micros();
        return crate::pipe::tunnel::forward_via_hub_session(
            sess,
            route_key.as_str(),
            &upstream_path_raw,
            hop.frame().query,
            method.as_str(),
            hop.frame().headers,
            hop.frame().acting_for,
            body_bytes.clone(),
            active_lease.verified.routes(),
            eff_budget,
            run,
            active_lease.revoke_rx.clone(),
        )
        .await
        .map(|body| body.holding(open));
    }

    if hub_alias != "local" {
        let Some(run) = active_lease.hub_run.as_deref() else {
            return error_response(StatusCode::FORBIDDEN, "missing run identity");
        };
        let eff_budget = hop.effective_budget_micros();
        return crate::pipe::tunnel::forward_via_paired_hub(
            &state.paths.root,
            &state.master_key,
            &hub_alias,
            route_key.as_str(),
            &upstream_path_raw,
            hop.frame().query,
            method.as_str(),
            hop.frame().headers,
            hop.frame().acting_for,
            body_bytes.clone(),
            active_lease.verified.routes(),
            eff_budget,
            run,
            active_lease.revoke_rx.clone(),
        )
        .await
        .map(|body| body.holding(open));
    }

    let (cfg_now, call) = (cfg.as_ref(), call.as_ref());
    let rejected = match calls::judge(&state, &active_lease, cfg_now, &hop, call).await {
        Ok(rejected) => rejected,
        Err(why) => return refuse(Verdict::Deny, why).await,
    };

    dispatch_authorized_http(
        hop,
        &active_lease,
        &state,
        cfg,
        body_bytes.clone(),
        &upstream_path_raw,
        start,
        (active, Arc::clone(&open)),
        rejected,
    )
    .await
    .map(|body| body.holding(open))
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_authorized_http<'frame>(
    hop: AuthorizedHop<'frame>,
    active_lease: &ActiveLease,
    state: &Arc<HttpProxyState>,
    cfg: Option<UserConfig>,
    mut body_bytes: Bytes,
    upstream_path_raw: &str,
    start: Instant,
    active: (Share, Arc<Permit>),
    rejected: Rejected,
) -> Response<ProxyBody> {
    // The query and headers the approval bound, never the caller's copies.
    let (raw_query, forwarded) = (hop.frame().query, hop.frame().headers);
    let RequestTarget::Http {
        route,
        method,
        path,
    } = &hop.frame().target
    else {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "unexpected target");
    };

    let cfg = match cfg.map_or_else(|| UserConfig::load(&state.paths.config_file), Ok) {
        Ok(c) => c,
        Err(e) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let Some(route_cfg) = cfg.routes.get(route.as_str()) else {
        return error_response(StatusCode::NOT_FOUND, "route not configured");
    };
    let Some(base_url_str) = route_cfg.url.as_deref() else {
        return error_response(StatusCode::BAD_GATEWAY, "route has no HTTP base URL");
    };
    let joined = match join_url(route.as_str(), base_url_str, path.as_str(), raw_query) {
        Ok(url) => url,
        Err((status, e)) => return error_response(status, &e),
    };
    let preset = state.presets.provider(route.as_str()).cloned();

    let mut model_name: Option<String> = None;
    let mut max_tokens: Option<u64> = None;
    if !body_bytes.is_empty()
        && let Ok(mut parsed_json) = serde_json::from_slice::<Value>(&body_bytes)
    {
        model_name = parsed_json
            .get("model")
            .and_then(Value::as_str)
            .map(str::to_owned);
        max_tokens = parsed_json
            .get("max_completion_tokens")
            .or_else(|| parsed_json.get("max_tokens"))
            .and_then(Value::as_u64);

        if preset
            .as_ref()
            .is_some_and(|p| p.inject_stream_include_usage)
            && parsed_json.get("stream").and_then(Value::as_bool) == Some(true)
            && let Some(obj) = parsed_json.as_object_mut()
        {
            let opts = obj
                .entry("stream_options")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(opts_obj) = opts.as_object_mut() {
                opts_obj.insert("include_usage".to_owned(), Value::Bool(true));
            }
            if let Ok(rewritten) = serde_json::to_vec(&parsed_json) {
                body_bytes = Bytes::from(rewritten);
            }
        }
    }

    let mut reservation: Option<BudgetReservation> = match reserve_pre_stream_budget(
        state,
        &hop,
        active_lease,
        model_name.as_deref(),
        body_bytes.len(),
        max_tokens,
    )
    .await
    {
        Ok(r) => r,
        Err(BudgetError::UnpricedModel { model }) => {
            record_http_audit(
                state,
                hop.lease_id().0,
                route.as_str(),
                Some(&model),
                Verdict::Deny,
                402,
                start,
                TokenUsage::default(),
                0,
            )
            .await;
            return error_response(
                StatusCode::PAYMENT_REQUIRED,
                &format!("unpriced model '{model}' blocked on budgeted lease"),
            );
        }
        Err(e) => {
            record_http_audit(
                state,
                hop.lease_id().0,
                route.as_str(),
                model_name.as_deref(),
                Verdict::Deny,
                i64::from(e.status().as_u16()),
                start,
                TokenUsage::default(),
                0,
            )
            .await;
            return error_response(e.status(), &e.to_string());
        }
    };

    // OIDC routes: AWS signs the exact request sent, after any body rewrite.
    let oidc_req = oidc::OidcRequest {
        method: *method,
        raw_path: upstream_path_raw,
        raw_query,
        headers: forwarded,
        body: &body_bytes,
    };
    let (signed, oidc_header) = match oidc::oidc_auth(
        state,
        active_lease,
        &cfg,
        route.as_str(),
        route_cfg,
        &oidc_req,
    )
    .await
    {
        Ok(oidc::OidcAuth::None) => (None, None),
        Ok(oidc::OidcAuth::Header(h)) => (None, Some(h)),
        Ok(oidc::OidcAuth::Signed(s)) => (Some(s), None),
        Err((status, e)) => return error_response(status, &e),
    };
    let (is_signed, is_bearer) = (signed.is_some(), oidc_header.is_some());
    let upstream_url = signed.as_ref().map_or(joined, |s| s.url.clone());
    if let Err(e) = validate_outbound_url(&upstream_url, route_cfg.allows_loopback()).await {
        return error_response(StatusCode::FORBIDDEN, &e.to_string());
    }

    let injected_header = match oidc_header {
        Some(h) => Some(h.into()),
        None => match load_route_auth_header(state, route.as_str(), route_cfg, None).await {
            Ok(h) => h,
            Err(msg) => return error_response(StatusCode::UNAUTHORIZED, &msg),
        },
    };

    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return error_response(StatusCode::METHOD_NOT_ALLOWED, "invalid method"),
    };

    let mut builder = state.client.build_request(&hop, req_method, upstream_url);
    for (k, v) in signed.iter().flat_map(|s| &s.headers) {
        builder = builder.header(k, v);
    }
    // Already stripped of credentials and hop-by-hop headers by the kernel.
    for (k, v) in forwarded.iter().filter(|_| !is_signed) {
        builder = builder.header(k, v);
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let expires = active_lease.verified.expires_at_ms();
    if expired(expires) {
        return error_response(StatusCode::FORBIDDEN, "lease expired");
    }
    let mut revoke_rx = active_lease.revoke_rx.clone();
    let renew = |login| renewed_auth_header(state, route.as_str(), route_cfg, login);
    let send_res = tokio::select! {
        biased;
        why = wait_ended(wait_revoked(&mut revoke_rx), expires) => {
            // The client hears of it at once, however long that takes to record.
            drop(record_http_audit(state, hop.lease_id().0, route.as_str(), model_name.as_deref(), Verdict::Deny, 499, start, TokenUsage::default(), 0));
            return error_response(StatusCode::FORBIDDEN, why);
        }
        res = renewing::send(route.as_str(), reservation.as_mut(), builder, injected_header, rejected, renew) => res,
    };

    let mut upstream_resp = match send_res.map_err(reqwest::Error::without_url) {
        Ok(r) => r,
        Err(e) => {
            record_http_audit(
                state,
                hop.lease_id().0,
                route.as_str(),
                model_name.as_deref(),
                Verdict::Allow,
                502,
                start,
                TokenUsage::default(),
                0,
            )
            .await;
            return error_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {e}"));
        }
    };

    let status = upstream_resp.status();
    // OIDC error bodies can echo the credential sent; hold them back.
    let head = method.as_str() == "HEAD";
    let mut held = crate::oidc::HeldErrorBody::for_reply(is_signed, is_bearer, head, status);
    let content_type = upstream_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();

    let mut resp_builder = Response::builder().status(status);
    for (k, v) in upstream_resp.headers() {
        // A fixed length lets a client observe EOF and retry before settlement.
        // Let the downstream transport signal EOF when the sender drops instead.
        if (reservation.is_some() && *k == http::header::CONTENT_LENGTH)
            || held.as_ref().is_some_and(|h| h.drops(k))
            || *k == SET_COOKIE
            || *k == WWW_AUTHENTICATE
            || *k == AUTHORIZATION
            || *k == COOKIE
            || *k == ORIGIN
            || *k == REFERER
            || (is_signed && !crate::oidc::keep_s3_response_header(k))
        {
            continue;
        }
        resp_builder = resp_builder.header(k, v);
    }
    if let Some(h) = &held {
        resp_builder = resp_builder.header(CONTENT_TYPE, h.content_type());
    }

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    let state_bg = Arc::clone(state);
    let route_bg = route.as_str().to_owned();
    let lease_id_bg = hop.lease_id().0;
    let model_bg = model_name.clone();
    let is_sse = content_type.contains("text/event-stream");
    let status_u16 = i64::from(status.as_u16());
    let is_err = !status.is_success();

    // A client can disconnect before the final upstream charge is recorded.
    tokio::spawn(async move {
        let _active = active;
        let mut usage = TokenUsage::default();
        let mut sse_buf = String::new();
        let mut json_buf = Vec::new();
        let (mut aborted, mut complete, mut last) = (false, false, None);

        loop {
            let Ok(next_chunk) = unless_ended(&mut revoke_rx, expires, upstream_resp.chunk()).await
            else {
                aborted = true;
                break;
            };

            match next_chunk {
                Ok(Some(chunk)) if held.is_some() => held.iter_mut().for_each(|h| h.push(&chunk)),
                Ok(Some(chunk)) => {
                    if is_sse {
                        if let Ok(s) = std::str::from_utf8(&chunk) {
                            sse_buf.push_str(s);
                            extract_sse_usage_incremental(
                                &mut sse_buf,
                                preset.as_ref(),
                                &mut usage,
                            );
                        }
                    } else if json_buf.len() + chunk.len() <= 2 * 1024 * 1024 {
                        json_buf.extend_from_slice(&chunk);
                    }

                    // A client not reading leaves this waiting; the lease's end ends it.
                    match unless_ended(&mut revoke_rx, expires, tx.send(Ok(Frame::data(chunk))))
                        .await
                    {
                        Err(_) => {
                            aborted = true;
                            break;
                        }
                        // The body can see the expiry first, and close this.
                        Ok(Err(_)) => {
                            aborted = expired(expires);
                            break;
                        }
                        Ok(Ok(())) => {}
                    }
                }
                Ok(None) => {
                    (last, complete) = (held.take().map(|h| Ok(Frame::data(h.finish()))), true);
                    break;
                }
                Err(e) => {
                    last = Some(Err(std::io::Error::other(e.to_string())));
                    break;
                }
            }
        }

        let ended = wait_ended(wait_revoked(&mut revoke_rx), expires);
        if !send_last(ended, &tx, last).await || aborted {
            aborted = true;
            // The body ends with the cut by itself (#77); this wakes it.
            drop(tx);
        } else if !is_sse
            && !json_buf.is_empty()
            && let Ok(val) = serde_json::from_slice::<Value>(&json_buf)
        {
            usage.merge_max(extract_usage(preset.as_ref(), &val));
        }

        let actual_cost = model_bg
            .as_deref()
            .and_then(|m| state_bg.presets.calculate_cost_micros(m, usage))
            .unwrap_or(0);

        if let Some(resv) = reservation {
            resv.finish(
                actual_cost,
                is_err,
                complete,
                usage != TokenUsage::default(),
            )
            .await;
        }
        record_http_audit(
            &state_bg,
            lease_id_bg,
            &route_bg,
            model_bg.as_deref(),
            if aborted {
                Verdict::Deny
            } else {
                Verdict::Allow
            },
            if aborted { 499 } else { status_u16 },
            start,
            usage,
            actual_cost,
        )
        .await;
    });

    let revoke = active_lease.revoke_rx.clone();
    resp_builder
        .body(ProxyBody::stream_until_signalled(rx, revoke, expires))
        .unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
        })
}

async fn reserve_pre_stream_budget(
    state: &HttpProxyState,
    hop: &AuthorizedHop<'_>,
    active_lease: &ActiveLease,
    model: Option<&str>,
    body_len: usize,
    max_tokens: Option<u64>,
) -> Result<Option<BudgetReservation>, BudgetError> {
    let mut scopes = Vec::new();
    if let Some(cap) = hop.effective_budget_micros() {
        scopes.push(ScopeCap {
            scope_kind: BudgetScopeKind::Worktree,
            scope_id: active_lease.root_lease_id.to_vec(),
            cap_micros: cap,
        });
    }
    if let (Some(repo_id), Some(repo_cap)) =
        (&active_lease.repo_scope_id, active_lease.repo_budget_micros)
    {
        scopes.push(ScopeCap {
            scope_kind: BudgetScopeKind::Repo,
            scope_id: repo_id.clone(),
            cap_micros: repo_cap,
        });
    }
    if scopes.is_empty() {
        return Ok(None);
    }

    if !scopes
        .iter()
        .any(|s| s.scope_kind == BudgetScopeKind::Worktree)
    {
        scopes.push(ScopeCap {
            scope_kind: BudgetScopeKind::Worktree,
            scope_id: active_lease.root_lease_id.to_vec(),
            cap_micros: u64::MAX,
        });
    }
    scopes.push(ScopeCap {
        scope_kind: BudgetScopeKind::Agent,
        scope_id: active_lease.root_lease_id.to_vec(),
        cap_micros: u64::MAX,
    });
    let metadata = matches!(&hop.frame().target, RequestTarget::Http {method, path, ..}
        if crate::budget::metadata_request(method.as_str(), path.as_str()));
    let est_micros = match model {
        _ if metadata => 0,
        Some(m) => match state
            .presets
            .estimate_pre_stream_micros(m, body_len, max_tokens)
        {
            Some(est) => est,
            None if hop.allow_unpriced() => 0,
            None => {
                return Err(BudgetError::UnpricedModel {
                    model: m.to_owned(),
                });
            }
        },
        None if hop.allow_unpriced() => 0,
        None => 1_000,
    };

    let resv = state.budgets.reserve_async(scopes, est_micros).await?;
    Ok(Some(resv))
}
