//! Hub authenticated `/v1/up/{route}/{path}` proxy with Ed25519 `LeaseChain` verification,
//! RFC 9449 DPoP (`jti` replay protection), OBO (`bot ∩ user`), `min()` budgets, and `<100 ms` revoke.

mod audit;
mod calls;
mod lineage;
mod revoke;

use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, COOKIE, ORIGIN, REFERER, SET_COOKIE, WWW_AUTHENTICATE};
use http::{HeaderMap, Request, Response, StatusCode};
use hyper::body::{Frame, Incoming};
use latch_kernel::{
    CanonicalPath, EvalContext, HttpMethod, PublicKeyBytes, RequestFrame, RequestTarget, RouteKey,
    Verdict, VerifiedLease, authorize_hop, decode_lease_chain,
};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::budget::{BudgetReservation, ScopeCap};
use crate::custody::http::validate_outbound_url;
use crate::custody::oauth::now_unix_ms;
use crate::hub::dpop::VerifiedDpop;
use crate::hub::obo::{resolve_account_for_identity, resolve_obo_identity};
use crate::hub::push_url;
use crate::hub::state::HubState;
use crate::pipe::http_proxy::ProxyBody;
use crate::pipe::http_proxy::helpers::{expired, wait_ended};
use crate::pipe::renewing::{self, Rejected};
use crate::pipe::tool_calls::Carrier;
use crate::presets::{TokenUsage, extract_usage};
use crate::store::Store;
use crate::store::m2::BudgetScopeKind;
use crate::upstream::join_url;
use audit::record_hub_event;
pub(crate) use revoke::{hub_body, wait_hub_revoked};

/// Authenticated Hub request context verified via `LeaseChain` + RFC 9449 `DPoP`.
pub struct AuthenticatedHubCaller {
    pub lease: VerifiedLease,
    pub(crate) lineage: Vec<[u8; 16]>,
    accounting: lineage::Accounting,
    pub dpop: VerifiedDpop,
    pub lease_token: String,
    pub principal: crate::store::m4::PrincipalRow,
    pub obo_user_id: Option<[u8; 16]>,
}

/// Verifies `Authorization: DPoP <b64url-lease-chain>` + `DPoP: <jwt>` against Hub state.
pub fn authenticate_dpop_request(
    state: &HubState,
    headers: &HeaderMap,
    method: &str,
    request_url: &str,
) -> Result<AuthenticatedHubCaller, (StatusCode, String)> {
    let auth_hdr = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "missing Authorization header".to_owned(),
        ))?;
    let lease_token = auth_hdr
        .strip_prefix("DPoP ")
        .or_else(|| auth_hdr.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "Authorization must use DPoP or Bearer lease chain".to_owned(),
        ))?;

    let dpop_hdr = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "missing DPoP proof header".to_owned(),
        ))?;

    let chain_bytes = URL_SAFE_NO_PAD
        .decode(lease_token)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "malformed lease token".to_owned()))?;
    let chain = decode_lease_chain(&chain_bytes).map_err(|e| {
        (
            StatusCode::UNAUTHORIZED,
            format!("invalid lease chain: {e}"),
        )
    })?;

    let now_ms = now_unix_ms();
    let now_secs = now_ms / 1_000;

    // Fetch DB lease row to enforce pinned `dpop_jkt`, revocation, and OBO binding.
    let store = Store::open(&state.db_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let db_lease = store
        .get_lease(chain.root.root_lease_id.0)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::UNAUTHORIZED, "unknown root lease".to_owned()))?;
    if db_lease.revoked_at_ms.is_some() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "lease has been revoked".to_owned(),
        ));
    }

    // For root-only chains pin to `db_lease.dpop_jkt`; for attenuated chains the terminal
    // caveat binds `next_holder_pk` and DPoP proves possession of that exact Ed25519 key.
    let pinned_jkt = if chain.caveats.is_empty() {
        db_lease.dpop_jkt.as_deref()
    } else {
        None
    };

    let verified_dpop = state
        .dpop
        .verify(
            dpop_hdr,
            method,
            request_url,
            lease_token,
            pinned_jkt,
            now_secs,
        )
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("DPoP rejected: {e}")))?;

    let trusted_hub_pk = PublicKeyBytes(state.hub_pk());
    let presenter_pk = PublicKeyBytes(verified_dpop.public_key);
    let verified_lease = chain
        .verify(
            &trusted_hub_pk,
            &presenter_pk,
            u64::try_from(now_ms).unwrap_or(0),
            |root_id, jti| state.is_lease_revoked(root_id.0, jti.0),
        )
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("lease invalid: {e}")))?;

    let principal = store
        .get_principal_by_id(db_lease.principal_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::UNAUTHORIZED, "principal missing".to_owned()))?;
    if principal.revoked_at_ms.is_some() {
        return Err((StatusCode::UNAUTHORIZED, "principal revoked".to_owned()));
    }

    let (lineage, accounting) = lineage::register(
        &store,
        &chain,
        &verified_lease,
        &db_lease,
        verified_dpop.stable_lease,
    )?;
    Ok(AuthenticatedHubCaller {
        lineage,
        accounting,
        lease: verified_lease,
        dpop: verified_dpop,
        lease_token: lease_token.to_owned(),
        principal,
        obo_user_id: db_lease.on_behalf_of_id,
    })
}

/// Handles `ANY /v1/up/{route}/{upstream_path...}` on the Hub.
pub async fn handle_hub_upstream_proxy(
    req: Request<Incoming>,
    state: Arc<HubState>,
    route_raw: &str,
    upstream_path_raw: &str,
    request_url: &str,
) -> Response<ProxyBody> {
    let start = Instant::now();
    let method_str = req.method().as_str().to_owned();
    let raw_query = req.uri().query().map(str::to_owned);
    let caller_headers = req.headers().clone();

    let caller = match authenticate_dpop_request(&state, &caller_headers, &method_str, request_url)
    {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };

    let Ok(method) = HttpMethod::parse(&method_str) else {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "unsupported HTTP method");
    };
    let Ok(route_key) = RouteKey::parse(route_raw) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid route key");
    };
    let Ok(canonical_path) = CanonicalPath::parse(upstream_path_raw) else {
        return json_error(StatusCode::BAD_REQUEST, "disallowed path or traversal");
    };

    let (open, mut body_bytes) = match revoke::admit(req.into_body(), &state, &caller).await {
        Ok(admitted) => admitted,
        Err((status, msg)) => return json_error(status, &msg),
    };

    let cfg = state.current_config();
    let Some(route_cfg) = cfg.route(route_key.as_str()).cloned() else {
        return json_error(StatusCode::NOT_FOUND, "route not configured on hub");
    };

    let store = match Store::open(&state.db_path) {
        Ok(s) => s,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if let Err(e) = push_url::check_finished(&store, &route_cfg) {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, &e);
    }
    let obo_header = caller_headers
        .get(crate::pipe::http_proxy::helpers::OBO_USER_HEADER)
        .and_then(|v| v.to_str().ok());
    let resolved = match resolve_obo_identity(
        &store,
        &cfg,
        caller.principal,
        caller.obo_user_id,
        obo_header,
    ) {
        Ok(r) => r,
        Err(e) => return json_error(StatusCode::FORBIDDEN, &e.to_string()),
    };

    let refuse = |(status, why): (StatusCode, String)| {
        record_hub_event(
            &state,
            caller.lease.jti().0,
            resolved.principal.id,
            resolved.obo_user.as_ref().map(|u| u.id),
            route_key.as_str(),
            None,
            Verdict::Deny,
            i64::from(status.as_u16()),
            start,
            TokenUsage::default(),
            0,
        );
        json_error(status, &why)
    };
    let sender = calls::Sender {
        state: &state,
        lease: &caller.lease,
        lineage: &caller.lineage,
        who: &resolved,
        route: &route_key,
        route_cfg: &route_cfg,
    };
    let carrier = Carrier {
        method,
        query: raw_query.as_deref(),
        headers: &caller_headers,
        body: &body_bytes,
    };
    let call = sender.read(&carrier);
    if let Ok(Some(call)) = &call {
        body_bytes = call.message.clone();
    }

    // What is forwarded is what is authorized: the digest binds the query
    // and these headers, and the request below reads both from the hop (#62).
    let pairs = crate::pipe::http_proxy::helpers::header_pairs(&caller_headers);
    let Ok(forwarded) = latch_kernel::AllowedHeaders::from_caller(pairs) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid or too many request headers",
        );
    };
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
    .acting_for(resolved.obo_user.as_ref().map(|u| u.subject.as_str()));
    let ctx = EvalContext::default();
    let hop = match authorize_hop(
        &caller.lease,
        &resolved.principal_policy,
        resolved.obo_policy.as_ref(),
        &frame,
        &ctx,
        None,
    ) {
        Ok(h) => h,
        Err(latch_kernel::AuthorizeError::GateRequired { .. }) if !matches!(call, Ok(None)) => {
            let change = "take POST out of gate_methods";
            let why = call.err();
            return refuse(why.unwrap_or_else(|| sender.caller().needs_approval(change)));
        }
        Err(latch_kernel::AuthorizeError::GateRequired { request_digest }) => {
            if let Some(row) = &caller.accounting.transient
                && let Err((status, message)) = lineage::remember(&store, row)
            {
                return json_error(status, &message);
            }
            let preset_actions = state
                .presets
                .provider(route_key.as_str())
                .map(|p| &p.actions);
            let card =
                crate::action_card::ActionCard::from_http(&crate::action_card::HttpActionInput {
                    route: route_key.as_str(),
                    method: method.as_str(),
                    path: canonical_path.as_str(),
                    query: frame.query,
                    acting_for: frame.acting_for,
                    body: &body_bytes,
                    actor: &resolved.principal.subject,
                    route_actions: None,
                    preset_actions,
                });
            let summary = card.encode_storage();
            match state
                .gates
                .wait_for_approval(
                    caller.lease.jti().0,
                    route_key.as_str(),
                    request_digest,
                    &summary,
                    std::time::Duration::from_secs(120),
                )
                .await
            {
                Ok(proof) => match authorize_hop(
                    &caller.lease,
                    &resolved.principal_policy,
                    resolved.obo_policy.as_ref(),
                    &frame,
                    &ctx,
                    Some(&proof),
                ) {
                    Ok(h) => h,
                    Err(e) => return refuse((StatusCode::FORBIDDEN, e.to_string())),
                },
                Err(e) => {
                    record_hub_event(
                        &state,
                        caller.lease.jti().0,
                        resolved.principal.id,
                        resolved.obo_user.as_ref().map(|u| u.id),
                        route_key.as_str(),
                        None,
                        Verdict::Gate,
                        403,
                        start,
                        TokenUsage::default(),
                        0,
                    );
                    return json_error(StatusCode::FORBIDDEN, &e.to_string());
                }
            }
        }
        Err(e) => return refuse((StatusCode::FORBIDDEN, e.to_string())),
    };

    let rejected = match call {
        Ok(None) => Rejected::for_request(hop.frame()),
        Ok(Some(call)) => match sender.judge(&hop, &call).await {
            Ok(rejected) => rejected,
            Err(why) => return refuse(why),
        },
        Err(why) => return refuse(why),
    };

    // Reserve hierarchical `min()` budget across route + principal + lease.
    let preset = state.presets.provider(route_key.as_str()).cloned();
    let mut forward_body = body_bytes.clone();
    let mut parsed_body = serde_json::from_slice::<Value>(&forward_body).ok();
    let model_name = parsed_body
        .as_ref()
        .and_then(|v| v.get("model").and_then(Value::as_str).map(str::to_owned));
    let max_tokens = parsed_body.as_ref().and_then(|v| {
        v.get("max_completion_tokens")
            .or_else(|| v.get("max_tokens"))
            .and_then(Value::as_u64)
    });
    if preset
        .as_ref()
        .is_some_and(|p| p.inject_stream_include_usage)
        && let Some(ref mut val) = parsed_body
        && val.get("stream").and_then(Value::as_bool) == Some(true)
        && let Some(obj) = val.as_object_mut()
    {
        let opts = obj
            .entry("stream_options")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(opts_obj) = opts.as_object_mut() {
            opts_obj.insert("include_usage".to_owned(), Value::Bool(true));
        }
        if let Ok(rewritten) = serde_json::to_vec(val) {
            forward_body = Bytes::from(rewritten);
        }
    }
    let mut reservation: Option<BudgetReservation> = {
        let mut scopes = Vec::new();
        if let Some(cap) = resolved.principal_policy.max_budget_micros() {
            scopes.push(ScopeCap {
                scope_kind: BudgetScopeKind::Principal,
                scope_id: resolved.principal.id.to_vec(),
                cap_micros: cap,
            });
        }
        if let (Some(user), Some(policy)) = (&resolved.obo_user, &resolved.obo_policy)
            && user.id != resolved.principal.id
            && let Some(cap) = policy.max_budget_micros()
        {
            scopes.push(ScopeCap {
                scope_kind: BudgetScopeKind::Principal,
                scope_id: user.id.to_vec(),
                cap_micros: cap,
            });
        }
        if let Some(rcap) = route_cfg.budget_micros {
            scopes.push(ScopeCap {
                scope_kind: BudgetScopeKind::Route,
                scope_id: route_key.as_str().as_bytes().to_vec(),
                cap_micros: rcap,
            });
        }
        if let Some(gcap) = cfg.hub.global_budget_micros {
            scopes.push(ScopeCap {
                scope_kind: BudgetScopeKind::Global,
                scope_id: b"hub-global".to_vec(),
                cap_micros: gcap,
            });
        }
        if scopes.is_empty() && hop.effective_budget_micros().is_none() {
            None
        } else {
            scopes.extend(caller.accounting.scopes);
            scopes.push(ScopeCap {
                scope_kind: BudgetScopeKind::Agent,
                scope_id: caller.accounting.agent.to_vec(),
                cap_micros: u64::MAX,
            });
            let allow_unpriced = route_cfg.allow_unpriced || hop.allow_unpriced();
            let est = match model_name.as_deref() {
                _ if crate::budget::metadata_request(method.as_str(), canonical_path.as_str()) => 0,
                Some(m) => {
                    match state
                        .presets
                        .estimate_pre_stream_micros(m, body_bytes.len(), max_tokens)
                    {
                        Some(v) => v,
                        None if allow_unpriced => 0,
                        None => {
                            record_hub_event(
                                &state,
                                caller.lease.jti().0,
                                resolved.principal.id,
                                resolved.obo_user.as_ref().map(|u| u.id),
                                route_key.as_str(),
                                Some(m),
                                Verdict::Deny,
                                402,
                                start,
                                TokenUsage::default(),
                                0,
                            );
                            return json_error(
                                StatusCode::PAYMENT_REQUIRED,
                                &format!(
                                    "unpriced model '{m}' blocked on budgeted lease (set allow_unpriced = true on route to override)"
                                ),
                            );
                        }
                    }
                }
                None if allow_unpriced => 0,
                None => {
                    record_hub_event(
                        &state,
                        caller.lease.jti().0,
                        resolved.principal.id,
                        resolved.obo_user.as_ref().map(|u| u.id),
                        route_key.as_str(),
                        None,
                        Verdict::Deny,
                        402,
                        start,
                        TokenUsage::default(),
                        0,
                    );
                    return json_error(
                        StatusCode::PAYMENT_REQUIRED,
                        "unpriced model '<unknown>' blocked on budgeted lease (set allow_unpriced = true on route to override)",
                    );
                }
            };
            match state.budgets.reserve_async(scopes, est).await {
                Ok(r) => Some(r),
                Err(e) => return json_error(e.status(), &e.to_string()),
            }
        }
    };

    let (path, query) = (canonical_path.as_str(), hop.frame().query);
    let joined = match join_url(route_key.as_str(), &route_cfg.url, path, query) {
        Ok(url) => url,
        Err((status, e)) => return json_error(status, &e),
    };

    let account = match resolve_account_for_identity(
        &store,
        &resolved,
        state.hub_owner_id,
        route_key.as_str(),
    ) {
        Ok(a) => a,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let lease_ctx = crate::oidc::lease_context(&caller.lease, &caller.lineage, hop.lease_id().0);
    // Refused because the lease was revoked meanwhile: answered as every
    // revoked request is, not as an upstream failure (#74).
    let root_id = caller.lease.root_lease_id().0;
    let refused = |status: StatusCode, e: &str| match caller
        .lineage
        .iter()
        .any(|id| state.is_lease_revoked(root_id, *id))
    {
        true => json_error(StatusCode::FORBIDDEN, "lease revoked"),
        false => json_error(status, e),
    };
    // AWS routes: sign the exact request sent, after any body rewrite.
    let signed = match state
        .sign_aws_request(
            &route_cfg,
            account.as_ref(),
            &lease_ctx,
            method,
            upstream_path_raw,
            hop.frame().query,
            hop.frame().headers,
            &forward_body,
        )
        .await
    {
        Ok(s) => s,
        Err((status, e)) => return refused(status, &e),
    };
    let injected_auth = match &signed {
        Some(_) => None,
        None => match state
            .resolve_upstream_auth(&route_cfg, account.as_ref(), &lease_ctx, None)
            .await
        {
            Ok(a) => a,
            Err(e) => return refused(StatusCode::BAD_GATEWAY, &e),
        },
    };
    if let Err(e) = push_url::check_unchanged(&state, &route_cfg) {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, &e);
    }

    let upstream_url = signed.as_ref().map_or(joined, |s| s.url.clone());
    if let Err(e) = validate_outbound_url(&upstream_url, route_cfg.allow_loopback).await {
        return json_error(StatusCode::FORBIDDEN, &e.to_string());
    }

    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "invalid method");
    };
    let mut builder = state.client.build_request(&hop, req_method, upstream_url);
    for (k, v) in signed.iter().flat_map(|s| &s.headers) {
        builder = builder.header(k, v);
    }
    // Already stripped of credentials and hop-by-hop headers by the kernel.
    for (k, v) in hop.frame().headers.iter().filter(|_| signed.is_none()) {
        builder = builder.header(k, v);
    }
    if !forward_body.is_empty() {
        builder = builder.body(forward_body.clone());
    }

    let lease_jti = hop.lease_id().0;
    let mut lineage = caller.lineage;
    // The user's own revoke ends the stream too.
    lineage.extend(resolved.obo_user.as_ref().map(|u| u.id));
    let lineage_body = lineage.clone();
    let mut revoke_rx = state.revoke_epoch_tx.subscribe();

    let expires = caller.lease.expires_at_ms();
    if expired(expires) {
        return json_error(StatusCode::FORBIDDEN, "lease expired");
    }
    let renew = |login: Vec<u8>| {
        let (state, route_cfg) = (&state, &route_cfg);
        let (account, lease) = (account.as_ref(), &lease_ctx);
        async move {
            let auth = state.resolve_upstream_auth(route_cfg, account, lease, Some(&login));
            let auth = auth.await?;
            push_url::check_unchanged(state, route_cfg)?;
            Ok(auth)
        }
    };
    let send_res = tokio::select! {
        biased;
        why = wait_ended(wait_hub_revoked(&state, &mut revoke_rx, root_id, &lineage), expires) => {
            return json_error(StatusCode::FORBIDDEN, why);
        }
        res = renewing::send(route_key.as_str(), reservation.as_mut(), builder, injected_auth, rejected, renew) => res,
    };

    let mut upstream_resp = match send_res.map_err(reqwest::Error::without_url) {
        Ok(r) => r,
        Err(e) => return json_error(StatusCode::BAD_GATEWAY, &format!("upstream error: {e}")),
    };

    let status = upstream_resp.status();
    // OIDC error bodies can echo the credential sent; hold them back.
    let (is_signed, is_bearer) = (signed.is_some(), route_cfg.oidc_exchange.is_some());
    let head = method == HttpMethod::Head;
    let mut held = crate::oidc::HeldErrorBody::for_reply(is_signed, is_bearer, head, status);
    tracing::info!(
        route = %route_key.as_str(),
        subject = %resolved.principal.subject,
        status = status.as_u16(),
        "hub upstream response"
    );
    let is_sse = upstream_resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/event-stream"));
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
        resp_builder = resp_builder.header(http::header::CONTENT_TYPE, h.content_type());
    }

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(16);
    let state_bg = Arc::clone(&state);
    let route_bg = route_key.as_str().to_owned();
    let principal_id = resolved.principal.id;
    let obo_id = resolved.obo_user.as_ref().map(|u| u.id);
    let status_i64 = i64::from(status.as_u16());
    let is_err = !status.is_success();

    let open_bg = Arc::clone(&open);
    tokio::spawn(async move {
        let _open = open_bg;
        let mut usage = TokenUsage::default();
        let mut sse_buf = String::new();
        let mut json_buf = Vec::new();
        let (mut aborted, mut complete, mut last) = (false, false, None);

        let revoked = wait_hub_revoked(&state_bg, &mut revoke_rx, root_id, &lineage);
        let ended = wait_ended(revoked, expires);
        tokio::pin!(ended);
        loop {
            let next_chunk = tokio::select! {
                biased;
                _ = &mut ended => {
                    aborted = true;
                    break;
                }
                c = upstream_resp.chunk() => c,
            };
            match next_chunk {
                Ok(Some(chunk)) if held.is_some() => held.iter_mut().for_each(|h| h.push(&chunk)),
                Ok(Some(chunk)) => {
                    if is_sse {
                        if let Ok(s) = std::str::from_utf8(&chunk) {
                            sse_buf.push_str(s);
                            crate::pipe::http_proxy::helpers::extract_sse_usage_incremental(
                                &mut sse_buf,
                                preset.as_ref(),
                                &mut usage,
                            );
                        }
                    } else if json_buf.len() + chunk.len() <= 2 * 1024 * 1024 {
                        json_buf.extend_from_slice(&chunk);
                    }
                    // A client that is not reading leaves this waiting;
                    // the lease's end still ends it.
                    let sent = tokio::select! {
                        biased;
                        _ = &mut ended => {
                            aborted = true;
                            break;
                        }
                        r = tx.send(Ok(Frame::data(chunk))) => r,
                    };
                    if sent.is_err() {
                        break;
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

        let sent = crate::pipe::http_proxy::helpers::send_last(&mut ended, &tx, last).await;
        if !sent || aborted {
            aborted = true;
            // The body ends with the cut by itself (#77); this wakes it.
            drop(tx);
        }

        if !aborted && !is_sse && !json_buf.is_empty() {
            usage = serde_json::from_slice::<Value>(&json_buf)
                .ok()
                .map(|v| extract_usage(preset.as_ref(), &v))
                .unwrap_or_default();
        } else if aborted {
            usage = TokenUsage::default();
        }
        let actual_cost = model_name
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
        // The audit only: usage and settlement keep what the worker saw.
        let cut =
            revoke::audit_as_revoked(&state_bg, root_id, &lineage, aborted || expired(expires));
        record_hub_event(
            &state_bg,
            lease_jti,
            principal_id,
            obo_id,
            &route_bg,
            model_name.as_deref(),
            if cut { Verdict::Deny } else { Verdict::Allow },
            if cut { 499 } else { status_i64 },
            start,
            usage,
            actual_cost,
        );
    });

    // Frames already queued when the lease ends are never written (P1 #77).
    resp_builder
        .body(hub_body(&state, root_id, lineage_body, expires, rx).holding(open))
        .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "response build error"))
}

pub(crate) fn json_error(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({ "error": message }).to_string();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(ProxyBody::full(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(ProxyBody::full(Bytes::from_static(b"{}"))))
}
