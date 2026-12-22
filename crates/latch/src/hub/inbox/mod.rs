//! The approval inbox (latch PLAN L5, SEAM C4): one list on a paired phone or laptop for
//! permission requests and standing grants, approved with the operator's passkey.
//!
//! - A device pairs with SEAM's SPAKE2+ pairing ([`pairing`]); the Hub pins its Ed25519 key.
//! - Every inbox request is signed by that key ([`device`]). Reading, denying, unpairing and
//!   revoking a standing grant need only the device key.
//! - Approving needs the passkey ceremony ([`api`]), whose challenge binds the gate, its
//!   request digest and expiry, exactly as `latch hub gate --passkey` does. Opening the page
//!   approves nothing.

mod api;
mod device;
mod listing;
mod pairing;
pub(crate) mod spake;

use std::collections::HashMap;
use std::sync::Mutex;

use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};

use super::state::{HubCtlResponse, HubState};
use crate::custody::oauth::now_unix_ms;
use crate::pipe::http_proxy::ProxyBody;
use crate::store::Store;
use crate::store::grants::GrantScope;

/// Largest request body the inbox reads.
const MAX_BODY: usize = 64 * 1024;

/// In-memory inbox state: open pairings, passkey ceremonies and recent request nonces.
#[derive(Default)]
pub struct Runtime {
    pairings: Mutex<HashMap<String, pairing::Slot>>,
    ceremonies: Mutex<HashMap<String, api::Ceremony>>,
    nonces: Mutex<HashMap<String, i64>>,
}

/// Operator requests on `hub-ctl.sock`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InboxCtl {
    /// Opens a pairing slot and returns its code.
    Pair {
        label: String,
    },
    Devices,
    Unpair {
        kid: String,
    },
    Grants,
    RevokeGrant {
        id: String,
    },
}

/// Offers a standing grant beside a pending gate: an approval with "remember" ticked creates
/// exactly `scope`, for the default 30 days. Lane E2 calls this when it opens such a gate.
/// An offer is fixed once made: returns `false`, changing nothing, if the gate already offers
/// a different scope.
///
/// # Errors
///
/// Refuses a scope a standing grant may never hold, and store failures.
pub fn offer_standing_grant(
    store: &Store,
    gate_id: [u8; 16],
    scope: &GrantScope,
) -> Result<bool, crate::store::StoreError> {
    store.put_inbox_offer(gate_id, scope)
}

pub(super) fn ctl(state: &HubState, request: InboxCtl) -> HubCtlResponse {
    let result = match request {
        InboxCtl::Pair { label } => pairing::open(state, &label),
        InboxCtl::Devices => listing::devices_text(state),
        InboxCtl::Unpair { kid } => api::unpair(state, &kid).map(|()| format!("unpaired {kid}")),
        InboxCtl::Grants => listing::grants_text(state),
        InboxCtl::RevokeGrant { id } => {
            api::revoke_grant(state, &id).map(|()| format!("revoked {id}"))
        }
    };
    match result {
        Ok(message) => HubCtlResponse::Ok { message },
        Err(message) => HubCtlResponse::Error { message },
    }
}

/// Serves `/v1/inbox` and everything under it.
pub(super) async fn serve(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let path = req.uri().path().to_owned();
    match (req.method().clone(), path.as_str()) {
        (Method::GET, "/v1/inbox") => {
            let mut r = respond(StatusCode::PERMANENT_REDIRECT, "text/plain", "");
            r.headers_mut().insert(
                http::header::LOCATION,
                http::HeaderValue::from_static("/v1/inbox/"),
            );
            r
        }
        (Method::GET, "/v1/inbox/") => respond(
            StatusCode::OK,
            "text/html; charset=utf-8",
            include_str!("inbox.html"),
        ),
        (Method::GET, "/v1/inbox/inbox.js") => respond(
            StatusCode::OK,
            "text/javascript; charset=utf-8",
            include_str!("inbox.js"),
        ),
        (Method::GET, "/v1/inbox/pair.mjs") => respond(
            StatusCode::OK,
            "text/javascript; charset=utf-8",
            include_str!("pair.mjs"),
        ),
        (Method::POST, "/v1/inbox/pair") => match read(req, state).await {
            Ok((_, body)) => json(pairing::step(state, &body)),
            Err(status) => respond(status, "application/json", "{}"),
        },
        (Method::POST, "/v1/inbox/api") => {
            let signature = req
                .headers()
                .get("x-latch-signature")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            match read(req, state).await {
                Ok((origin, body)) => {
                    match device::verify(state, &origin, signature.as_deref(), &body, now_unix_ms())
                    {
                        Ok(call) => json(api::handle(state, call).await),
                        Err(status) => respond(status, "application/json", "{}"),
                    }
                }
                Err(status) => respond(status, "application/json", "{}"),
            }
        }
        (_, _) => respond(StatusCode::NOT_FOUND, "text/plain", ""),
    }
}

/// Reads a same-origin JSON POST: the `Origin` header must be the Hub's public URL.
async fn read(req: Request<Incoming>, state: &HubState) -> Result<(String, Vec<u8>), StatusCode> {
    use http_body_util::{BodyExt, Limited};
    let (parts, body) = req.into_parts();
    let header = |name| {
        parts
            .headers
            .get(name)
            .and_then(|v: &http::HeaderValue| v.to_str().ok())
    };
    let origin = header("origin").ok_or(StatusCode::FORBIDDEN)?.to_owned();
    let configured = super::passkey::configured_origin(state).map_err(|_| StatusCode::FORBIDDEN)?;
    if origin != configured || header("content-type") != Some("application/json") {
        return Err(StatusCode::FORBIDDEN);
    }
    let bytes = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
        .to_bytes();
    Ok((origin, bytes.to_vec()))
}

fn json(result: Result<serde_json::Value, (StatusCode, serde_json::Value)>) -> Response<ProxyBody> {
    let (status, body) = match result {
        Ok(v) => (StatusCode::OK, v),
        Err((status, v)) => (status, v),
    };
    respond(status, "application/json", body.to_string())
}

fn respond(status: StatusCode, kind: &'static str, body: impl Into<String>) -> Response<ProxyBody> {
    let mut result = Response::new(ProxyBody::full(body.into()));
    *result.status_mut() = status;
    for (name, value) in [
        ("content-type", kind),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; \
             img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'none'",
        ),
    ] {
        result
            .headers_mut()
            .insert(name, http::HeaderValue::from_static(value));
    }
    result
}
