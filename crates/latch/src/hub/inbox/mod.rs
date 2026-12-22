//! The approval inbox (latch PLAN L5, SEAM C4): one list on a paired phone or laptop of the
//! permission requests waiting on the operator, approved with the operator's passkey.
//! Standing grants join the list once lane E2's browser records land; E2 owns them.
//!
//! - A device pairs with SEAM's SPAKE2+ pairing ([`pairing`]); the Hub pins its Ed25519 key.
//! - Every inbox request is signed by that key ([`device`]). Reading, denying and
//!   unpairing need only the device key.
//! - Approving needs the passkey ceremony ([`api`]), whose challenge binds the gate, its
//!   request digest and expiry, exactly as `latch hub gate --passkey` does. Opening the page
//!   approves nothing.

mod api;
mod device;
mod listing;
mod pairing;
mod push;
pub(crate) mod spake;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};

use super::state::{HubCtlResponse, HubState};
use crate::custody::oauth::now_unix_ms;
use crate::pipe::http_proxy::ProxyBody;

/// Largest request body the inbox reads.
const MAX_BODY: usize = 64 * 1024;

/// In-memory inbox state: open pairings, passkey ceremonies and recent request nonces.
#[derive(Default)]
pub struct Runtime {
    pairings: Mutex<HashMap<String, pairing::Slot>>,
    ceremonies: Mutex<HashMap<String, api::Ceremony>>,
    nonces: Mutex<HashMap<String, i64>>,
    sender: OnceLock<Option<Arc<(push::Vapid, reqwest::Client)>>>,
}

/// The Hub's push key and HTTP client, made once. `None` if either cannot be made.
fn sender(state: &HubState) -> Option<Arc<(push::Vapid, reqwest::Client)>> {
    state
        .inbox
        .sender
        .get_or_init(|| {
            let vapid = push::Vapid::load_or_create(&state.state_dir)
                .map_err(|e| tracing::warn!(error = %e, "inbox push is off"))
                .ok()?;
            let client =
                crate::custody::http::build_safe_client(std::time::Duration::from_secs(10)).ok()?;
            Some(Arc::new((vapid, client)))
        })
        .clone()
}

/// Starts the loop that announces new waiting items to subscribed devices.
pub(super) fn spawn(state: Arc<HubState>) {
    tokio::spawn(async move {
        let mut shutdown = state.shutdown_tx.subscribe();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = shutdown.changed() => if *shutdown.borrow() { break },
                _ = tick.tick() => push::announce_new(&state).await,
            }
        }
    });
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
}

pub(super) fn ctl(state: &HubState, request: InboxCtl) -> HubCtlResponse {
    let result = match request {
        InboxCtl::Pair { label } => pairing::open(state, &label),
        InboxCtl::Devices => listing::devices_text(state),
        InboxCtl::Unpair { kid } => api::unpair(state, &kid).map(|()| format!("unpaired {kid}")),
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
        (Method::GET, "/v1/inbox/sw.js") => respond(
            StatusCode::OK,
            "text/javascript; charset=utf-8",
            include_str!("sw.js"),
        ),
        (Method::GET, "/v1/inbox/manifest.webmanifest") => respond(
            StatusCode::OK,
            "application/manifest+json",
            include_str!("manifest.webmanifest"),
        ),
        (Method::GET, "/v1/inbox/icon.svg") => {
            respond(StatusCode::OK, "image/svg+xml", include_str!("icon.svg"))
        }
        (Method::GET, "/v1/inbox/pair.mjs") => respond(
            StatusCode::OK,
            "text/javascript; charset=utf-8",
            include_str!("pair.mjs"),
        ),
        (Method::POST, "/v1/inbox/pair") => match read(req, state).await {
            Ok((_, body)) => json(pairing::step(state, &body)),
            // A request refused before it is read is a reject too: it burns the open code.
            Err(status) => {
                pairing::abort(state);
                let body = if status == StatusCode::PAYLOAD_TOO_LARGE {
                    r#"{"type":"error","tag":"parse.too_large"}"#
                } else {
                    "{}"
                };
                respond(status, "application/json", body)
            }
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
                        // 410 here means this device was unpaired; ended ceremonies are 410 too.
                        Err(StatusCode::GONE) => {
                            respond(StatusCode::GONE, "application/json", r#"{"unpaired":true}"#)
                        }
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
