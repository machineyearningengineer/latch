//! The approval inbox (latch PLAN L5, SEAM C4): one list on a paired phone or laptop of the
//! permission requests waiting on the operator, approved with the operator's passkey.
//! Browser requests, human steps and standing grants are lane E2's records ([`browser`]).
//!
//! - A device pairs with SEAM's SPAKE2+ pairing ([`pairing`]); the Hub pins its Ed25519 key.
//! - Every inbox request is signed by that key ([`device`]). Reading, denying and
//!   unpairing need only the device key.
//! - Approving needs the passkey ceremony ([`api`]), whose challenge binds the gate, its
//!   request digest and expiry, exactly as `latch hub gate --passkey` does. Opening the page
//!   approves nothing.

mod api;
mod browser;
mod device;
mod listing;
mod logins;
mod pairing;
mod push;
mod recovery;
pub(crate) mod spake;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use http::{Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use latch_kernel::brand::APP_NAME;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::state::HubState;
use crate::config::RouteKind;
use crate::custody::oauth::now_unix_ms;
use crate::gate::GateBroker;
use crate::pipe::http_proxy::ProxyBody;

/// What an inbox is served from: a Hub's state, or the local daemon's.
pub(crate) trait Host: Send + Sync {
    fn state_dir(&self) -> &Path;
    fn db_path(&self) -> &Path;
    fn gates(&self) -> &GateBroker;
    /// Who decides, as the store names them.
    fn owner_id(&self) -> [u8; 16];
    /// The Ed25519 key a device pins when it pairs.
    fn public_key(&self) -> [u8; 32];
    fn runtime(&self) -> &Runtime;
    /// The exact HTTPS origin the page is opened at, or what to do to have one.
    fn origin(&self) -> Result<String, &'static str>;
    /// The relay viewer's address a person set.
    fn viewer(&self) -> Option<String>;
    /// Whether push subscriptions may name this machine. Tests only.
    fn push_loopback(&self) -> bool;
    fn stopping(&self) -> watch::Receiver<bool>;
    /// The machine that holds the login for `route`, and the command that signs in again. None if
    /// no agent uses that login, so nobody need sign in.
    fn sign_in(&self, route: &str) -> Option<(String, String)>;
    /// The command that manages this inbox, as the page tells the person to type it.
    fn command(&self) -> &'static str;
}

impl Host for HubState {
    fn state_dir(&self) -> &Path {
        &self.state_dir
    }
    fn db_path(&self) -> &Path {
        &self.db_path
    }
    fn gates(&self) -> &GateBroker {
        &self.gates
    }
    fn owner_id(&self) -> [u8; 16] {
        self.hub_owner_id
    }
    fn public_key(&self) -> [u8; 32] {
        self.hub_pk()
    }
    fn runtime(&self) -> &Runtime {
        &self.inbox
    }
    fn origin(&self) -> Result<String, &'static str> {
        super::passkey::configured_origin(self)
            .map_err(|_| "set hub.public_url to the HTTPS origin of the Hub")
    }
    fn viewer(&self) -> Option<String> {
        self.current_config().hub.browser_viewer_url
    }
    fn push_loopback(&self) -> bool {
        self.current_config().hub.inbox_push_allow_loopback
    }
    fn stopping(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }
    fn sign_in(&self, route: &str) -> Option<(String, String)> {
        let config = self.current_config();
        let route = config.routes.iter().find(|r| r.key == route)?;
        if RouteKind::parse(&route.kind) != Some(RouteKind::Oauth2) {
            return None;
        }
        let origin = url::Url::parse(&self.origin().ok()?).ok()?;
        // Each laptop has its own name for the Hub, which the Hub doesn't know.
        let command = format!("{APP_NAME} login {} --hub <hub>", route.key);
        Some((format!("the Hub {}", origin.host_str()?), command))
    }
    fn command(&self) -> &'static str {
        "latch hub inbox"
    }
}

/// In-memory inbox state: open pairings, passkey ceremonies and recent request nonces.
#[derive(Default)]
pub struct Runtime {
    pairings: Mutex<HashMap<String, pairing::Slot>>,
    ceremonies: Mutex<HashMap<String, api::Ceremony>>,
    nonces: Mutex<HashMap<String, i64>>,
    sender: OnceLock<Option<Arc<push::Vapid>>>,
    /// Held while a ceremony finishes or a device is removed, so an approval or a passkey of a
    /// device cannot land after its removal.
    settling: Mutex<()>,
}

impl Runtime {
    fn settle(&self) -> std::sync::MutexGuard<'_, ()> {
        crate::store::busy::lock(&self.settling)
    }
}

/// The Hub's push key and HTTP client, made once. `None` if either cannot be made.
fn sender(state: &dyn Host) -> Option<Arc<push::Vapid>> {
    state
        .runtime()
        .sender
        .get_or_init(|| {
            push::Vapid::load_or_create(state.state_dir())
                .map_err(|e| tracing::warn!(error = %e, "inbox push is off"))
                .ok()
                .map(Arc::new)
        })
        .clone()
}

/// Starts the loop that announces new waiting items to subscribed devices.
pub(crate) fn spawn(state: Arc<dyn Host>) {
    tokio::spawn(async move {
        let mut shutdown = state.stopping();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => if *shutdown.borrow() { break },
                // Without an address there is no inbox, so nothing was announced yet.
                _ = tick.tick() => if state.origin().is_ok() { push::announce_new(&*state).await },
            }
        }
    });
}

/// Operator requests on `hub-ctl.sock` and the daemon's `ctl.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InboxCtl {
    /// Opens a pairing slot and returns its code.
    Pair {
        label: String,
        /// A one-use link that pairs the same device with Browser Relay's viewer. The device
        /// gets it once it is paired here.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        viewer: Option<String>,
    },
    Devices,
    Unpair {
        kid: String,
    },
}

pub(crate) fn ctl(state: &dyn Host, request: InboxCtl) -> Result<String, String> {
    match request {
        InboxCtl::Pair { label, viewer } => pairing::open(state, &label, viewer),
        InboxCtl::Devices => listing::devices_text(state),
        InboxCtl::Unpair { kid } => api::unpair(state, &kid).map(|()| format!("unpaired {kid}")),
    }
}

/// Serves `/v1/inbox` and everything under it.
pub(crate) async fn serve(req: Request<Incoming>, state: &dyn Host) -> Response<ProxyBody> {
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
            include_str!("inbox.html").replace("{{command}}", state.command()),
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
        // An iPhone takes no SVG for its Home Screen.
        (Method::GET, "/v1/inbox/icon.png") => respond(
            StatusCode::OK,
            "image/png",
            include_bytes!("icon.png").as_slice(),
        ),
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
        (Method::POST, "/v1/inbox/recover") => match read(req, state).await {
            Ok((_, body)) => json(recovery::recover(state, &body)),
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
async fn read(req: Request<Incoming>, state: &dyn Host) -> Result<(String, Vec<u8>), StatusCode> {
    let (parts, body) = req.into_parts();
    let header = |name| {
        parts
            .headers
            .get(name)
            .and_then(|v: &http::HeaderValue| v.to_str().ok())
    };
    let origin = header("origin").ok_or(StatusCode::FORBIDDEN)?.to_owned();
    let configured = state.origin().map_err(|_| StatusCode::FORBIDDEN)?;
    if origin != configured || header("content-type") != Some("application/json") {
        return Err(StatusCode::FORBIDDEN);
    }
    let bytes = crate::body::read(body, "body", crate::body::SMALL)
        .await
        .map_err(|(status, _)| status)?;
    Ok((origin, bytes.to_vec()))
}

fn json(result: Result<serde_json::Value, (StatusCode, serde_json::Value)>) -> Response<ProxyBody> {
    let (status, body) = match result {
        Ok(v) => (StatusCode::OK, v),
        Err((status, v)) => (status, v),
    };
    respond(status, "application/json", body.to_string())
}

fn respond(
    status: StatusCode,
    kind: &'static str,
    body: impl Into<bytes::Bytes>,
) -> Response<ProxyBody> {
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
