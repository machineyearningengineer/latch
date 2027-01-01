//! One-shot loopback browser card (`latch add [routes...] --web`) for single & batch secret sealing.
//!
//! Security properties:
//! - Loopback-only (`127.0.0.1:0`) with a 256-bit random path token (`/seal/<token>`).
//! - Strict `Host` + `Origin` validation (defeats CSRF & DNS rebinding).
//! - Strict `CSP`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
//! - Single-use (shuts down immediately after first valid seal/cancel or TTL expiry).
//! - Raw secret bytes never touch stdout, stderr, `$TMPDIR`, or agent chat transcripts.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, ORIGIN};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use zeroize::Zeroizing;

use crate::add::{AddApiKeySpec, add_api_key_route};
use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::presets::PresetRegistry;

const INTAKE_HTML_TEMPLATE: &str = include_str!("web_intake.html");
const MAX_POST_BYTES: usize = 64 * 1024;
const MIN_TTL_SECS: u64 = 30;
const MAX_TTL_SECS: u64 = 900;

/// Options for starting a one-shot loopback secret intake session.
#[derive(Debug, Clone)]
pub struct WebIntakeOptions {
    pub routes: Vec<String>,
    pub custody_label: String,
    pub ttl_secs: u64,
    pub url_override: Option<String>,
    pub preset_override: Option<String>,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
    pub target_hub: Option<String>,
}

/// Outcome of a completed one-shot loopback intake session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebIntakeOutcome {
    Sealed { routes: Vec<String> },
    Cancelled,
    TimedOut,
}

/// Running loopback intake handle (exposed for both CLI and automated E2E tests).
pub struct RunningWebIntake {
    pub url: String,
    pub submit_url: String,
    pub cancel_url: String,
    pub addr: SocketAddr,
    rx: oneshot::Receiver<WebIntakeOutcome>,
    handle: tokio::task::JoinHandle<()>,
}

impl RunningWebIntake {
    /// Waits for the user to submit, cancel, or time out.
    pub async fn wait(self) -> WebIntakeOutcome {
        let outcome = self.rx.await.unwrap_or(WebIntakeOutcome::TimedOut);
        // Allow hyper to flush the 200 JSON receipt to the browser before aborting the task.
        tokio::time::sleep(Duration::from_millis(80)).await;
        self.handle.abort();
        outcome
    }
}

#[derive(Serialize)]
struct BootRoute<'a> {
    route: &'a str,
    url: Option<String>,
    has_preset: bool,
}

#[derive(Serialize)]
struct BootPayload<'a> {
    custody: &'a str,
    ttl_secs: u64,
    submit_path: String,
    cancel_path: String,
    preview_only: bool,
    routes: Vec<BootRoute<'a>>,
}

#[derive(Deserialize)]
struct SubmitPayload {
    items: Vec<SubmitItem>,
}

#[derive(Deserialize)]
struct SubmitItem {
    route: String,
    secret: String,
    #[serde(default)]
    url: Option<String>,
}

struct SharedIntake {
    token: String,
    port: u16,
    html: Bytes,
    paths: StatePaths,
    master_key: MasterKey,
    opts: WebIntakeOptions,
    done_tx: Mutex<Option<oneshot::Sender<WebIntakeOutcome>>>,
}

/// Renders the self-contained intake HTML page for the given boot config.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn render_intake_html(
    routes: &[String],
    custody_label: &str,
    ttl_secs: u64,
    submit_path: &str,
    cancel_path: &str,
    preview_only: bool,
    presets_dir: Option<&std::path::Path>,
    url_override: Option<&str>,
) -> String {
    let registry = PresetRegistry::load(presets_dir, None);
    let boot_routes: Vec<BootRoute<'_>> = routes
        .iter()
        .map(|r| {
            let p = registry.provider(r);
            BootRoute {
                route: r.as_str(),
                url: url_override
                    .map(str::to_owned)
                    .or_else(|| p.map(|x| x.base_url.clone())),
                has_preset: p.is_some(),
            }
        })
        .collect();
    let payload = BootPayload {
        custody: custody_label,
        ttl_secs,
        submit_path: submit_path.to_owned(),
        cancel_path: cancel_path.to_owned(),
        preview_only,
        routes: boot_routes,
    };
    let json = serde_json::to_string(&payload)
        .unwrap_or_else(|_| "{}".to_owned())
        .replace("</", "<\\/");
    INTAKE_HTML_TEMPLATE.replace("__LATCH_BOOT_JSON__", &json)
}

/// Starts a one-shot loopback HTTP server on `127.0.0.1:0` and returns its secret URL + wait handle.
pub async fn start_web_intake(
    paths: StatePaths,
    master_key: MasterKey,
    opts: WebIntakeOptions,
) -> Result<RunningWebIntake, String> {
    let mut rand_bytes = [0u8; 32];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("random token failed: {e}"))?;
    let mut token = String::with_capacity(64);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut token, "{b:02x}");
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("failed binding loopback intake server: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading local addr: {e}"))?;

    let ttl_secs = opts.ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS);
    let page_path = format!("/seal/{token}");
    let submit_path = format!("/seal/{token}/submit");
    let cancel_path = format!("/seal/{token}/cancel");

    let html = render_intake_html(
        &opts.routes,
        &opts.custody_label,
        ttl_secs,
        &submit_path,
        &cancel_path,
        false,
        Some(&paths.root.join("presets")),
        opts.url_override.as_deref(),
    );

    let (done_tx, done_rx) = oneshot::channel();
    let shared = Arc::new(SharedIntake {
        token: token.clone(),
        port: addr.port(),
        html: Bytes::from(html),
        paths,
        master_key,
        opts,
        done_tx: Mutex::new(Some(done_tx)),
    });

    let srv_shared = Arc::clone(&shared);
    let handle = tokio::spawn(async move {
        let deadline = tokio::time::sleep(Duration::from_secs(ttl_secs));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => {
                    if let Some(tx) = srv_shared.done_tx.lock().await.take() {
                        let _ = tx.send(WebIntakeOutcome::TimedOut);
                    }
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let st = Arc::clone(&srv_shared);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let st_req = Arc::clone(&st);
                            async move { Ok::<_, std::convert::Infallible>(handle_req(req, st_req).await) }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    Ok(RunningWebIntake {
        url: format!("http://127.0.0.1:{}{page_path}", addr.port()),
        submit_url: format!("http://127.0.0.1:{}{submit_path}", addr.port()),
        cancel_url: format!("http://127.0.0.1:{}{cancel_path}", addr.port()),
        addr,
        rx: done_rx,
        handle,
    })
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn valid_loopback_host(req: &Request<Incoming>, port: u16) -> bool {
    let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn valid_loopback_origin(req: &Request<Incoming>, port: u16) -> bool {
    let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Non-browser curl/tests on loopback with valid secret path token have no Origin header.
        return true;
    };
    origin == format!("http://127.0.0.1:{port}") || origin == format!("http://localhost:{port}")
}

fn build_response(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, http::HeaderValue::from_static(content_type));
    h.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("no-store, max-age=0"),
    );
    h.insert(
        http::header::HeaderName::from_static("referrer-policy"),
        http::HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        http::header::HeaderName::from_static("x-frame-options"),
        http::HeaderValue::from_static("DENY"),
    );
    h.insert(
        CONTENT_SECURITY_POLICY,
        http::HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
        ),
    );
    resp
}

fn json_resp(status: StatusCode, val: &serde_json::Value) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    build_response(status, "application/json", Bytes::from(bytes))
}

async fn handle_req(req: Request<Incoming>, state: Arc<SharedIntake>) -> Response<Full<Bytes>> {
    if !valid_loopback_host(&req, state.port) {
        return json_resp(
            StatusCode::FORBIDDEN,
            &serde_json::json!({ "error": "invalid Host header" }),
        );
    }

    let path = req.uri().path().to_owned();
    let expected_page = format!("/seal/{}", state.token);
    let expected_submit = format!("/seal/{}/submit", state.token);
    let expected_cancel = format!("/seal/{}/cancel", state.token);

    if req.method() == Method::GET && ct_eq(&path, &expected_page) {
        return build_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            state.html.clone(),
        );
    }

    if req.method() == Method::POST && ct_eq(&path, &expected_cancel) {
        if !valid_loopback_origin(&req, state.port) {
            return json_resp(
                StatusCode::FORBIDDEN,
                &serde_json::json!({ "error": "cross-origin request blocked" }),
            );
        }
        if let Some(tx) = state.done_tx.lock().await.take() {
            let _ = tx.send(WebIntakeOutcome::Cancelled);
        }
        return json_resp(StatusCode::OK, &serde_json::json!({ "cancelled": true }));
    }

    if req.method() == Method::POST && ct_eq(&path, &expected_submit) {
        if !valid_loopback_origin(&req, state.port) {
            return json_resp(
                StatusCode::FORBIDDEN,
                &serde_json::json!({ "error": "cross-origin request blocked" }),
            );
        }
        let Ok(collected) = req.into_body().collect().await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": "failed reading request body" }),
            );
        };
        let bytes = collected.to_bytes();
        if bytes.len() > MAX_POST_BYTES {
            return json_resp(
                StatusCode::PAYLOAD_TOO_LARGE,
                &serde_json::json!({ "error": "payload too large" }),
            );
        }
        let parsed: SubmitPayload = match serde_json::from_slice(&bytes) {
            Ok(p) => p,
            Err(e) => {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                );
            }
        };
        if parsed.items.is_empty() {
            return json_resp(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "error": "at least one secret item is required" }),
            );
        }

        // Validate all items up front so a bad item never leaves partial writes.
        let registry = PresetRegistry::load(Some(&state.paths.root.join("presets")), None);
        let mut validated = Vec::with_capacity(parsed.items.len());
        for item in parsed.items {
            if let Err(e) = latch_kernel::RouteKey::parse(&item.route) {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": format!("invalid route '{}': {e}", item.route) }),
                );
            }
            if item.secret.trim().is_empty() {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": format!("{}: empty secret", item.route) }),
                );
            }
            let eff_url = state
                .opts
                .url_override
                .clone()
                .or(item.url)
                .or_else(|| registry.provider(&item.route).map(|p| p.base_url.clone()));
            let Some(ref u) = eff_url else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": format!("{}: missing upstream URL", item.route) }),
                );
            };
            if url::Url::parse(u)
                .map(|p| matches!(p.scheme(), "http" | "https") && p.host_str().is_some())
                != Ok(true)
            {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": format!("{}: invalid URL '{u}'", item.route) }),
                );
            }
            validated.push((item.route, item.secret, eff_url));
        }

        let mut sealed = Vec::new();
        for (route, secret, eff_url) in validated {
            if let Some(ref hub_alias) = state.opts.target_hub {
                let preset_name = state.opts.preset_override.as_deref().unwrap_or(&route);
                let preset = registry.provider(preset_name);
                let hdr_name = state
                    .opts
                    .header_name
                    .clone()
                    .or_else(|| preset.map(|p| p.auth_header.clone()))
                    .unwrap_or_else(|| "authorization".to_owned());
                let hdr_prefix = state
                    .opts
                    .header_prefix
                    .clone()
                    .or_else(|| preset.map(|p| p.auth_prefix.clone()))
                    .unwrap_or_else(|| "Bearer ".to_owned());
                let Some(url_str) = eff_url else {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("{route}: missing upstream URL") }),
                    );
                };
                let api_json = serde_json::to_string(&crate::custody::ApiKeySecret {
                    header_name: hdr_name.clone(),
                    header_prefix: hdr_prefix.clone(),
                    value: secret.trim().to_owned(),
                })
                .unwrap_or_default();
                let push_spec = crate::hub::custody_sync::PushRouteSpec {
                    key: route.clone(),
                    kind: "http".to_owned(),
                    url: url_str.clone(),
                    auth_header: Some(hdr_name),
                    auth_prefix: Some(hdr_prefix),
                    budget_micros: None,
                    allow_unpriced: false,
                    allow_loopback: url::Url::parse(&url_str)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .is_some_and(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1")),
                    blocked_tools: Vec::new(),
                    credential_kind: crate::hub::custody_sync::CredentialKind::ApiKey,
                    secret_value: Some(api_json),
                    issuer: None,
                    token_origin: None,
                    config_json: "{}".to_owned(),
                    transfer_id: None,
                    mcp: None,
                    tool_rules: None,
                    tool_rules_unchanged: false,
                };
                if let Err(e) = crate::hub::custody_sync::push_single_route_to_hub(
                    &state.paths,
                    &state.master_key,
                    hub_alias,
                    push_spec,
                )
                .await
                {
                    return json_resp(
                        StatusCode::BAD_GATEWAY,
                        &serde_json::json!({ "error": format!("{route}: {e}") }),
                    );
                }
                sealed.push(route);
                continue;
            }
            let spec = AddApiKeySpec {
                route_key: route.clone(),
                url: eff_url,
                preset: state.opts.preset_override.clone(),
                header_name: state.opts.header_name.clone(),
                header_prefix: state.opts.header_prefix.clone(),
            };
            if let Err(e) = add_api_key_route(
                &state.paths,
                &state.master_key,
                &spec,
                Zeroizing::new(secret),
            ) {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": format!("{route}: {e}") }),
                );
            }
            sealed.push(route);
        }

        if let Some(tx) = state.done_tx.lock().await.take() {
            let _ = tx.send(WebIntakeOutcome::Sealed {
                routes: sealed.clone(),
            });
        }
        return json_resp(StatusCode::OK, &serde_json::json!({ "sealed": sealed }));
    }

    json_resp(
        StatusCode::NOT_FOUND,
        &serde_json::json!({ "error": "invalid or expired intake link" }),
    )
}
