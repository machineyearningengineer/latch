//! `latch hub serve`: PQC TLS 1.3 (`X25519MLKEM768`) HTTP/2 server, GitOps hot-reload loop,
//! SPAKE2+ pairing endpoints, CI OIDC exchange, signed webhook bridge, SSE revocations, and `hub-ctl.sock`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::custody::oauth::now_unix_ms;
use crate::hub::custody_ext::sync_external_vault;
use crate::hub::dpop::ed25519_jwk_thumbprint;
use crate::hub::oidc::verify_ci_oidc_jwt;
use crate::hub::proxy::{
    authenticate_dpop_request, handle_hub_upstream_proxy, json_error, wait_hub_revoked,
};
use crate::hub::state::{HubCtlRequest, HubCtlResponse, HubState};
use crate::hub::tls::{build_hub_server_config, load_or_generate_hub_cert};
use crate::hub::webhooks::verify_webhook_signature;
use crate::pipe::http_proxy::ProxyBody;
use crate::pipe::http_proxy::stalled::{StreamExecutor, until_stalled};
use crate::store::Store;
use crate::store::m4::{NewPrincipal, PrincipalKind, PrincipalRole};

/// Default TTL for paired human/device root leases (24 hours).
const DEFAULT_PAIRED_LEASE_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

/// Running handle returned by [`start_hub_server`] (used by CLI and integration tests).
pub struct RunningHub {
    pub addr: SocketAddr,
    pub ctl_sock: PathBuf,
    pub cert_pem: Vec<u8>,
    pub state: Arc<HubState>,
    pub handle: tokio::task::JoinHandle<()>,
}

/// Starts the PQC TLS 1.3 Hub server, operator `hub-ctl.sock`, and GitOps hot-reload watcher.
pub async fn start_hub_server(
    state_dir: PathBuf,
    config_path: PathBuf,
    bind_override: Option<SocketAddr>,
    key_file_override: Option<&Path>,
) -> Result<RunningHub, String> {
    let state = HubState::init(state_dir.clone(), config_path, key_file_override)?;
    let cfg = state.current_config();

    let bind_addr = match bind_override {
        Some(a) => a,
        None => cfg
            .hub
            .bind
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid hub.bind '{}': {e}", cfg.hub.bind))?,
    };

    let cert_override = cfg.hub.tls_cert.as_deref().map(PathBuf::from);
    let key_override = cfg.hub.tls_key.as_deref().map(PathBuf::from);
    let (cert_pem, key_pem) = load_or_generate_hub_cert(
        &state_dir,
        cert_override.as_deref(),
        key_override.as_deref(),
        cfg.hub.public_url.as_deref(),
    )
    .map_err(|e| format!("TLS setup failed: {e}"))?;
    let tls_cfg = build_hub_server_config(&cert_pem, &key_pem)
        .map_err(|e| format!("TLS config failed: {e}"))?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding hub on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;

    let ctl_sock = state_dir.join("hub-ctl.sock");
    let _ = std::fs::remove_file(&ctl_sock);
    let ctl_listener = UnixListener::bind(&ctl_sock)
        .map_err(|e| format!("failed binding {}: {e}", ctl_sock.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&ctl_sock, std::fs::Permissions::from_mode(0o600));
    }

    let state_srv = Arc::clone(&state);
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    let mut ctl_shutdown = state.shutdown_tx.subscribe();
    let mut reload_shutdown = state.shutdown_tx.subscribe();

    // Announces new inbox items to subscribed devices.
    super::inbox::spawn(Arc::<HubState>::clone(&state));

    // 1. Background GitOps `hub.toml` hot-reload loop.
    let state_reload = Arc::clone(&state);
    let reload_ms = cfg.hub.hot_reload_ms.max(100);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(reload_ms));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = reload_shutdown.changed() => {
                    if *reload_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let _ = state_reload.hot_reload_if_changed();
                }
            }
        }
    });

    // 2. Background operator Unix control socket (`hub-ctl.sock`).
    let state_ctl = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = ctl_shutdown.changed() => {
                    if *ctl_shutdown.borrow() {
                        break;
                    }
                }
                accepted = ctl_listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    let st = Arc::clone(&state_ctl);
                    tokio::spawn(async move {
                        handle_hub_ctl_conn(stream, st).await;
                    });
                }
            }
        }
    });

    // 3. Main PQC TLS 1.3 HTTP/2 + HTTP/1.1 accept loop.
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, _peer)) = accepted else {
                        continue;
                    };
                    let acc = acceptor.clone();
                    let st = Arc::clone(&state_srv);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acc.accept(tcp).await else {
                            return;
                        };
                        let kx_name = tls_stream
                            .get_ref()
                            .1
                            .negotiated_key_exchange_group()
                            .map(|g| format!("{:?}", g.name()))
                            .unwrap_or_else(|| "unknown".to_owned());
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req| {
                            let st = Arc::clone(&st);
                            let kx = kx_name.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    handle_hub_http(req, st, &kx).await,
                                )
                            }
                        });
                        let server = AutoServerBuilder::new(StreamExecutor);
                        let _ = until_stalled(server.serve_connection(io, svc)).await;
                    });
                }
            }
        }
    });

    Ok(RunningHub {
        addr: local_addr,
        ctl_sock,
        cert_pem,
        state,
        handle,
    })
}

pub use crate::hub::state::send_hub_ctl;

async fn handle_hub_ctl_conn(stream: UnixStream, state: Arc<HubState>) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    if reader.read_line(&mut line).await.is_err() || line.trim().is_empty() {
        return;
    }

    let resp = match serde_json::from_str::<HubCtlRequest>(line.trim()) {
        Ok(HubCtlRequest::Status) => {
            let cfg = state.current_config();
            let rev_count = state
                .revoked_roots
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len();
            HubCtlResponse::Status {
                version: Some(crate::compat::current_version().to_owned()),
                protocol: Some(crate::compat::HUB_PROTOCOL_VERSION),
                hub_pk_b64: state.hub_pk_b64(),
                routes: cfg.routes.iter().map(|r| r.key.clone()).collect(),
                active_revocations: rev_count,
            }
        }
        Ok(HubCtlRequest::Reload) => match state.hot_reload_if_changed() {
            Ok(changed) => HubCtlResponse::Ok {
                message: if changed {
                    "reloaded hub.toml".to_owned()
                } else {
                    "hub.toml unchanged".to_owned()
                },
            },
            Err(e) => HubCtlResponse::Error { message: e },
        },
        Ok(HubCtlRequest::Pair {
            subject,
            role,
            role_from_config,
            code,
        }) => {
            // hub.toml decides who can pair, so it must be up to date and readable.
            let slot = state
                .hot_reload_if_changed()
                .and_then(|_| {
                    let cfg = state.current_config();
                    super::roles::pairing_role(&cfg, &subject, role, role_from_config)
                })
                .and_then(|role| {
                    state
                        .pairings
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .create_slot(
                            subject,
                            role,
                            &state.hub_pk(),
                            now_unix_ms(),
                            code.as_deref(),
                        )
                        .map_err(|e| e.to_string())
                });
            match slot {
                Ok((pair_id, code)) => HubCtlResponse::PairedSlot {
                    pair_id,
                    code,
                    expires_in_secs: 300,
                },
                Err(message) => HubCtlResponse::Error { message },
            }
        }
        Ok(HubCtlRequest::Revoke { target }) => match state.revoke_target(&target) {
            Ok(msg) => HubCtlResponse::Ok { message: msg },
            Err(e) => HubCtlResponse::Error { message: e },
        },
        Ok(HubCtlRequest::Passkey { gate_id }) => super::passkey::start(&state, gate_id),
        Ok(HubCtlRequest::ListGates) => state.list_pending_gates_ctl(),
        Ok(HubCtlRequest::Inbox { request }) => match super::inbox::ctl(&*state, request) {
            Ok(message) => HubCtlResponse::Ok { message },
            Err(message) => HubCtlResponse::Error { message },
        },
        Ok(HubCtlRequest::DecideGate { gate_id, approve }) => {
            state.decide_gate_ctl(&gate_id, approve)
        }
        Ok(HubCtlRequest::SyncVault) => {
            let cfg = state.current_config();
            match cfg.external_custody.as_ref() {
                None => HubCtlResponse::Error {
                    message: "no [external_custody] configured in hub.toml".to_owned(),
                },
                Some(vault) => match Store::open(&state.db_path) {
                    Ok(mut store) => {
                        match sync_external_vault(
                            &mut store,
                            &state.master_key,
                            state.hub_owner_id,
                            vault,
                        ) {
                            Ok(n) => HubCtlResponse::Ok {
                                message: format!("synced {n} secret(s) from {}", vault.provider),
                            },
                            Err(e) => HubCtlResponse::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                    Err(e) => HubCtlResponse::Error {
                        message: e.to_string(),
                    },
                },
            }
        }
        Ok(HubCtlRequest::Shutdown) => {
            let _ = state.shutdown_tx.send(true);
            HubCtlResponse::Ok {
                message: "hub stopping".to_owned(),
            }
        }
        Err(e) => HubCtlResponse::Error {
            message: format!("invalid request: {e}"),
        },
    };

    if let Ok(mut bytes) = serde_json::to_vec(&resp) {
        bytes.push(b'\n');
        let _ = write_half.write_all(&bytes).await;
    }
}

async fn handle_hub_http(
    req: Request<Incoming>,
    state: Arc<HubState>,
    kx_name: &str,
) -> Response<ProxyBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let host_authority = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(http::uri::Authority::as_str))
        .unwrap_or("localhost");
    let request_url = format!("https://{host_authority}{path}");

    let mut resp = if let Err(msg) = crate::compat::check_hub_protocol_header(req.headers()) {
        let payload = serde_json::json!({
            "error": msg,
            "code": "protocol_unsupported",
            "hub_version": crate::compat::current_version(),
            "min_protocol": crate::compat::HUB_MIN_PROTOCOL_VERSION,
            "max_protocol": crate::compat::HUB_MAX_PROTOCOL_VERSION,
        });
        let mut r = json_ok(&payload);
        *r.status_mut() = StatusCode::UPGRADE_REQUIRED;
        r
    } else {
        match (method, path.as_str()) {
            (_, "/v1/passkey") => super::passkey::serve(req, &state).await,
            (_, p) if p == "/v1/inbox" || p.starts_with("/v1/inbox/") => {
                super::inbox::serve(req, &*state).await
            }
            (Method::GET, "/v1/health") => {
                let cfg = state.current_config();
                let routes: Vec<&str> = cfg.routes.iter().map(|r| r.key.as_str()).collect();
                json_ok(&serde_json::json!({
                    "status": "ok",
                    "version": crate::compat::current_version(),
                    "protocol": crate::compat::HUB_PROTOCOL_VERSION,
                    "min_protocol": crate::compat::HUB_MIN_PROTOCOL_VERSION,
                    "max_protocol": crate::compat::HUB_MAX_PROTOCOL_VERSION,
                    "features": crate::compat::HUB_FEATURES,
                    "hub_pk_b64": state.hub_pk_b64(),
                    "kx": kx_name,
                    "routes": routes,
                }))
            }
            (Method::POST, "/v1/pair/start") => handle_pair_start(req, &state).await,
            (Method::POST, "/v1/pair/finish") => handle_pair_finish(req, &state).await,
            (Method::POST, "/v1/oidc/exchange") => handle_oidc_exchange(req, &state).await,
            (Method::POST, "/v1/oidc/revoke") => {
                handle_oidc_revoke(req, &state, &request_url).await
            }
            (Method::GET, "/v1/meta/pull") => {
                crate::hub::custody_sync::handle_meta_pull(req, &state, &request_url).await
            }
            (Method::POST, "/v1/custody/push") => {
                crate::hub::custody_sync::handle_custody_push(req, &state, &request_url).await
            }
            (Method::GET, "/v1/events/stream") => {
                handle_events_stream(req, state, &request_url).await
            }
            (Method::GET, "/v1/leases/revocations") => {
                handle_revocations_stream(req, state, &request_url).await
            }
            (Method::POST, p) if p.starts_with("/v1/webhooks/") => {
                let name = p.trim_start_matches("/v1/webhooks/");
                handle_webhook_ingest(req, &state, name).await
            }
            (_, p) if p.starts_with("/v1/up/") => {
                let rest = p.trim_start_matches("/v1/up/");
                let (route, upstream_path) = match rest.split_once('/') {
                    Some((r, tail)) => (r, format!("/{tail}")),
                    None => (rest, "/".to_owned()),
                };
                handle_hub_upstream_proxy(req, state, route, &upstream_path, &request_url).await
            }
            _ => json_error(StatusCode::NOT_FOUND, "unknown hub endpoint"),
        }
    };
    crate::compat::stamp_hub_response_headers(&mut resp);
    resp
}

#[derive(Deserialize)]
struct PairStartBody {
    pair_id: String,
    share_a_b64: String,
}

async fn handle_pair_start(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let Ok(body) = req.into_body().collect().await else {
        return json_error(StatusCode::BAD_REQUEST, "failed reading body");
    };
    let Ok(parsed) = serde_json::from_slice::<PairStartBody>(&body.to_bytes()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid pair/start JSON");
    };
    let Ok(share_vec) = URL_SAFE_NO_PAD.decode(&parsed.share_a_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid share_a base64");
    };
    let Ok(share_a): Result<[u8; 32], _> = share_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "share_a must be 32 bytes");
    };

    let mut reg = state
        .pairings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match reg.respond_start(&parsed.pair_id, &share_a, now_unix_ms()) {
        Ok((share_b, confirm_b)) => json_ok(&serde_json::json!({
            "hub_pk_b64": state.hub_pk_b64(),
            "share_b_b64": URL_SAFE_NO_PAD.encode(share_b),
            "confirm_b_b64": URL_SAFE_NO_PAD.encode(confirm_b),
        })),
        Err(e) => json_error(StatusCode::UNAUTHORIZED, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct PairFinishBody {
    pair_id: String,
    confirm_a_b64: String,
    device_pk_b64: String,
}

async fn handle_pair_finish(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let Ok(body) = req.into_body().collect().await else {
        return json_error(StatusCode::BAD_REQUEST, "failed reading body");
    };
    let Ok(parsed) = serde_json::from_slice::<PairFinishBody>(&body.to_bytes()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid pair/finish JSON");
    };
    let Ok(confirm_vec) = URL_SAFE_NO_PAD.decode(&parsed.confirm_a_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid confirm_a");
    };
    let Ok(confirm_a): Result<[u8; 32], _> = confirm_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "confirm_a must be 32 bytes");
    };
    let Ok(pk_vec) = URL_SAFE_NO_PAD.decode(&parsed.device_pk_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid device_pk");
    };
    let Ok(device_pk): Result<[u8; 32], _> = pk_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "device_pk must be 32 bytes");
    };

    let (subject, role_str, _sess_key) = {
        let mut reg = state
            .pairings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match reg.verify_finish(&parsed.pair_id, &confirm_a, now_unix_ms()) {
            Ok(ok) => ok,
            Err(e) => return json_error(StatusCode::UNAUTHORIZED, &e.to_string()),
        }
    };

    let role = PrincipalRole::parse(&role_str).unwrap_or(PrincipalRole::Member);
    let Ok(store) = Store::open(&state.db_path) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "store open failed");
    };
    let now = now_unix_ms();

    let principal = match store.get_principal_by_subject(&subject) {
        Ok(Some(existing)) => {
            let _ = store.update_principal_role_and_key(
                existing.id,
                role,
                Some("ed25519"),
                Some(&device_pk),
            );
            match store.get_principal_by_id(existing.id) {
                Ok(Some(p)) => p,
                _ => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "principal load failed"),
            }
        }
        Ok(None) => {
            let Ok(id) = store.insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role,
                subject: &subject,
                owner_id: None,
                invited_by: Some(state.hub_owner_id),
                key_alg: Some("ed25519"),
                public_key: Some(&device_pk),
                now_ms: now,
            }) else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "principal insert failed");
            };
            match store.get_principal_by_id(id) {
                Ok(Some(p)) => p,
                _ => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "principal load failed"),
            }
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let cfg = state.current_config();
    let (routes, budget, read_only) = cfg
        .member(&subject)
        .map(|m| (m.routes.clone(), m.budget_micros, m.read_only))
        .unwrap_or_else(|| (Vec::new(), None, false));
    let dpop_jkt = ed25519_jwk_thumbprint(&device_pk);

    match state.mint_root_lease(
        &store,
        &principal,
        None,
        device_pk,
        dpop_jkt,
        &routes,
        budget,
        read_only,
        DEFAULT_PAIRED_LEASE_TTL_MS,
    ) {
        Ok((chain, lease_chain_b64, expires_at_ms)) => {
            let member_routes: Vec<&str> = if routes.iter().any(|r| r == "*") {
                cfg.routes.iter().map(|r| r.key.as_str()).collect()
            } else {
                routes.iter().map(String::as_str).collect()
            };
            json_ok(&serde_json::json!({
                "subject": subject,
                "role": role.as_str(),
                "hub_pk_b64": state.hub_pk_b64(),
                "root_lease_id": Uuid::from_bytes(chain.root.root_lease_id.0).to_string(),
                "lease_chain_b64": lease_chain_b64,
                "expires_at_ms": expires_at_ms,
                "routes": member_routes,
            }))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

#[derive(Deserialize)]
struct OidcExchangeBody {
    jwt: String,
    holder_pk_b64: String,
}

async fn handle_oidc_exchange(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let Ok(body) = req.into_body().collect().await else {
        return json_error(StatusCode::BAD_REQUEST, "failed reading body");
    };
    let Ok(parsed) = serde_json::from_slice::<OidcExchangeBody>(&body.to_bytes()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid oidc/exchange JSON");
    };
    let Ok(pk_vec) = URL_SAFE_NO_PAD.decode(&parsed.holder_pk_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid holder_pk_b64");
    };
    let Ok(holder_pk): Result<[u8; 32], _> = pk_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "holder_pk must be 32 bytes");
    };

    let cfg = state.current_config();
    let now_ms = now_unix_ms();
    let verified = match verify_ci_oidc_jwt(&parsed.jwt, &cfg.workloads, now_ms / 1_000, true).await
    {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::FORBIDDEN, &e.to_string()),
    };

    let Ok(store) = Store::open(&state.db_path) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "store open failed");
    };
    let wl_subject = format!("workload:{}", verified.workload.name);
    let principal = match store.get_principal_by_subject(&wl_subject) {
        Ok(Some(p)) => p,
        Ok(None) => {
            let Ok(id) = store.insert_principal(&NewPrincipal {
                kind: PrincipalKind::Workload,
                role: PrincipalRole::Member,
                subject: &wl_subject,
                owner_id: Some(state.hub_owner_id),
                invited_by: None,
                key_alg: None,
                public_key: None,
                now_ms,
            }) else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "workload insert failed");
            };
            match store.get_principal_by_id(id) {
                Ok(Some(p)) => p,
                _ => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "workload load failed"),
            }
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let dpop_jkt = ed25519_jwk_thumbprint(&holder_pk);
    let ttl_ms = i64::try_from(verified.workload.ttl_secs).unwrap_or(900) * 1_000;
    match state.mint_root_lease(
        &store,
        &principal,
        None,
        holder_pk,
        dpop_jkt,
        &verified.workload.routes,
        verified.workload.budget_micros,
        false,
        ttl_ms,
    ) {
        Ok((chain, lease_chain_b64, expires_at_ms)) => json_ok(&serde_json::json!({
            "workload": verified.workload.name,
            "hub_pk_b64": state.hub_pk_b64(),
            "root_lease_id": Uuid::from_bytes(chain.root.root_lease_id.0).to_string(),
            "lease_chain_b64": lease_chain_b64,
            "expires_at_ms": expires_at_ms,
            "routes": verified.workload.routes,
        })),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn handle_oidc_revoke(
    req: Request<Incoming>,
    state: &HubState,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(state, req.headers(), "POST", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let root_str = Uuid::from_bytes(caller.lease.root_lease_id().0).to_string();
    match state.revoke_target(&root_str) {
        Ok(msg) => json_ok(&serde_json::json!({ "revoked": root_str, "message": msg })),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}

async fn handle_webhook_ingest(
    req: Request<Incoming>,
    state: &HubState,
    name: &str,
) -> Response<ProxyBody> {
    let cfg = state.current_config();
    let Some(wh_cfg) = cfg.webhooks.iter().find(|w| w.name == name).cloned() else {
        return json_error(StatusCode::NOT_FOUND, "unknown webhook");
    };
    let sig_val = req
        .headers()
        .get(wh_cfg.signature_header.as_str())
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let Ok(collected) = req.into_body().collect().await else {
        return json_error(StatusCode::BAD_REQUEST, "failed reading webhook body");
    };
    let body = collected.to_bytes();

    if let Err(e) = verify_webhook_signature(&wh_cfg, sig_val.as_deref(), &body) {
        return json_error(StatusCode::UNAUTHORIZED, &e.to_string());
    }

    let payload = serde_json::from_slice(&body)
        .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&body) }));
    let ev = state
        .events
        .publish(&wh_cfg.event_topic, &wh_cfg.name, payload);
    json_ok(&serde_json::json!({ "accepted": true, "event_id": ev.id, "topic": ev.topic }))
}

async fn handle_events_stream(
    req: Request<Incoming>,
    state: Arc<HubState>,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(&state, req.headers(), "GET", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let topic_filter = req.uri().query().and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("topic=").map(str::to_owned))
    });

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(32);
    let mut sub = state.events.subscribe();
    let mut revoke_rx = state.revoke_epoch_tx.subscribe();
    let root_id = caller.lease.root_lease_id().0;
    let lineage = caller.lineage;

    tokio::spawn(async move {
        let _ = tx
            .send(Ok(Frame::data(Bytes::from_static(b": connected\n\n"))))
            .await;
        loop {
            tokio::select! {
                _ = wait_hub_revoked(&state, &mut revoke_rx, root_id, &lineage) => {
                    break;
                }
                msg = sub.recv() => {
                    match msg {
                        Ok(ev) => {
                            if topic_filter.as_deref().is_some_and(|t| t != ev.topic) {
                                continue;
                            }
                            if let Ok(json) = serde_json::to_string(&ev) {
                                let frame = format!("id: {}\nevent: {}\ndata: {json}\n\n", ev.id, ev.topic);
                                if tx.send(Ok(Frame::data(Bytes::from(frame)))).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    sse_response(rx)
}

async fn handle_revocations_stream(
    req: Request<Incoming>,
    state: Arc<HubState>,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(&state, req.headers(), "GET", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(32);
    let mut sub = state.revocation_bus.subscribe();
    let root_id = caller.lease.root_lease_id().0;
    let lineage = caller.lineage;

    tokio::spawn(async move {
        let _ = tx
            .send(Ok(Frame::data(Bytes::from_static(b": revocations\n\n"))))
            .await;
        while let Ok(notice) = sub.recv().await {
            if let Ok(json) = serde_json::to_string(&notice) {
                let frame = format!("event: revoke\ndata: {json}\n\n");
                if tx.send(Ok(Frame::data(Bytes::from(frame)))).await.is_err() {
                    break;
                }
            }
            if lineage
                .iter()
                .any(|id| state.is_lease_revoked(root_id, *id))
            {
                break;
            }
        }
    });

    sse_response(rx)
}

fn sse_response(rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(ProxyBody::stream(rx))
        .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "sse build failed"))
}

fn json_ok(val: &serde_json::Value) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(ProxyBody::full(Bytes::from(val.to_string())))
        .unwrap_or_else(|_| Response::new(ProxyBody::full(Bytes::from_static(b"{}"))))
}
