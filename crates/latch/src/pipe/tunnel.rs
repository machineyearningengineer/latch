//! Outbound multiplexed PQC TLS 1.3 (`X25519MLKEM768`) HTTP/2 tunnel client for Edge <-> Hub.
//!
//! Handles SPAKE2+ `code@host` pairing, CI OIDC exchange (`latch up --oidc`), RFC 9449 DPoP
//! request signing, streaming `/v1/up/{route}/{path}` forwarding, and `<100 ms` remote kill.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::StatePaths;
use crate::custody::crypto::{MasterKey, load_or_create_master_key};
use crate::custody::oauth::now_unix_ms;
use crate::hub::dpop::create_dpop_proof;
use crate::hub::spake2::{SpakeClient, pairing_context, pairing_slot_id, parse_pair_target};
use crate::hub::state::RevocationNotice;
use crate::hub::tls::build_hub_client_config;
use crate::pipe::http_proxy::helpers::unless_ended;
use crate::store::Store;

/// How long a Hub has to accept a connection: TCP, TLS and HTTP/2.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors returned by the Edge <-> Hub tunnel client.
#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("invalid hub endpoint or pairing target: {0}")]
    InvalidTarget(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP/2 transport error: {0}")]
    Transport(String),
    #[error("hub returned HTTP {status}: {body}")]
    HubHttp { status: u16, body: String },
    #[error("pairing failed: {0}")]
    Pairing(String),
    #[error("store/crypto error: {0}")]
    Storage(String),
}

/// Sealed client credentials stored locally after pairing with a Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedHubSession {
    pub alias: String,
    pub endpoint: String,
    pub hub_pk_b64: String,
    pub subject: String,
    pub role: String,
    pub root_lease_id: String,
    pub lease_chain_b64: String,
    pub device_seed_b64: String,
    pub expires_at_ms: i64,
    pub routes: Vec<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

/// Result of a CI OIDC exchange (`latch up --oidc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcExchangeSession {
    pub workload: String,
    #[serde(default)]
    pub hub_pk_b64: Option<String>,
    pub root_lease_id: String,
    pub lease_chain_b64: String,
    pub device_seed_b64: String,
    pub expires_at_ms: i64,
    pub routes: Vec<String>,
}

/// Multiplexed HTTP/2 over PQC TLS 1.3 (`X25519MLKEM768`) client to a single Hub.
pub struct HubH2Client {
    base_url: Url,
    sender: http2::SendRequest<Full<Bytes>>,
    negotiated_kx: String,
}

impl HubH2Client {
    /// Connects to `hub_url` (`https://host[:port]`) over TLS 1.3 (`X25519MLKEM768`) + HTTP/2.
    pub async fn connect(hub_url: &str, ca_cert_pem: Option<&[u8]>) -> Result<Self, TunnelError> {
        Self::connect_within(hub_url, ca_cert_pem, CONNECT_TIMEOUT).await
    }

    async fn connect_within(
        hub_url: &str,
        ca_cert_pem: Option<&[u8]>,
        limit: Duration,
    ) -> Result<Self, TunnelError> {
        tokio::time::timeout(limit, Self::open(hub_url, ca_cert_pem))
            .await
            .map_err(|_| TunnelError::Transport(format!("no connection within {limit:?}")))?
    }

    async fn open(hub_url: &str, ca_cert_pem: Option<&[u8]>) -> Result<Self, TunnelError> {
        let base_url =
            Url::parse(hub_url).map_err(|e| TunnelError::InvalidTarget(e.to_string()))?;
        let host = base_url
            .host_str()
            .ok_or_else(|| TunnelError::InvalidTarget("missing host".to_owned()))?
            .to_owned();
        let port = base_url.port_or_known_default().unwrap_or(443);

        let cli_cfg =
            build_hub_client_config(ca_cert_pem).map_err(|e| TunnelError::Tls(e.to_string()))?;
        let connector = TlsConnector::from(cli_cfg);
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| TunnelError::Transport(format!("tcp connect {host}:{port}: {e}")))?;

        let server_name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| TunnelError::Tls(e.to_string()))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| TunnelError::Tls(format!("tls handshake failed: {e}")))?;
        let negotiated_kx = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_else(|| "unknown".to_owned());

        let io = TokioIo::new(tls);
        let (sender, conn) = http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| TunnelError::Transport(format!("h2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        Ok(Self {
            base_url,
            sender,
            negotiated_kx,
        })
    }

    /// Returns the negotiated TLS 1.3 key exchange group name (e.g. `X25519MLKEM768`).
    #[must_use]
    pub fn negotiated_kx(&self) -> &str {
        &self.negotiated_kx
    }

    /// Returns canonical `https://host[:port]<path>` authority string for DPoP `htu`.
    #[must_use]
    pub fn full_request_url(&self, path_and_query: &str) -> String {
        let host = self.base_url.host_str().unwrap_or("localhost");
        match self.base_url.port() {
            Some(p) => format!("https://{host}:{p}{path_and_query}"),
            None => format!("https://{host}{path_and_query}"),
        }
    }

    /// Sends a JSON request and collects the response body.
    pub async fn send_json(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        extra_headers: HeaderMap,
    ) -> Result<(StatusCode, Bytes), TunnelError> {
        let resp = self.send_raw(method, path, body, extra_headers).await?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| TunnelError::Transport(e.to_string()))?
            .to_bytes();
        Ok((status, bytes))
    }

    /// Sends an HTTP/2 request on the multiplexed tunnel and returns the streaming response.
    pub async fn send_raw(
        &mut self,
        method: Method,
        path_and_query: &str,
        body: Option<Bytes>,
        mut extra_headers: HeaderMap,
    ) -> Result<Response<hyper::body::Incoming>, TunnelError> {
        self.sender
            .ready()
            .await
            .map_err(|e| TunnelError::Transport(e.to_string()))?;

        crate::compat::stamp_client_request_headers(&mut extra_headers);
        let uri = self.full_request_url(path_and_query);
        let mut req_builder = Request::builder().method(method).uri(uri);
        for (k, v) in &extra_headers {
            req_builder = req_builder.header(k, v);
        }
        let req = req_builder
            .body(Full::new(body.unwrap_or_default()))
            .map_err(|e| TunnelError::Transport(e.to_string()))?;

        self.sender
            .send_request(req)
            .await
            .map_err(|e| TunnelError::Transport(e.to_string()))
    }

    /// Sends an authenticated DPoP + `LeaseChain` request over the multiplexed HTTP/2 tunnel.
    pub async fn send_dpop_request(
        &mut self,
        signing_key: &SigningKey,
        lease_chain_b64: &str,
        method: Method,
        path_and_query: &str,
        body: Option<Bytes>,
        mut extra_headers: HeaderMap,
    ) -> Result<Response<hyper::body::Incoming>, TunnelError> {
        let full_url = self.full_request_url(path_and_query);
        let jti = Uuid::now_v7().to_string();
        let dpop_jwt = create_dpop_proof(
            signing_key,
            method.as_str(),
            &full_url,
            lease_chain_b64,
            now_unix_ms() / 1_000,
            &jti,
        )
        .map_err(|e| TunnelError::Transport(e.to_string()))?;

        let auth_val = http::HeaderValue::from_str(&format!("DPoP {lease_chain_b64}"))
            .map_err(|e| TunnelError::Transport(e.to_string()))?;
        let dpop_val = http::HeaderValue::from_str(&dpop_jwt)
            .map_err(|e| TunnelError::Transport(e.to_string()))?;
        extra_headers.insert(http::header::AUTHORIZATION, auth_val);
        extra_headers.insert(http::header::HeaderName::from_static("dpop"), dpop_val);

        self.send_raw(method, path_and_query, body, extra_headers)
            .await
    }
}

/// Runs the full 2-round SPAKE2+ `code@host` pairing handshake, persists the paired Hub
/// into `paired_hubs`, and seals the device Ed25519 key + root lease inside `state_paths`.
pub async fn pair_with_hub(
    pair_target: &str,
    paths: &StatePaths,
    alias_override: Option<&str>,
    ca_cert_pem: Option<&[u8]>,
) -> Result<PairedHubSession, TunnelError> {
    let (code, host_port) = parse_pair_target(pair_target)
        .ok_or_else(|| TunnelError::InvalidTarget(pair_target.to_owned()))?;
    let endpoint = if host_port.starts_with("https://") {
        host_port.clone()
    } else {
        format!("https://{host_port}")
    };
    let alias = alias_override
        .map(str::to_owned)
        .unwrap_or_else(|| host_port.split(':').next().unwrap_or(&host_port).to_owned());

    let mut client = HubH2Client::connect(&endpoint, ca_cert_pem).await?;

    // 1. Fetch Hub public key from /v1/health to bind SPAKE2+ context.
    let (st, health_bytes) = client
        .send_json(Method::GET, "/v1/health", None, HeaderMap::new())
        .await?;
    if !st.is_success() {
        return Err(TunnelError::HubHttp {
            status: st.as_u16(),
            body: String::from_utf8_lossy(&health_bytes).into_owned(),
        });
    }
    let health: serde_json::Value =
        serde_json::from_slice(&health_bytes).map_err(|e| TunnelError::Pairing(e.to_string()))?;
    let hub_pk_b64 = health
        .get("hub_pk_b64")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| TunnelError::Pairing("hub health missing hub_pk_b64".to_owned()))?
        .to_owned();
    let hub_pk_vec = URL_SAFE_NO_PAD
        .decode(&hub_pk_b64)
        .map_err(|e| TunnelError::Pairing(e.to_string()))?;
    let hub_pk: [u8; 32] = hub_pk_vec
        .try_into()
        .map_err(|_| TunnelError::Pairing("invalid hub_pk length".to_owned()))?;

    // 2. Round 1: SPAKE2+ client start.
    let ctx = pairing_context(&hub_pk);
    let pair_id = pairing_slot_id(&code, &hub_pk);
    let (spake_client, share_a) =
        SpakeClient::start(&code, &ctx).map_err(|e| TunnelError::Pairing(e.to_string()))?;

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    let start_body = serde_json::json!({
        "pair_id": pair_id,
        "share_a_b64": URL_SAFE_NO_PAD.encode(share_a),
    });
    let (st1, resp1_bytes) = client
        .send_json(
            Method::POST,
            "/v1/pair/start",
            Some(Bytes::from(start_body.to_string())),
            hdrs.clone(),
        )
        .await?;
    if !st1.is_success() {
        return Err(TunnelError::HubHttp {
            status: st1.as_u16(),
            body: String::from_utf8_lossy(&resp1_bytes).into_owned(),
        });
    }
    let r1: serde_json::Value =
        serde_json::from_slice(&resp1_bytes).map_err(|e| TunnelError::Pairing(e.to_string()))?;
    let share_b: [u8; 32] =
        decode_b64_32(r1.get("share_b_b64").and_then(serde_json::Value::as_str))?;
    let confirm_b: [u8; 32] =
        decode_b64_32(r1.get("confirm_b_b64").and_then(serde_json::Value::as_str))?;

    let sess = spake_client
        .finish(&share_b, &confirm_b)
        .map_err(|e| TunnelError::Pairing(e.to_string()))?;

    // 3. Generate fresh device Ed25519 keypair and finish pairing.
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| TunnelError::Pairing(e.to_string()))?;
    let device_key = SigningKey::from_bytes(&seed);
    let device_pk_b64 = URL_SAFE_NO_PAD.encode(device_key.verifying_key().to_bytes());

    let finish_body = serde_json::json!({
        "pair_id": pair_id,
        "confirm_a_b64": URL_SAFE_NO_PAD.encode(sess.confirm_a),
        "device_pk_b64": device_pk_b64,
    });
    let (st2, resp2_bytes) = client
        .send_json(
            Method::POST,
            "/v1/pair/finish",
            Some(Bytes::from(finish_body.to_string())),
            hdrs,
        )
        .await?;
    if !st2.is_success() {
        return Err(TunnelError::HubHttp {
            status: st2.as_u16(),
            body: String::from_utf8_lossy(&resp2_bytes).into_owned(),
        });
    }
    let r2: serde_json::Value =
        serde_json::from_slice(&resp2_bytes).map_err(|e| TunnelError::Pairing(e.to_string()))?;

    let paired = PairedHubSession {
        alias: alias.clone(),
        endpoint: endpoint.clone(),
        hub_pk_b64,
        subject: r2
            .get("subject")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("member")
            .to_owned(),
        role: r2
            .get("role")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("member")
            .to_owned(),
        root_lease_id: r2
            .get("root_lease_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        lease_chain_b64: r2
            .get("lease_chain_b64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| TunnelError::Pairing("missing lease_chain_b64".to_owned()))?
            .to_owned(),
        device_seed_b64: URL_SAFE_NO_PAD.encode(*seed),
        expires_at_ms: r2
            .get("expires_at_ms")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        routes: r2
            .get("routes")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        ca_cert_pem: ca_cert_pem.map(|b| String::from_utf8_lossy(b).into_owned()),
    };

    // 4. Persist paired Hub in SQLite + sealed session file in `~/.latch/hubs/<alias>.sealed`.
    paths
        .ensure_dirs()
        .map_err(|e| TunnelError::Storage(e.to_string()))?;
    let store = Store::open(&paths.db_file).map_err(|e| TunnelError::Storage(e.to_string()))?;
    store
        .upsert_paired_hub(&alias, &endpoint, hub_pk, now_unix_ms())
        .map_err(|e| TunnelError::Storage(e.to_string()))?;

    let master_key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
        .map_err(|e| TunnelError::Storage(e.to_string()))?;
    save_sealed_hub_session(&paths.root, &master_key, &paired)?;

    Ok(paired)
}

/// Exchanges a CI OIDC JWT against a Hub's `/v1/oidc/exchange` endpoint for a short-lived lease.
pub async fn exchange_ci_oidc(
    hub_url: &str,
    jwt: &str,
    ca_cert_pem: Option<&[u8]>,
) -> Result<OidcExchangeSession, TunnelError> {
    let mut client = HubH2Client::connect(hub_url, ca_cert_pem).await?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| TunnelError::Pairing(e.to_string()))?;
    let key = SigningKey::from_bytes(&seed);
    let holder_pk_b64 = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    let body = serde_json::json!({
        "jwt": jwt,
        "holder_pk_b64": holder_pk_b64,
    });
    let (st, bytes) = client
        .send_json(
            Method::POST,
            "/v1/oidc/exchange",
            Some(Bytes::from(body.to_string())),
            hdrs,
        )
        .await?;
    if !st.is_success() {
        return Err(TunnelError::HubHttp {
            status: st.as_u16(),
            body: String::from_utf8_lossy(&bytes).into_owned(),
        });
    }
    let val: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| TunnelError::Pairing(e.to_string()))?;

    Ok(OidcExchangeSession {
        workload: val
            .get("workload")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("ci")
            .to_owned(),
        hub_pk_b64: val
            .get("hub_pk_b64")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        root_lease_id: val
            .get("root_lease_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        lease_chain_b64: val
            .get("lease_chain_b64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| TunnelError::Pairing("missing lease_chain_b64".to_owned()))?
            .to_owned(),
        device_seed_b64: URL_SAFE_NO_PAD.encode(*seed),
        expires_at_ms: val
            .get("expires_at_ms")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0),
        routes: val
            .get("routes")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// Subscribes to `/v1/leases/revocations` over the Hub tunnel and flips `revoked_tx`
/// immediately when `watched_root_lease_id` is revoked (enabling `<100 ms` remote kill).
pub async fn spawn_revocation_watcher(
    hub_url: String,
    ca_cert_pem: Option<Vec<u8>>,
    signing_key: SigningKey,
    lease_chain_b64: String,
    watched_root_lease_id: String,
    revoked_tx: Arc<watch::Sender<bool>>,
) -> Result<tokio::task::JoinHandle<()>, TunnelError> {
    let mut client = HubH2Client::connect(&hub_url, ca_cert_pem.as_deref()).await?;
    let resp = client
        .send_dpop_request(
            &signing_key,
            &lease_chain_b64,
            Method::GET,
            "/v1/leases/revocations",
            None,
            HeaderMap::new(),
        )
        .await?;
    if !resp.status().is_success() {
        return Err(TunnelError::HubHttp {
            status: resp.status().as_u16(),
            body: "revocation stream rejected".to_owned(),
        });
    }

    let mut body = resp.into_body();
    let handle = tokio::spawn(async move {
        let mut buf = String::new();
        while let Some(Ok(frame)) = body.frame().await {
            if let Ok(data) = frame.into_data()
                && let Ok(text) = std::str::from_utf8(&data)
            {
                buf.push_str(text);
                while let Some(pos) = buf.find('\n') {
                    let line = buf[..pos].trim().to_owned();
                    buf.drain(..=pos);
                    if let Some(json_str) = line.strip_prefix("data:")
                        && let Ok(notice) =
                            serde_json::from_str::<RevocationNotice>(json_str.trim())
                        && notice.root_lease_id == watched_root_lease_id
                    {
                        let _ = revoked_tx.send(true);
                        return;
                    }
                }
            }
        }
    });
    Ok(handle)
}

pub use crate::grant_bundle::{load_sealed_hub_session, save_sealed_hub_session};

fn tunnel_err_resp(status: StatusCode, msg: &str) -> Response<crate::pipe::http_proxy::ProxyBody> {
    use crate::pipe::http_proxy::ProxyBody;
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(ProxyBody::full(Bytes::from(
            serde_json::json!({ "error": msg }).to_string(),
        )))
        .unwrap_or_else(|_| Response::new(ProxyBody::full(Bytes::from_static(b"{}"))))
}

/// Stable delegated identity for every request of one remote run.
/// The holder key stays in the local proxy, separate from the paired key.
pub struct HubRun {
    id: latch_kernel::LeaseId,
    expires: u64,
    holder: SigningKey,
}

impl HubRun {
    pub fn new(id: [u8; 16], expires: u64) -> Result<Self, String> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed).map_err(|e| e.to_string())?;
        Ok(Self {
            id: latch_kernel::LeaseId(id),
            expires,
            holder: SigningKey::from_bytes(&seed),
        })
    }
}

/// Forwards an authorized local proxy request to a paired remote Hub over PQC TLS 1.3 HTTP/2.
#[allow(clippy::too_many_arguments)]
pub async fn forward_via_paired_hub(
    state_root: &Path,
    master_key: &MasterKey,
    hub_alias: &str,
    route: &str,
    upstream_path: &str,
    raw_query: Option<&str>,
    method_str: &str,
    headers: &latch_kernel::AllowedHeaders,
    acting_for: Option<&str>,
    body_bytes: Bytes,
    narrow_routes: &latch_kernel::RouteScope,
    narrow_budget_micros: Option<u64>,
    run: &HubRun,
    revoke_rx: watch::Receiver<bool>,
) -> Response<crate::pipe::http_proxy::ProxyBody> {
    let session = match load_sealed_hub_session(state_root, master_key, hub_alias) {
        Ok(Some(s)) => s,
        Ok(None) => return tunnel_err_resp(StatusCode::NOT_FOUND, "paired hub not found"),
        Err(e) => return tunnel_err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    forward_via_hub_session(
        &session,
        route,
        upstream_path,
        raw_query,
        method_str,
        headers,
        acting_for,
        body_bytes,
        narrow_routes,
        narrow_budget_micros,
        run,
        revoke_rx,
    )
    .await
}

/// Forwards a local HTTP proxy request using an already-loaded (or stateless ephemeral) [`PairedHubSession`].
#[allow(clippy::too_many_arguments)]
pub async fn forward_via_hub_session(
    session: &PairedHubSession,
    route: &str,
    upstream_path: &str,
    raw_query: Option<&str>,
    method_str: &str,
    headers: &latch_kernel::AllowedHeaders,
    acting_for: Option<&str>,
    body_bytes: Bytes,
    narrow_routes: &latch_kernel::RouteScope,
    narrow_budget_micros: Option<u64>,
    run: &HubRun,
    mut revoke_rx: watch::Receiver<bool>,
) -> Response<crate::pipe::http_proxy::ProxyBody> {
    use crate::pipe::http_proxy::ProxyBody;
    let err_resp = tunnel_err_resp;

    let Ok(seed_vec) = URL_SAFE_NO_PAD.decode(&session.device_seed_b64) else {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "corrupted hub key");
    };
    let Ok(seed): Result<[u8; 32], _> = seed_vec.try_into() else {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "invalid hub seed");
    };
    let parent_key = SigningKey::from_bytes(&seed);

    let (lease_chain_b64, expires) = {
        let Ok(chain_bytes) = URL_SAFE_NO_PAD.decode(&session.lease_chain_b64) else {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "corrupted lease chain");
        };
        let Ok(chain) = latch_kernel::decode_lease_chain(&chain_bytes) else {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "invalid lease chain");
        };
        let child_pk = latch_kernel::PublicKeyBytes(run.holder.verifying_key().to_bytes());
        let Ok((eff_exp, eff_parent_budget, eff_parent_routes, eff_ro)) = chain.effective_bounds()
        else {
            return err_resp(StatusCode::FORBIDDEN, "invalid parent lease chain");
        };
        let effective_budget = match (eff_parent_budget, narrow_budget_micros) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let effective_routes = match (&eff_parent_routes, narrow_routes) {
            (latch_kernel::RouteScope::All, other) => other.clone(),
            (mine, latch_kernel::RouteScope::All) => mine.clone(),
            (latch_kernel::RouteScope::Only(a), latch_kernel::RouteScope::Only(b)) => {
                latch_kernel::RouteScope::Only(a.intersection(b).cloned().collect())
            }
        };
        let expires = eff_exp.min(run.expires);
        let Ok(attenuated) = chain.attenuate(
            &parent_key,
            latch_kernel::CaveatSpec {
                jti: run.id,
                next_holder_pk: child_pk,
                expires_at_ms: expires,
                budget_micros: effective_budget,
                routes: effective_routes,
                read_only_only: eff_ro,
                extra_needs: std::collections::BTreeSet::new(),
            },
        ) else {
            return err_resp(StatusCode::FORBIDDEN, "failed attenuating remote hub lease");
        };
        let encoded = latch_kernel::encode_lease_chain(&attenuated);
        (URL_SAFE_NO_PAD.encode(encoded), expires)
    };

    let ca_pem = session
        .ca_cert_pem
        .as_deref()
        .map(|s| s.as_bytes().to_vec())
        .or_else(|| {
            std::env::var(format!(
                "{}_HUB_CA_CERT",
                latch_kernel::brand::APP_NAME.to_ascii_uppercase()
            ))
            .ok()
            .and_then(|p| std::fs::read(p).ok())
        });

    let connect = HubH2Client::connect(&session.endpoint, ca_pem.as_deref());
    let mut client = match unless_ended(&mut revoke_rx, expires, connect).await {
        Err(why) => return err_resp(StatusCode::FORBIDDEN, why),
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return err_resp(StatusCode::BAD_GATEWAY, &e.to_string()),
    };

    let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
        return err_resp(StatusCode::METHOD_NOT_ALLOWED, "invalid method");
    };
    let mut path_and_query = format!("/v1/up/{route}{upstream_path}");
    if let Some(q) = raw_query {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let Some(fwd_headers) = crate::pipe::http_proxy::helpers::hub_headers(headers, acting_for)
    else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid request header");
    };

    let send = client.send_dpop_request(
        &run.holder,
        &lease_chain_b64,
        method,
        &path_and_query,
        (!body_bytes.is_empty()).then_some(body_bytes),
        fwd_headers,
    );
    let resp = match unless_ended(&mut revoke_rx, expires, send).await {
        Err(why) => return err_resp(StatusCode::FORBIDDEN, why),
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return err_resp(StatusCode::BAD_GATEWAY, &e.to_string()),
    };

    let status = resp.status();
    let mut builder = Response::builder().status(status);
    for (k, v) in resp.headers() {
        builder = builder.header(k, v);
    }
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let body = ProxyBody::stream_until_signalled(rx, revoke_rx.clone(), expires);
    let mut incoming = resp.into_body();
    tokio::spawn(async move {
        // The body ends with the cut by itself; dropping `tx` wakes it.
        loop {
            // A client that has gone gives up its place on the Hub at once.
            let next = tokio::select! {
                next = unless_ended(&mut revoke_rx, expires, incoming.frame()) => next,
                () = tx.closed() => break,
            };
            let Ok(Some(next)) = next else { break };
            let (frame, ended) = match next {
                Ok(frame) => (Ok(frame), false),
                Err(e) => (Err(std::io::Error::other(e.to_string())), true),
            };
            // A client not reading leaves this waiting; the lease's end ends it.
            let sent = unless_ended(&mut revoke_rx, expires, tx.send(frame)).await;
            if ended || !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
    });

    builder
        .body(body)
        .unwrap_or_else(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "stream build failed"))
}

fn decode_b64_32(opt: Option<&str>) -> Result<[u8; 32], TunnelError> {
    let s = opt.ok_or_else(|| TunnelError::Pairing("missing 32-byte field".to_owned()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| TunnelError::Pairing(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| TunnelError::Pairing("field is not 32 bytes".to_owned()))
}

#[cfg(test)]
mod tests;
