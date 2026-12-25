//! A Hub in this process and the lease of a device paired with it, asked over one HTTP/2
//! connection whose request bodies a test can leave unfinished.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2::{self, SendRequest};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::now_unix_ms;
use latch::hub::dpop::create_dpop_proof;
use latch::hub::server::{RunningHub, send_hub_ctl, start_hub_server};
use latch::hub::state::{HubCtlRequest, HubCtlResponse};
use latch::hub::tls::build_hub_client_config;
use latch::pipe::http_proxy::ProxyBody;
use latch::pipe::tunnel::pair_with_hub;
use latch_kernel::{CaveatSpec, LeaseId, PublicKeyBytes, RouteScope};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// The other end of a request body: dropping it finishes the body.
pub type Rest = mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>;

/// A body that starts with `start` and stays open until its [`Rest`] is dropped.
pub fn unfinished(start: Vec<u8>) -> (ProxyBody, Rest) {
    let (tx, rx) = mpsc::channel(1);
    if !start.is_empty() {
        tx.try_send(Ok(Frame::data(start.into()))).unwrap();
    }
    (ProxyBody::stream(rx), tx)
}

/// An upstream that answers with the size of the request body. On `/stream` it sends one
/// chunk and then nothing, for as long as anyone reads.
pub async fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let service = service_fn(|req: Request<Incoming>| async move {
                let open = req.uri().path() == "/stream";
                let size = req.into_body().collect().await?.to_bytes().len();
                let body = if open {
                    let (body, rest) = unfinished(b"open".to_vec());
                    tokio::spawn(async move { rest.closed().await });
                    body
                } else {
                    ProxyBody::full(size.to_string())
                };
                Ok::<_, hyper::Error>(Response::new(body))
            });
            let server = AutoServerBuilder::new(TokioExecutor::new());
            tokio::spawn(async move {
                let _ = server.serve_connection(TokioIo::new(sock), service).await;
            });
        }
    });
    addr
}

/// A device's lease on the Hub, or one passed on from it.
pub struct Lease {
    pub id: [u8; 16],
    key: SigningKey,
    chain: String,
}

pub struct Paired {
    pub hub: RunningHub,
    pub lease: Lease,
    _dir: tempfile::TempDir,
}

impl Paired {
    /// `more` is added to a `hub.toml` with the owner `alice` and the route `api`.
    pub async fn start(more: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key_file = |name: &str| {
            let path = dir.path().join(name);
            let key = MasterKey::generate().unwrap().encode_hex();
            std::fs::write(&path, key.as_bytes()).unwrap();
            path
        };
        let toml = dir.path().join("hub.toml");
        let config = format!(
            r#"
[hub]
bind = "127.0.0.1:0"

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[routes]]
key = "api"
kind = "http"
url = "http://{}"
allow_unpriced = true
allow_loopback = true
{more}"#,
            upstream().await
        );
        std::fs::write(&toml, config).unwrap();
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let hub_key = key_file("hub.key");
        let hub = start_hub_server(dir.path().join("hub"), toml, Some(any), Some(&hub_key))
            .await
            .unwrap();
        let pair = HubCtlRequest::Pair {
            subject: "alice".to_owned(),
            role: "owner".to_owned(),
            role_from_config: false,
            code: None,
        };
        let slot = send_hub_ctl(&hub.ctl_sock, &pair).await.unwrap();
        let HubCtlResponse::PairedSlot { code, .. } = slot else {
            panic!("no pairing code: {slot:?}");
        };
        let laptop = StatePaths::from_root(dir.path().join("laptop"), Some(key_file("laptop.key")));
        let target = format!("{code}@127.0.0.1:{}", hub.addr.port());
        let session = pair_with_hub(&target, &laptop, Some("team"), Some(&hub.cert_pem))
            .await
            .unwrap();
        let seed = URL_SAFE_NO_PAD.decode(&session.device_seed_b64).unwrap();
        let id = uuid::Uuid::parse_str(&session.root_lease_id).unwrap();
        let lease = Lease {
            id: *id.as_bytes(),
            key: SigningKey::from_bytes(&seed.try_into().unwrap()),
            chain: session.lease_chain_b64,
        };
        Self {
            hub,
            lease,
            _dir: dir,
        }
    }

    /// A lease passed on from the device's, for `ttl_ms`.
    pub fn child(&self, ttl_ms: u64) -> Lease {
        let id = *uuid::Uuid::now_v7().as_bytes();
        let key = SigningKey::from_bytes(blake3::hash(&id).as_bytes());
        let parent = URL_SAFE_NO_PAD.decode(&self.lease.chain).unwrap();
        let now = u64::try_from(now_unix_ms()).unwrap();
        let spec = CaveatSpec {
            jti: LeaseId(id),
            next_holder_pk: PublicKeyBytes(key.verifying_key().to_bytes()),
            expires_at_ms: now + ttl_ms,
            budget_micros: None,
            routes: RouteScope::All,
            read_only_only: false,
            extra_needs: BTreeSet::new(),
        };
        let chain = latch_kernel::decode_lease_chain(&parent)
            .unwrap()
            .attenuate(&self.lease.key, spec)
            .unwrap();
        let chain = URL_SAFE_NO_PAD.encode(latch_kernel::encode_lease_chain(&chain));
        Lease { id, key, chain }
    }

    /// A new connection to the Hub.
    pub async fn dial(&self) -> SendRequest<ProxyBody> {
        let config = build_hub_client_config(Some(&self.hub.cert_pem)).unwrap();
        let tcp = TcpStream::connect(self.hub.addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .unwrap();
        let (client, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        client
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.hub.addr.port())
    }

    /// A request to `path` on the Hub, signed with `lease`.
    pub fn signed(
        &self,
        lease: &Lease,
        method: &str,
        path: &str,
        body: ProxyBody,
    ) -> Request<ProxyBody> {
        let url = self.url(path);
        let jti = uuid::Uuid::now_v7().to_string();
        let now = now_unix_ms() / 1_000;
        let proof = create_dpop_proof(&lease.key, method, &url, &lease.chain, now, &jti).unwrap();
        Request::builder()
            .method(method)
            .uri(url)
            .header("authorization", format!("DPoP {}", lease.chain))
            .header("dpop", proof)
            .body(body)
            .unwrap()
    }
}

/// `next`'s output, which must come within `secs`.
pub async fn within<F: Future>(secs: u64, next: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(secs), next)
        .await
        .expect("nothing happened in time")
}

/// Sends `request`, and returns the status and text of its whole answer.
pub async fn ask(
    client: &mut SendRequest<ProxyBody>,
    request: Request<ProxyBody>,
) -> (StatusCode, String) {
    client.ready().await.unwrap();
    let response = within(20, client.send_request(request)).await.unwrap();
    let status = response.status();
    let body = within(20, response.into_body().collect()).await.unwrap();
    let text = String::from_utf8_lossy(&body.to_bytes()).into_owned();
    (status, text)
}
