//! #104: a revoke ends an open response even when its client never lets the
//! proxy write, on the laptop and on the Hub, without touching another
//! lease's stream on the same connection. A lease's expiry ends one the same way.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::hub::server::{RunningHub, send_hub_ctl, start_hub_server};
use latch::hub::state::{HubCtlRequest, HubCtlResponse};
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::pipe::tunnel::{
    HubH2Client, HubRun, PairedHubSession, forward_via_hub_session, forward_via_paired_hub,
    load_sealed_hub_session, pair_with_hub,
};
use latch::run::build_http_policy;
use latch_kernel::{RouteKey, RouteScope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const SOON: Duration = Duration::from_secs(8);

/// An upstream whose responses never end.
async fn endless() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                let mut chunk = b"10000\r\n".to_vec();
                chunk.resize(chunk.len() + 0x10000, b'x');
                chunk.extend_from_slice(b"\r\n");
                let mut sent = sock.write_all(head).await;
                while sent.is_ok() {
                    sent = sock.write_all(&chunk).await;
                }
            });
        }
    });
    addr
}

struct Laptop {
    dir: tempfile::TempDir,
    state: Arc<HttpProxyState>,
    proxy: SocketAddr,
    _stop: watch::Sender<bool>,
}

impl Laptop {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
        std::fs::create_dir_all(&paths.root).unwrap();
        let url = format!("http://{}", endless().await);
        let mut config = UserConfig::default();
        let route: RouteConfig = serde_json::from_value(serde_json::json!({
            "kind": "http", "url": url, "allow_loopback": true,
        }))
        .unwrap();
        config.routes.insert("api".to_owned(), route);
        config.save(&paths.config_file).unwrap();
        let state = HttpProxyState::new(paths, MasterKey::generate().unwrap()).unwrap();
        let (stop, stopped) = watch::channel(false);
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
            .await
            .unwrap();
        Self {
            dir,
            state,
            proxy,
            _stop: stop,
        }
    }

    /// A lease on the route: its ID and the path of a request on it.
    fn lease(&self) -> ([u8; 16], String) {
        self.lease_for(600_000)
    }

    fn lease_for(&self, ttl_ms: u64) -> ([u8; 16], String) {
        let route = RouteKey::parse("api").unwrap();
        let routes = std::slice::from_ref(&route);
        let policy = build_http_policy(routes, &[], &[], &BTreeSet::new(), None, true).unwrap();
        let minted = self
            .state
            .mint_lease(MintLeaseRequest {
                routes: vec![route],
                hub_alias: None,
                ephemeral_hub_session: None,
                policy,
                budget_micros: None,
                ttl_ms,
                needs: BTreeSet::new(),
                repo_scope_id: None,
                repo_budget_micros: None,
                tool_routes: BTreeSet::new(),
                gate_wait_timeout: None,
            })
            .unwrap();
        let path = format!("/l/{}/up/local/api/stream", minted.token);
        (minted.lease_id, path)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_resets_only_its_own_stream_when_the_client_grants_no_window() {
    let laptop = Laptop::start().await;
    let (revoked, first) = laptop.lease();
    let (_kept, second) = laptop.lease();
    let tcp = TcpStream::connect(laptop.proxy).await.unwrap();
    let (mut client, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(0)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut bodies = Vec::new();
    for path in [&first, &second] {
        let url = format!("http://{}{path}", laptop.proxy);
        let request = Request::get(url).header("host", laptop.proxy.to_string());
        let request = request.body(Empty::new()).unwrap();
        let response = client.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        bodies.push(response.into_body());
    }
    let mut kept = bodies.pop().unwrap();
    let mut cut = bodies.pop().unwrap();

    assert!(laptop.state.revoke_lease(revoked).await.unwrap());
    let end = tokio::time::timeout(SOON, cut.frame())
        .await
        .expect("the revoked stream stayed open");
    assert!(end.unwrap().is_err(), "a cut is never a clean end");
    // The other lease's stream shares the connection and stays open.
    let other = tokio::time::timeout(Duration::from_secs(2), kept.frame()).await;
    assert!(other.is_err(), "the other stream ended: {other:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_closes_an_http1_connection_whose_client_never_reads() {
    let laptop = Laptop::start().await;
    let (lease, path) = laptop.lease();
    let mut client = TcpStream::connect(laptop.proxy).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", laptop.proxy);
    client.write_all(request.as_bytes()).await.unwrap();
    // Until the socket and the proxy's buffers are full.
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.write_all(b"G").await.unwrap();

    assert!(laptop.state.revoke_lease(lease).await.unwrap());
    // Only a closed connection refuses what the client writes.
    let closed = async {
        while client.write_all(b"E").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(SOON, closed)
        .await
        .expect("the connection stayed open");
}

/// A Hub with one route to an endless upstream, and a laptop paired as `team`.
async fn paired() -> (tempfile::TempDir, RunningHub, StatePaths, MasterKey) {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("hub.key");
    let master = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
    let toml = dir.path().join("hub.toml");
    let url = endless().await;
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
url = "http://{url}"
allow_unpriced = true
allow_loopback = true
"#
    );
    std::fs::write(&toml, config).unwrap();
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let hub = start_hub_server(dir.path().join("hub"), toml, Some(any), Some(&key_file))
        .await
        .unwrap();
    let pair = HubCtlRequest::Pair {
        subject: "alice".to_owned(),
        role: "owner".to_owned(),
        role_from_config: false,
        code: None,
    };
    let HubCtlResponse::PairedSlot { code, .. } = send_hub_ctl(&hub.ctl_sock, &pair).await.unwrap()
    else {
        panic!("expected PairedSlot");
    };
    let key = MasterKey::generate().unwrap();
    let key_file = dir.path().join("laptop.key");
    std::fs::write(&key_file, key.encode_hex().as_bytes()).unwrap();
    let laptop = StatePaths::from_root(dir.path().join("laptop"), Some(key_file));
    let target = format!("{code}@127.0.0.1:{}", hub.addr.port());
    pair_with_hub(&target, &laptop, Some("team"), Some(&hub.cert_pem))
        .await
        .unwrap();
    (dir, hub, laptop, key)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_revoke_resets_a_stream_whose_client_stopped_reading() {
    let (_dir, hub, laptop, key) = paired().await;
    let session: PairedHubSession = load_sealed_hub_session(&laptop.root, &key, "team")
        .unwrap()
        .unwrap();
    let seed = URL_SAFE_NO_PAD.decode(&session.device_seed_b64).unwrap();
    let holder = SigningKey::from_bytes(&seed.try_into().unwrap());
    let ca = session.ca_cert_pem.as_deref().map(str::as_bytes);
    let mut client = HubH2Client::connect(&session.endpoint, ca).await.unwrap();
    let chain = &session.lease_chain_b64;
    let headers = HeaderMap::new();
    let mut response = client
        .send_dpop_request(&holder, chain, Method::GET, "/v1/up/api/s", None, headers)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // Until the client's window is full.
    tokio::time::sleep(Duration::from_secs(1)).await;
    hub.state.revoke_target(&session.root_lease_id).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    // Reading now would also let the body end the stream, but with another
    // reason: `CANCEL` means the Hub reset it before the client read.
    let error = loop {
        let next = tokio::time::timeout(SOON, response.frame()).await;
        match next.expect("the stream stayed open").expect("a clean end") {
            Ok(_) => {}
            Err(e) => break format!("{e:?}"),
        }
    };
    assert!(error.contains("CANCEL"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn chunks_a_hub_sent_before_a_laptop_revoke_are_not_written_after_it() {
    let (_dir, _hub, laptop, key) = paired().await;
    let run = HubRun::new(*uuid::Uuid::now_v7().as_bytes(), u64::MAX).unwrap();
    let (revoke, revoked) = watch::channel(false);
    let mut response = forward_via_paired_hub(
        &laptop.root,
        &key,
        "team",
        "api",
        "/s",
        None,
        "GET",
        &latch_kernel::AllowedHeaders::empty(),
        None,
        Bytes::new(),
        &RouteScope::All,
        None,
        &run,
        revoked,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.frame().await.unwrap().is_ok());
    // More chunks are queued by now.
    tokio::time::sleep(Duration::from_millis(500)).await;
    revoke.send(true).unwrap();
    let next = tokio::time::timeout(SOON, response.frame()).await.unwrap();
    assert!(next.unwrap().is_err(), "a queued chunk went out");
}

/// Every matching lease here stops, though the store refuses to record it, and that is reported.
#[tokio::test]
async fn a_route_revoke_the_store_refuses_cuts_every_lease_and_is_an_error() {
    let laptop = Laptop::start().await;
    let _leases = [laptop.lease(), laptop.lease()];
    let db = rusqlite::Connection::open(laptop.dir.path().join("s/state.db")).unwrap();
    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON leases
        BEGIN SELECT RAISE(ABORT, 'the disk said no'); END";
    db.execute_batch(refuse).unwrap();
    assert_eq!(laptop.state.active_lease_summaries().len(), 2);

    let failed = laptop
        .state
        .revoke_leases_for_route("api")
        .await
        .unwrap_err();
    assert!(failed.to_string().contains("the disk said no"), "{failed}");
    assert!(laptop.state.active_lease_summaries().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_lease_resets_a_stream_whose_client_grants_no_window() {
    let laptop = Laptop::start().await;
    let (_short, first) = laptop.lease_for(2_000);
    let (_kept, second) = laptop.lease();
    let tcp = TcpStream::connect(laptop.proxy).await.unwrap();
    let (mut client, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(0)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut bodies = Vec::new();
    for path in [&first, &second] {
        let url = format!("http://{}{path}", laptop.proxy);
        let request = Request::get(url).header("host", laptop.proxy.to_string());
        let request = request.body(Empty::new()).unwrap();
        let response = client.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        bodies.push(response.into_body());
    }
    let mut kept = bodies.pop().unwrap();
    let mut cut = bodies.pop().unwrap();

    let end = tokio::time::timeout(SOON, cut.frame())
        .await
        .expect("the expired lease's stream stayed open");
    assert!(end.unwrap().is_err(), "a cut is never a clean end");
    let other = tokio::time::timeout(Duration::from_secs(2), kept.frame()).await;
    assert!(other.is_err(), "the other stream ended: {other:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_lease_closes_an_http1_connection_whose_client_never_reads() {
    let laptop = Laptop::start().await;
    let (_lease, path) = laptop.lease_for(2_000);
    let mut client = TcpStream::connect(laptop.proxy).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", laptop.proxy);
    client.write_all(request.as_bytes()).await.unwrap();
    // Until the socket and the proxy's buffers are full.
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.write_all(b"G").await.unwrap();

    let closed = async {
        while client.write_all(b"E").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(SOON, closed)
        .await
        .expect("the connection stayed open");
}

/// Asks the Hub itself, so the laptop's own cut cannot stand in for the Hub's.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_hub_lease_resets_a_stream_whose_client_stopped_reading() {
    let (_dir, _hub, laptop, key) = paired().await;
    let session: PairedHubSession = load_sealed_hub_session(&laptop.root, &key, "team")
        .unwrap()
        .unwrap();
    let seed = URL_SAFE_NO_PAD.decode(&session.device_seed_b64).unwrap();
    let parent = SigningKey::from_bytes(&seed.try_into().unwrap());
    let ca = session.ca_cert_pem.as_deref().map(str::as_bytes);
    let mut client = HubH2Client::connect(&session.endpoint, ca).await.unwrap();
    let chain = URL_SAFE_NO_PAD.decode(&session.lease_chain_b64).unwrap();
    let holder = SigningKey::from_bytes(&[9; 32]);
    let short = latch_kernel::decode_lease_chain(&chain)
        .unwrap()
        .attenuate(
            &parent,
            latch_kernel::CaveatSpec {
                jti: latch_kernel::LeaseId(*uuid::Uuid::now_v7().as_bytes()),
                next_holder_pk: latch_kernel::PublicKeyBytes(holder.verifying_key().to_bytes()),
                expires_at_ms: soon_ms(2_000),
                budget_micros: None,
                routes: RouteScope::All,
                read_only_only: false,
                extra_needs: BTreeSet::new(),
            },
        )
        .unwrap();
    let chain = URL_SAFE_NO_PAD.encode(latch_kernel::encode_lease_chain(&short));
    let headers = HeaderMap::new();
    let mut response = client
        .send_dpop_request(&holder, &chain, Method::GET, "/v1/up/api/s", None, headers)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_secs(5)).await;

    // As above, `CANCEL` means the Hub reset it before the client read.
    let read = async {
        loop {
            if let Err(e) = response.frame().await.expect("a clean end") {
                break format!("{e:?}");
            }
        }
    };
    let error = tokio::time::timeout(SOON, read)
        .await
        .expect("the stream stayed open");
    assert!(error.contains("CANCEL"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn chunks_a_hub_sent_before_a_laptop_lease_expired_are_not_written_after_it() {
    let (_dir, _hub, laptop, key) = paired().await;
    let run = HubRun::new(*uuid::Uuid::now_v7().as_bytes(), soon_ms(2_000)).unwrap();
    let (_revoke, revoked) = watch::channel(false);
    let mut response = forward_via_paired_hub(
        &laptop.root,
        &key,
        "team",
        "api",
        "/s",
        None,
        "GET",
        &latch_kernel::AllowedHeaders::empty(),
        None,
        Bytes::new(),
        &RouteScope::All,
        None,
        &run,
        revoked,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.frame().await.unwrap().is_ok());
    // More chunks are queued by now, and the lease is over.
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let next = tokio::time::timeout(SOON, response.frame()).await.unwrap();
    assert!(next.unwrap().is_err(), "a queued chunk went out");
}

/// The Hub's address accepts the connection and never answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_still_connecting_to_its_hub_ends_with_its_lease() {
    let (_dir, _hub, laptop, key) = paired().await;
    let mut session = load_sealed_hub_session(&laptop.root, &key, "team")
        .unwrap()
        .unwrap();
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    session.endpoint = format!("https://{}", silent.local_addr().unwrap());
    let headers = latch_kernel::AllowedHeaders::empty();
    for (ttl_ms, revoked, why) in [
        (1_000, false, "lease expired"),
        (60_000, true, "lease revoked"),
    ] {
        let run = HubRun::new(*uuid::Uuid::now_v7().as_bytes(), soon_ms(ttl_ms)).unwrap();
        let (revoke, seen) = watch::channel(false);
        let reply = forward_via_hub_session(
            &session,
            "api",
            "/s",
            None,
            "GET",
            &headers,
            None,
            Bytes::new(),
            &RouteScope::All,
            None,
            &run,
            seen,
        );
        let revoking = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            revoke.send(revoked).unwrap();
            std::future::pending::<()>().await;
        };
        let reply = tokio::select! {
            reply = tokio::time::timeout(SOON, reply) => reply.expect("still connecting"),
            () = revoking => unreachable!(),
        };
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        let body = reply.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains(why), "{body:?}");
    }
}

/// The time `ms` from now, as a lease's expiry.
fn soon_ms(ms: u64) -> u64 {
    u64::try_from(latch::custody::oauth::now_unix_ms()).unwrap() + ms
}
