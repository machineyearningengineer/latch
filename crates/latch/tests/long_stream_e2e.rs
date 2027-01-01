//! A response lasts as long as its upstream keeps sending and its lease is
//! live, on the laptop and on a Hub. Only silence ends it early.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::now_unix_ms;
use latch::hub::dpop::{create_dpop_proof, ed25519_jwk_thumbprint};
use latch::hub::proxy::handle_hub_upstream_proxy;
use latch::hub::state::HubState;
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::run::build_http_policy;
use latch::store::Store;
use latch::upstream::AuthorizedHttpClient;
use latch_kernel::RouteKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// The silence limit injected here, in place of the real one.
const SILENCE: Duration = Duration::from_secs(2);
const GAP: Duration = Duration::from_millis(200);
const HOUR_MS: u64 = 3_600_000;

/// `/drip` sends for twice the limit, then usage. `/late` is silent before its head and again
/// before its end, each time for less than the limit. `/silent` stops after one chunk.
/// `/never` sends no head. Anything else drips for ever.
async fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default();
                if path == "/never" {
                    std::future::pending::<()>().await;
                }
                let pause = SILENCE.mul_f32(0.6);
                if path == "/late" {
                    tokio::time::sleep(pause).await;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                let mut sent = sock.write_all(head.as_bytes()).await;
                let chunks = match path {
                    "/drip" => 2 * SILENCE.as_millis() / GAP.as_millis(),
                    "/late" | "/silent" => 1,
                    _ => u128::MAX,
                };
                for _ in 0..chunks {
                    if sent.is_err() {
                        return;
                    }
                    sent = sock.write_all(b"9\r\ndata: 1\n\n\r\n").await;
                    tokio::time::sleep(GAP).await;
                }
                match path {
                    "/silent" => std::future::pending().await,
                    "/late" => tokio::time::sleep(pause).await,
                    _ => {}
                }
                let usage =
                    "data: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n";
                let last = format!("{:x}\r\n{usage}\r\n0\r\n\r\n", usage.len());
                let _ = sock.write_all(last.as_bytes()).await;
            });
        }
    });
    addr
}

struct Laptop {
    _dir: tempfile::TempDir,
    state: Arc<HttpProxyState>,
    proxy: SocketAddr,
    _stop: watch::Sender<bool>,
}

impl Laptop {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
        std::fs::create_dir_all(&paths.root).unwrap();
        let mut config = UserConfig::default();
        let route: RouteConfig = serde_json::from_value(serde_json::json!({
            "kind": "http", "url": format!("http://{}", upstream().await), "allow_loopback": true,
        }))
        .unwrap();
        config.routes.insert("api".to_owned(), route);
        config.save(&paths.config_file).unwrap();
        let mut state = HttpProxyState::new(paths, MasterKey::generate().unwrap()).unwrap();
        Arc::get_mut(&mut state).unwrap().client = AuthorizedHttpClient::new(SILENCE).unwrap();
        let (stop, stopped) = watch::channel(false);
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
            .await
            .unwrap();
        Self {
            _dir: dir,
            state,
            proxy,
            _stop: stop,
        }
    }

    /// Starts a request to `path` on a new lease, and names the lease.
    async fn open(
        &self,
        path: &str,
        ttl_ms: u64,
        budget_micros: Option<u64>,
    ) -> ([u8; 16], reqwest::Response) {
        let route = RouteKey::parse("api").unwrap();
        let routes = std::slice::from_ref(&route);
        let none = BTreeSet::new();
        let policy = build_http_policy(routes, &[], &[], &none, budget_micros, true).unwrap();
        let minted = self
            .state
            .mint_lease(MintLeaseRequest {
                routes: vec![route],
                hub_alias: None,
                ephemeral_hub_session: None,
                policy,
                budget_micros,
                ttl_ms,
                needs: BTreeSet::new(),
                repo_scope_id: None,
                repo_budget_micros: None,
                tool_routes: BTreeSet::new(),
                gate_wait_timeout: None,
            })
            .unwrap();
        let url = format!(
            "http://{}/l/{}/up/local/api{path}",
            self.proxy, minted.token
        );
        let request = reqwest::Client::new().post(url);
        let request = request.body(r#"{"model":"gpt-4o","max_tokens":20,"stream":true}"#);
        (minted.lease_id, request.send().await.unwrap())
    }
}

/// A Hub's proxy over plain HTTP, with one lease that lasts `ttl_ms`. Returns the reply to `path`.
async fn ask_hub(path: &str, ttl_ms: i64) -> (tempfile::TempDir, reqwest::Response) {
    let (dir, _state, reply) = ask_hub_for(path, ttl_ms, None).await;
    (dir, reply)
}

/// Like [`ask_hub`], with the request made for `user`.
async fn ask_hub_for(
    path: &str,
    ttl_ms: i64,
    user: Option<&str>,
) -> (tempfile::TempDir, Arc<HubState>, reqwest::Response) {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("hub.key");
    let master = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
    let toml = dir.path().join("hub.toml");
    let url = upstream().await;
    let config = format!(
        "[hub]\nbind = \"127.0.0.1:0\"\n\n[[members]]\nsubject = \"alice\"\nrole = \"owner\"\n\
         routes = [\"*\"]\n\n[[members]]\nsubject = \"bob\"\nrole = \"member\"\n\
         routes = [\"*\"]\n\n[[routes]]\nkey = \"api\"\nkind = \"http\"\nurl = \"http://{url}\"\n\
         allow_unpriced = true\nallow_loopback = true\n"
    );
    std::fs::write(&toml, config).unwrap();
    let mut state = HubState::init(dir.path().join("hub"), toml, Some(&key_file)).unwrap();
    Arc::get_mut(&mut state).unwrap().client = AuthorizedHttpClient::new(SILENCE).unwrap();

    let holder = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let pk = holder.verifying_key().to_bytes();
    let store = Store::open(&state.db_path).unwrap();
    let alice = store.get_principal_by_subject("alice").unwrap().unwrap();
    let all = ["*".to_owned()];
    let jkt = ed25519_jwk_thumbprint(&pk);
    let (_, token, _) = state
        .mint_root_lease(&store, &alice, None, pk, jkt, &all, None, false, ttl_ms)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}{path}", listener.local_addr().unwrap());
    let proof = create_dpop_proof(&holder, "GET", &url, &token, now_unix_ms() / 1_000, "one");
    let (asked, path, hub) = (url.clone(), path.to_owned(), Arc::clone(&state));
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let service = service_fn(move |req| {
            let (state, asked, path) = (Arc::clone(&state), asked.clone(), path.clone());
            async move {
                let reply = handle_hub_upstream_proxy(req, state, "api", &path, &asked).await;
                Ok::<_, std::convert::Infallible>(reply)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(sock), service)
            .await;
    });
    let mut request = reqwest::Client::new()
        .get(url)
        .header("authorization", format!("DPoP {token}"))
        .header("dpop", proof.unwrap());
    if let Some(user) = user {
        request = request.header("x-latch-obo-user", user);
    }
    (dir, hub, request.send().await.unwrap())
}

/// Reads `reply` to its end: whether that was a clean end, and after how long.
async fn drain(mut reply: reqwest::Response) -> (bool, Duration) {
    let status = reply.status();
    assert!(status.is_success(), "{status}: {:?}", reply.text().await);
    let start = Instant::now();
    let read = async {
        loop {
            match reply.chunk().await {
                Ok(Some(_)) => {}
                Ok(None) => break true,
                Err(_) => break false,
            }
        }
    };
    let clean = tokio::time::timeout(Duration::from_secs(12), read).await;
    (clean.expect("the stream stayed open"), start.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_laptop_stream_outlasts_the_limit_and_settles_its_budget() {
    let laptop = Laptop::start().await;
    let (_, reply) = laptop.open("/drip", HOUR_MS, Some(1_000_000)).await;
    let ledger = Store::open(&laptop.state.paths.db_file).unwrap();
    assert_eq!(ledger.pending_holds().unwrap().len(), 1);
    let (clean, took) = drain(reply).await;
    assert!(clean, "cut after {took:?}");
    assert!(took > SILENCE, "{took:?}");
    for _ in 0..100 {
        if ledger.pending_holds().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ledger.pending_holds().unwrap().is_empty());
    let event = ledger.list_recent_events(1).unwrap().remove(0);
    assert_eq!(event.status, 200);
    assert!(event.cost_micros > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stream_outlasts_the_limit() {
    let (_dir, reply) = ask_hub("/drip", HOUR_MS as i64).await;
    let (clean, took) = drain(reply).await;
    assert!(clean, "cut after {took:?}");
    assert!(took > SILENCE, "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_another_user_outlasts_the_limit() {
    let (_dir, _state, reply) = ask_hub_for("/drip", HOUR_MS as i64, Some("bob")).await;
    let (clean, took) = drain(reply).await;
    assert!(clean && took > SILENCE, "cut after {took:?}");
}

/// The user holds no lease of their own, so the revoke ends none.
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stream_ends_when_the_user_it_acts_for_is_revoked() {
    let (_dir, state, mut reply) = ask_hub_for("/forever", HOUR_MS as i64, Some("bob")).await;
    assert!(reply.chunk().await.unwrap().is_some());
    let mut notices = state.revocation_bus.subscribe();
    state.revoke_target("bob").unwrap();
    let (clean, took) = drain(reply).await;
    assert!(!clean, "a cut is never a clean end");
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(notices.try_recv().is_err(), "only leases are announced");
    let store = Store::open(&state.db_path).unwrap();
    for _ in 0..100 {
        if !store.list_recent_events(1).unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(store.list_recent_events(1).unwrap()[0].status, 499);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_first_byte_survives_on_the_laptop() {
    let laptop = Laptop::start().await;
    let (_, reply) = laptop.open("/late", HOUR_MS, None).await;
    assert!(drain(reply).await.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_first_byte_survives_on_the_hub() {
    let (_dir, reply) = ask_hub("/late", HOUR_MS as i64).await;
    assert!(drain(reply).await.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_upstream_is_cut_on_the_laptop_and_the_hub() {
    let laptop = Laptop::start().await;
    let (_, reply) = laptop.open("/silent", HOUR_MS, None).await;
    assert!(!drain(reply).await.0);
    let (_dir, reply) = ask_hub("/silent", HOUR_MS as i64).await;
    assert!(!drain(reply).await.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_laptop_stream_ends_when_its_lease_expires() {
    let laptop = Laptop::start().await;
    let (_, reply) = laptop.open("/forever", 4_000, None).await;
    let (clean, took) = drain(reply).await;
    assert!(!clean, "a cut is never a clean end");
    // Past the limit, so it was the expiry that ended it.
    assert!(took > SILENCE && took < Duration::from_secs(6), "{took:?}");
    let store = Store::open(&laptop.state.paths.db_file).unwrap();
    for _ in 0..100 {
        if !store.list_recent_events(1).unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(store.list_recent_events(1).unwrap()[0].status, 499);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stream_ends_when_its_lease_expires() {
    let (dir, reply) = ask_hub("/forever", 4_000).await;
    let (clean, took) = drain(reply).await;
    assert!(!clean, "a cut is never a clean end");
    assert!(took > SILENCE && took < Duration::from_secs(6), "{took:?}");
    let store = Store::open(&dir.path().join("hub/state.db")).unwrap();
    for _ in 0..100 {
        if !store.list_recent_events(1).unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(store.list_recent_events(1).unwrap()[0].status, 499);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lease_that_expires_before_the_reply_starts_answers_403() {
    let laptop = Laptop::start().await;
    let (_, reply) = laptop.open("/never", 1_500, None).await;
    assert_eq!(reply.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(reply.text().await.unwrap().contains("lease expired"));
    let (_dir, reply) = ask_hub("/never", 1_500).await;
    assert_eq!(reply.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(reply.text().await.unwrap().contains("lease expired"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_cuts_a_stream_older_than_the_limit() {
    let laptop = Laptop::start().await;
    let (lease, mut reply) = laptop.open("/forever", HOUR_MS, None).await;
    let start = Instant::now();
    while start.elapsed() < SILENCE.mul_f32(1.5) {
        assert!(reply.chunk().await.unwrap().is_some());
    }
    assert!(laptop.state.revoke_lease(lease).await.unwrap());
    let (clean, took) = drain(reply).await;
    assert!(!clean, "a cut is never a clean end");
    assert!(took < Duration::from_secs(1), "{took:?}");
}
