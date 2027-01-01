//! A revoke ends what it revokes before the store has recorded it, however long that takes and
//! however it ends (#268).
#![allow(dead_code, unused_imports, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::daemon::ipc::{CtlRequest, CtlResponse, send_ctl};
use latch::daemon::wait_daemon_exit;
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::run::build_http_policy;
use latch::store::Store;
use latch_kernel::RouteKey;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[path = "support/copy.rs"]
mod copy;
#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

/// Well under the 5 s the store waits for its lock.
const SOON: Duration = Duration::from_secs(4);

/// An upstream whose responses never end.
fn endless() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut head = BufReader::new(stream.try_clone().unwrap()).lines();
                while head.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
                while stream.write_all(b"2\r\nhi\r\n").is_ok() {
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
        }
    });
    url
}

/// Writes a config whose route `api` is an endless upstream.
fn config(paths: &StatePaths) {
    std::fs::create_dir_all(&paths.root).unwrap();
    let mut config = UserConfig::default();
    let route: RouteConfig = serde_json::from_value(serde_json::json!({
        "kind": "http", "url": endless(), "allow_loopback": true,
    }))
    .unwrap();
    config.routes.insert("api".to_owned(), route);
    config.save(&paths.config_file).unwrap();
}

/// A connection that holds the store's lock, as another process might, until it is dropped.
struct Held(rusqlite::Connection);

impl Held {
    fn new(db: &Path) -> Self {
        let db = rusqlite::Connection::open(db).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        Self(db)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.execute_batch("ROLLBACK").unwrap();
    }
}

struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn is_revoked(db: &Path, lease: [u8; 16]) -> bool {
    let row = Store::open(db).unwrap().get_lease(lease).unwrap().unwrap();
    row.revoked_at_ms.is_some()
}

async fn becomes_revoked(db: &Path, lease: [u8; 16]) {
    let start = Instant::now();
    while !is_revoked(db, lease) {
        assert!(start.elapsed() < SOON, "the revoke was never stored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Opens a stream at `url`. What it returns resolves to when the stream ended.
async fn stream(url: &str) -> JoinHandle<Instant> {
    let mut response = reqwest::get(url).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.chunk().await.unwrap().is_some());
    tokio::spawn(async move {
        while let Ok(Some(_)) = response.chunk().await {}
        Instant::now()
    })
}

async fn ends(stream: JoinHandle<Instant>) -> Instant {
    let end = tokio::time::timeout(SOON, stream).await;
    end.expect("the stream outlived the revoke").unwrap()
}

async fn refused(url: &str) {
    let status = reqwest::get(url).await.unwrap().status();
    assert_eq!(status, 401, "a request on a revoked lease");
}

/// What a daemon serves leases with.
struct Proxy {
    dir: Arc<tempfile::TempDir>,
    state: Arc<HttpProxyState>,
    addr: SocketAddr,
    _stop: watch::Sender<bool>,
}

impl Proxy {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        config(&Self::paths(dir.path()));
        Self::serve(Arc::new(dir)).await
    }

    fn paths(dir: &Path) -> StatePaths {
        StatePaths::from_root(dir.join("s"), Some(dir.join("k")))
    }

    async fn serve(dir: Arc<tempfile::TempDir>) -> Self {
        let key = MasterKey::from_bytes([7; 32]);
        let state = HttpProxyState::new(Self::paths(dir.path()), key).unwrap();
        let (stop, stopped) = watch::channel(false);
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let (addr, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
            .await
            .unwrap();
        Self {
            dir,
            state,
            addr,
            _stop: stop,
        }
    }

    fn db(&self) -> PathBuf {
        self.state.paths.db_file.clone()
    }

    /// A lease on the route: its ID and the path of a request on it.
    fn lease(&self) -> ([u8; 16], String) {
        let route = RouteKey::parse("api").unwrap();
        let routes = std::slice::from_ref(&route);
        let policy = build_http_policy(routes, &[], &[], &BTreeSet::new(), None, true).unwrap();
        let minted = self.state.mint_lease(MintLeaseRequest {
            routes: vec![route],
            hub_alias: None,
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 600_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            gate_wait_timeout: None,
        });
        let minted = minted.unwrap();
        (
            minted.lease_id,
            format!("/l/{}/up/local/api/x", minted.token),
        )
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn revoke(&self, how: Revoke, leases: &[[u8; 16]]) -> Vec<JoinHandle<()>> {
        let route = || {
            let state = Arc::clone(&self.state);
            tokio::spawn(async move {
                state.revoke_leases_for_route("api").await.unwrap();
            })
        };
        let each = || {
            leases.iter().map(|lease| {
                let (state, lease) = (Arc::clone(&self.state), *lease);
                tokio::spawn(async move {
                    state.revoke_lease(lease).await.unwrap();
                })
            })
        };
        match how {
            Revoke::Route => vec![route()],
            Revoke::Each => each().collect(),
            Revoke::Both => each().chain([route(), route()]).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Revoke {
    Route,
    Each,
    /// At once, and the route twice.
    Both,
}

#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_ends_every_stream_while_the_store_is_held() {
    let proxy = Proxy::start().await;
    // More than there are threads: each stream that ends is recorded too.
    for how in [Revoke::Route, Revoke::Each, Revoke::Both] {
        let (ids, paths): (Vec<_>, Vec<_>) = (0..6).map(|_| proxy.lease()).unzip();
        let mut streams = Vec::new();
        for path in &paths {
            streams.push(stream(&proxy.url(path)).await);
        }
        let held = Held::new(&proxy.db());
        let start = Instant::now();
        let revokes = proxy.revoke(how, &ids);
        for stream in streams {
            let took = ends(stream).await - start;
            assert!(took < Duration::from_millis(100), "{how:?} took {took:?}");
        }
        for path in &paths {
            refused(&proxy.url(path)).await;
        }
        assert!(revokes.iter().all(|revoke| !revoke.is_finished()));
        assert!(ids.iter().all(|id| !is_revoked(&proxy.db(), *id)));
        drop(held);
        for revoke in revokes {
            revoke.await.unwrap();
        }
        assert!(ids.iter().all(|id| is_revoked(&proxy.db(), *id)), "{how:?}");
    }
}

#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_given_up_halfway_is_stored() {
    let proxy = Proxy::start().await;
    for how in [Revoke::Route, Revoke::Each] {
        let (lease, path) = proxy.lease();
        let open = stream(&proxy.url(&path)).await;
        let held = Held::new(&proxy.db());
        let revoke = proxy.revoke(how, &[lease]).remove(0);
        ends(open).await;
        revoke.abort();
        assert!(revoke.await.unwrap_err().is_cancelled());
        drop(held);
        becomes_revoked(&proxy.db(), lease).await;
    }
}

#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_the_store_refuses_holds_after_a_restart_and_can_be_repeated() {
    let proxy = Proxy::start().await;
    let db = rusqlite::Connection::open(proxy.db()).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse BEFORE UPDATE ON leases
         BEGIN SELECT RAISE(ABORT, 'the disk said no'); END",
    )
    .unwrap();
    let leases = [proxy.lease(), proxy.lease()];
    let open = stream(&proxy.url(&leases[0].1)).await;
    let said = proxy.state.revoke_lease(leases[0].0).await.unwrap_err();
    ends(open).await;
    let said = said.to_string();
    assert!(
        said.starts_with("1 lease(s) stopped for good, but"),
        "{said}"
    );
    assert!(said.contains("the disk said no"), "{said}");
    // One that another process serves: only the store could stop it.
    let other = Proxy::serve(Arc::clone(&proxy.dir)).await;
    let (elsewhere, path) = other.lease();
    let said = proxy.state.revoke_lease(elsewhere).await.unwrap_err();
    assert!(said.to_string().starts_with("the lease was not revoked"));
    stream(&other.url(&path)).await.abort();

    // The route's revoke takes the one that is still to be stored with it.
    let said = proxy.state.revoke_leases_for_route("api").await;
    assert!(said.unwrap_err().to_string().starts_with("2 lease(s)"));
    db.execute_batch("DROP TRIGGER refuse").unwrap();
    for (lease, path) in &leases {
        // `other` stands for the daemon after a restart.
        refused(&proxy.url(path)).await;
        refused(&other.url(path)).await;
        assert!(!is_revoked(&proxy.db(), *lease));
    }
    assert_eq!(proxy.state.revoke_leases_for_route("api").await.unwrap(), 2);
    for (lease, _) in &leases {
        assert!(is_revoked(&proxy.db(), *lease));
    }
}

/// The daemon, its store held, with a config being loaded, a client that goes away and a stop.
#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_stops_stores_the_revoke_first() {
    let env = Env::new();
    let paths = StatePaths::from_root(env.state.clone(), Some(env.key.clone()));
    config(&paths);
    let up = env.cmd().env("LATCH_HTTP_PORT", "0").arg("up").output();
    assert!(up.unwrap().status.success());
    let (lease, id, url) = mint(&paths).await;
    let open = stream(&url).await;

    let held = Held::new(&paths.db_file);
    let ctl = |request| {
        let sock = paths.ctl_sock.clone();
        tokio::spawn(async move { send_ctl(&sock, &request).await })
    };
    let _reload = ctl(CtlRequest::Reload);
    // More than it has threads.
    let threads = std::thread::available_parallelism().unwrap().get();
    let _mints: Vec<_> = (0..2 * threads).map(|_| ctl(lease_request())).collect();
    let mut revoke = env.cmd();
    revoke.args(["revoke", &id]).stderr(Stdio::null());
    let mut revoke = revoke.stdout(Stdio::null()).spawn().unwrap();
    ends(open).await;
    refused(&url).await;
    revoke.kill().unwrap();
    revoke.wait().unwrap();
    let _stop = ctl(CtlRequest::Shutdown);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!is_revoked(&paths.db_file, lease));
    drop(held);
    assert!(wait_daemon_exit(&paths.root).await);
    assert!(is_revoked(&paths.db_file, lease));
}

/// The daemon becomes its next build, which ends whatever its threads still do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_is_replaced_stores_the_revoke_first() {
    let say = |line: String| {
        let _ = std::io::stderr().write_all(format!("TIMING {line}\n").as_bytes());
    };
    for round in 0..8 {
        let proxy = Proxy::start().await;
        let paths = &proxy.state.paths;
        let (bin, new) = (proxy.dir.path().join("latch"), proxy.dir.path().join("new"));
        copy::binary(env!("CARGO_BIN_EXE_latch"), &bin);
        let mut daemon = std::process::Command::new(&bin);
        daemon.args(["up", "--foreground"]);
        daemon.env("LATCH_HOME", &paths.root);
        daemon.env("LATCH_MASTER_KEY_FILE", proxy.dir.path().join("k"));
        daemon.env("LATCH_HTTP_PORT", "0");
        let _daemon = Daemon(daemon.env("LATCH_AUTO_RESTART", "1").spawn().unwrap());
        // One that is being replaced leaves a request waiting.
        let up = async || {
            let ping = send_ctl(&paths.ctl_sock, &CtlRequest::Ping);
            let answer = tokio::time::timeout(Duration::from_millis(300), ping).await;
            answer.is_ok_and(|answer| answer.is_ok())
        };
        let start = Instant::now();
        while !up().await {
            assert!(start.elapsed() < Duration::from_secs(40));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let socket = || std::fs::metadata(&paths.ctl_sock).map(|m| (m.ino(), m.ctime_nsec()));
        let first = socket().unwrap();
        copy::binary(&bin, &new);
        std::fs::rename(&new, &bin).unwrap();
        while socket().is_ok_and(|socket| socket == first) {
            assert!(start.elapsed() < Duration::from_secs(60), "not replaced");
            let (lease, _) = proxy.lease();
            let target = uuid::Uuid::from_bytes(lease).to_string();
            let held = Held::new(&proxy.db());
            let (sock, asked) = (paths.ctl_sock.clone(), Instant::now());
            let revoke = tokio::spawn(async move {
                let said = send_ctl(&sock, &CtlRequest::Revoke { target }).await;
                (said, asked.elapsed())
            });
            let mut pings = Vec::new();
            while asked.elapsed() < Duration::from_secs(1) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let (alive, at) = (up().await, asked.elapsed());
                pings.push((alive, at));
                if !alive {
                    // It gives its replies two seconds, and the store its lock five.
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                    break;
                }
            }
            assert!(!is_revoked(&proxy.db(), lease));
            drop(held);
            let released = Instant::now();
            while !is_revoked(&proxy.db(), lease) && released.elapsed() < Duration::from_secs(30) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let (stored, late) = (is_revoked(&proxy.db(), lease), released.elapsed());
            if late > Duration::from_millis(500) || pings.iter().any(|p| !p.0) {
                let said = tokio::time::timeout(Duration::from_secs(20), revoke).await;
                say(format!(
                    "round {round}: held {:?}, stored {stored} {late:?} after; first ping {:?}, last {:?}; {said:?}",
                    released - asked,
                    pings.first(),
                    pings.last()
                ));
            }
        }
    }
}

#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_says_so_when_the_store_stays_held() {
    let env = Env::new();
    let paths = StatePaths::from_root(env.state.clone(), Some(env.key.clone()));
    config(&paths);
    let up = env.cmd().env("LATCH_HTTP_PORT", "0").arg("up").output();
    assert!(up.unwrap().status.success());
    let (lease, id, url) = mint(&paths).await;
    let open = stream(&url).await;
    for target in [&*id, "api"] {
        let held = Held::new(&paths.db_file);
        let out = env.run(&["revoke", target]);
        drop(held);
        assert_eq!(out.status.code(), Some(1));
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(said.contains("1 lease(s) stopped for good, but"), "{said}");
        assert_eq!(said.contains("what is stored for 'api'"), target == "api");
        refused(&url).await;
    }
    ends(open).await;
    assert!(!is_revoked(&paths.db_file, lease));
    let out = env.run(&["revoke", "api"]);
    assert!(out.status.success());
    assert!(is_revoked(&paths.db_file, lease));
}

fn lease_request() -> CtlRequest {
    CtlRequest::MintLease {
        routes: vec!["api".to_owned()],
        hub_alias: None,
        budget_micros: None,
        ttl_ms: 600_000,
        needs: Vec::new(),
        gate_paths: Vec::new(),
        blocked_tools: Vec::new(),
        allow_unpriced: true,
        repo_scope: None,
        repo_budget_micros: None,
    }
}

/// A lease of the running daemon: its ID, as the command takes it too, and a URL on it.
async fn mint(paths: &StatePaths) -> ([u8; 16], String, String) {
    let CtlResponse::LeaseMinted {
        lease_id,
        token,
        http_addr,
    } = send_ctl(&paths.ctl_sock, &lease_request()).await.unwrap()
    else {
        unreachable!("no lease");
    };
    let lease = *uuid::Uuid::parse_str(&lease_id).unwrap().as_bytes();
    let url = format!("http://{http_addr}/l/{token}/up/local/api/x");
    (lease, lease_id, url)
}
