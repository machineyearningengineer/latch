//! A daemon whose store another process holds, and what it serves meanwhile.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::time::{Duration, Instant};

use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::daemon::ipc::{CtlRequest, CtlResponse, send_ctl};
use latch::store::Store;
use tokio::task::JoinHandle;

/// Well under the 5 s the store waits for its lock.
pub const SOON: Duration = Duration::from_secs(4);

/// An upstream whose responses never end, or never start at `/silent`. It is no MCP server.
pub fn endless() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            std::thread::spawn(move || {
                let mut head = BufReader::new(stream.try_clone().unwrap()).lines();
                let asked = head.next().and_then(Result::ok).unwrap_or_default();
                while head.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                if asked.starts_with("GET /silent") {
                    std::thread::sleep(Duration::from_secs(60));
                }
                if asked.starts_with("POST") {
                    let _ = stream.write_all(b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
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
pub fn config(paths: &StatePaths) {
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
pub struct Held(pub rusqlite::Connection);

impl Held {
    pub fn new(db: &Path) -> Self {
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

pub struct Daemon(pub std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn is_revoked(db: &Path, lease: [u8; 16]) -> bool {
    let row = Store::open(db).unwrap().get_lease(lease).unwrap().unwrap();
    row.revoked_at_ms.is_some()
}

pub async fn becomes_revoked(db: &Path, lease: [u8; 16]) {
    let start = Instant::now();
    while !is_revoked(db, lease) {
        assert!(start.elapsed() < SOON, "the revoke was never stored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Opens a stream at `url`. What it returns resolves to when the stream ended.
pub async fn stream(url: &str) -> JoinHandle<Instant> {
    let mut response = reqwest::get(url).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.chunk().await.unwrap().is_some());
    tokio::spawn(async move {
        while let Ok(Some(_)) = response.chunk().await {}
        Instant::now()
    })
}

pub async fn ends(stream: JoinHandle<Instant>) -> Instant {
    let end = tokio::time::timeout(SOON, stream).await;
    end.expect("the stream outlived the revoke").unwrap()
}

pub fn lease_request() -> CtlRequest {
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
pub async fn mint(paths: &StatePaths) -> ([u8; 16], String, String) {
    mint_as(paths, &lease_request()).await
}

pub async fn mint_as(paths: &StatePaths, asked: &CtlRequest) -> ([u8; 16], String, String) {
    let CtlResponse::LeaseMinted {
        lease_id,
        token,
        http_addr,
        ..
    } = send_ctl(&paths.ctl_sock, asked).await.unwrap()
    else {
        unreachable!("no lease");
    };
    let lease = *uuid::Uuid::parse_str(&lease_id).unwrap().as_bytes();
    let url = format!("http://{http_addr}/l/{token}/up/local/api/x");
    (lease, lease_id, url)
}
