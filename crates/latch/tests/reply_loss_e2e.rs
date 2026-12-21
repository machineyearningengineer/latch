//! A `tools/call` whose reply is lost after the upstream acted runs once and reports `unknown`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::pipe::mcp::protocol::McpCallResult;
use latch::pipe::mcp::{McpError, McpRouter};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Answers the handshake, records each `tools/call` in a file, then exits without replying.
const ACTS_THEN_DIES: &str = r#"import json, sys
for raw in sys.stdin:
    if not raw.strip():
        continue
    msg = json.loads(raw)
    mid, m = msg.get("id"), msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "mock", "version": "1"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "send", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}
    elif m == "tools/call":
        with open(sys.argv[1], "a") as log:
            log.write("call\n")
        sys.exit(0)
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#;

struct Home {
    root: PathBuf,
    paths: StatePaths,
    key: MasterKey,
}

impl Home {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("latch-{tag}-{}", uuid::Uuid::now_v7()));
        let state = root.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let key_file = state.join("test.key");
        let paths = StatePaths::from_root(state, Some(key_file.clone()));
        paths.ensure_dirs().unwrap();
        let key = MasterKey::generate().unwrap();
        std::fs::write(&key_file, key.encode_hex().as_bytes()).unwrap();
        Self { root, paths, key }
    }

    fn save_route(&self, route: RouteConfig) {
        let mut cfg = UserConfig::default();
        cfg.routes.insert("demo".to_owned(), route);
        cfg.save(&self.paths.config_file).unwrap();
    }

    fn router(&self) -> Arc<McpRouter> {
        McpRouter::new(self.paths.clone(), self.key.clone()).unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn route(kind: &str, lifecycle: &str) -> RouteConfig {
    RouteConfig {
        kind: kind.to_owned(),
        description: None,
        url: None,
        command: None,
        args: Vec::new(),
        cwd: None,
        lifecycle: lifecycle.to_owned(),
        blocked_tools: Vec::new(),
        gate_tools: Vec::new(),
        ungated_operations: std::collections::BTreeMap::new(),
        ungated_listing: std::collections::BTreeSet::new(),
        ungated_limits: std::collections::BTreeMap::new(),
        allow_destructive: false,
        require_env: Vec::new(),
        oauth: None,
        actions: std::collections::BTreeMap::new(),
    }
}

fn assert_unknown(res: &McpCallResult) {
    assert!(res.is_error, "a lost reply is never reported as success");
    assert_eq!(
        res.structured_content.as_ref().unwrap()["outcome"],
        "unknown"
    );
    let text = res.content[0]["text"].as_str().unwrap();
    assert!(text.contains("Check outcome before continuing"), "{text}");
}

fn calls(log: &Path) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .count()
}

async fn stdio_reply_lost_once(lifecycle: &str) {
    let home = Home::new("reply-loss-stdio");
    let script = home.root.join("acts_then_dies.py");
    let log = home.root.join("calls.log");
    std::fs::write(&script, ACTS_THEN_DIES).unwrap();
    let mut cfg = route("stdio", lifecycle);
    cfg.command = Some("python3".to_owned());
    cfg.args = vec![
        script.to_string_lossy().into_owned(),
        log.to_string_lossy().into_owned(),
    ];
    home.save_route(cfg);
    let router = home.router();

    let res = router.call_tool("demo", "send", json!({})).await.unwrap();
    assert_unknown(&res);
    assert_eq!(
        calls(&log),
        1,
        "{lifecycle}: the call must never be sent twice"
    );
    router.shutdown().await;
}

#[tokio::test]
async fn keep_alive_stdio_reply_loss_is_unknown_and_never_resent() {
    stdio_reply_lost_once("keep-alive").await;
}

#[tokio::test]
async fn on_demand_stdio_reply_loss_is_unknown_and_never_resent() {
    stdio_reply_lost_once("on-demand").await;
}

/// Reads one HTTP/1.1 request (headers plus `Content-Length` body) and returns its JSON body.
async fn read_request(stream: &mut TcpStream) -> Option<Value> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    serde_json::from_slice(&buf[head_end..head_end + len]).ok()
}

async fn respond(stream: &mut TcpStream, status: &str, extra: &str, body: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// What the mock HTTP server does with a `tools/call` after counting it.
#[derive(Clone, Copy)]
enum OnCall {
    /// Close the connection without a reply.
    Drop,
    /// Answer 504 from a gateway.
    GatewayTimeout,
    /// Answer with a JSON-RPC error that mentions an expired session.
    SessionError,
}

/// An MCP HTTP server that pins a session on `initialize` and counts each `tools/call`.
async fn spawn_http(on_call: OnCall, calls: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                let Some(msg) = read_request(&mut stream).await else {
                    return;
                };
                let id = msg.get("id").cloned();
                let reply = |result: Value| {
                    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
                };
                match msg.get("method").and_then(Value::as_str) {
                    Some("initialize") => {
                        let body = reply(json!({
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "serverInfo": {"name": "mock", "version": "1"}
                        }));
                        respond(&mut stream, "200 OK", "mcp-session-id: s1\r\n", &body).await;
                    }
                    Some("tools/list") => {
                        let body = reply(json!({"tools": [{
                            "name": "send",
                            "inputSchema": {"type": "object"},
                            "annotations": {"readOnlyHint": true}
                        }]}));
                        respond(&mut stream, "200 OK", "", &body).await;
                    }
                    Some("tools/call") => {
                        calls.fetch_add(1, Ordering::SeqCst);
                        match on_call {
                            OnCall::Drop => drop(stream),
                            OnCall::GatewayTimeout => {
                                respond(&mut stream, "504 Gateway Timeout", "", "").await;
                            }
                            OnCall::SessionError => {
                                let body = json!({"jsonrpc": "2.0", "id": id, "error": {
                                    "code": -32000,
                                    "message": "Browser session expired"
                                }})
                                .to_string();
                                respond(&mut stream, "200 OK", "", &body).await;
                            }
                        }
                    }
                    _ => respond(&mut stream, "202 Accepted", "", "").await,
                }
            });
        }
    });
    addr
}

async fn http_call(on_call: OnCall) -> (Result<McpCallResult, McpError>, usize) {
    let calls = Arc::new(AtomicUsize::new(0));
    let addr = spawn_http(on_call, Arc::clone(&calls)).await;
    let home = Home::new("reply-loss-http");
    let mut cfg = route("http", "keep-alive");
    cfg.url = Some(format!("http://{addr}/mcp"));
    home.save_route(cfg);
    let res = home.router().call_tool("demo", "send", json!({})).await;
    (res, calls.load(Ordering::SeqCst))
}

#[tokio::test]
async fn http_reply_loss_is_unknown_and_never_resent() {
    let (res, calls) = http_call(OnCall::Drop).await;
    assert_unknown(&res.unwrap());
    assert_eq!(calls, 1, "the call must never be sent twice");
}

#[tokio::test]
async fn http_gateway_timeout_is_unknown_and_never_resent() {
    let (res, calls) = http_call(OnCall::GatewayTimeout).await;
    assert_unknown(&res.unwrap());
    assert_eq!(calls, 1, "the call must never be sent twice");
}

/// The server answered, so the call may have run: a session error in the reply is not resent.
#[tokio::test]
async fn http_session_error_after_call_is_reported_not_resent() {
    let (res, calls) = http_call(OnCall::SessionError).await;
    assert!(
        matches!(&res, Err(McpError::Upstream(m)) if m.contains("session expired")),
        "{res:?}"
    );
    assert_eq!(calls, 1, "the call must never be sent twice");
}
