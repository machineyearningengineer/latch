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
use latch::store::Store;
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
    /// Answer this call with a JSON-RPC error that mentions an expired session, under a status.
    SessionError(&'static str),
    /// Answer success under another request's id.
    WrongId,
    /// Answer this call with `result: null`.
    NullResult,
    /// Answer this call with `error: null` and `result: null`.
    NullErrorAndResult,
    /// Answer this call with this result.
    Result(&'static str),
    /// Answer with this status and raw body, whatever the request.
    Raw(&'static str, &'static str),
    /// Answer this call with a JSON-RPC error carrying this message.
    Error(&'static str),
    /// Pin no session, then answer with this status and raw body, whatever the request.
    Stateless(&'static str, &'static str),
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
                        let session = if matches!(on_call, OnCall::Stateless(..)) {
                            ""
                        } else {
                            "mcp-session-id: s1\r\n"
                        };
                        respond(&mut stream, "200 OK", session, &body).await;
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
                            OnCall::SessionError(status) => {
                                let body = json!({"jsonrpc": "2.0", "id": id, "error": {
                                    "code": -32000,
                                    "message": "Browser session expired"
                                }})
                                .to_string();
                                respond(&mut stream, status, "", &body).await;
                            }
                            OnCall::WrongId => {
                                let body = json!({"jsonrpc": "2.0", "id": 999_999, "result": {
                                    "content": [{"type": "text", "text": "someone else's"}]
                                }})
                                .to_string();
                                respond(&mut stream, "200 OK", "", &body).await;
                            }
                            OnCall::NullErrorAndResult => {
                                let body = json!({"jsonrpc": "2.0", "id": id, "error": null, "result": null})
                                    .to_string();
                                respond(&mut stream, "200 OK", "", &body).await;
                            }
                            OnCall::NullResult => {
                                let body =
                                    json!({"jsonrpc": "2.0", "id": id, "result": null}).to_string();
                                respond(&mut stream, "200 OK", "", &body).await;
                            }
                            OnCall::Result(raw) => {
                                let result: Value = serde_json::from_str(raw).unwrap();
                                let body = json!({"jsonrpc": "2.0", "id": id, "result": result})
                                    .to_string();
                                respond(&mut stream, "200 OK", "", &body).await;
                            }
                            OnCall::Raw(status, body) | OnCall::Stateless(status, body) => {
                                respond(&mut stream, status, "", body).await;
                            }
                            OnCall::Error(message) => {
                                let body = json!({"jsonrpc": "2.0", "id": id, "error": {
                                    "code": -32000,
                                    "message": message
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

/// A credential in the route URL, which no error may repeat.
const URL_SECRET: &str = "s3cr3t-query-token";

struct HttpRun {
    res: Result<McpCallResult, McpError>,
    calls: usize,
    /// Audit status of the call.
    status: Option<i64>,
    /// The upstream session still pinned after the call.
    pinned: Option<String>,
}

async fn http_call(on_call: OnCall) -> HttpRun {
    let calls = Arc::new(AtomicUsize::new(0));
    let addr = spawn_http(on_call, Arc::clone(&calls)).await;
    let home = Home::new("reply-loss-http");
    let mut cfg = route("http", "keep-alive");
    cfg.url = Some(format!("http://{addr}/mcp?token={URL_SECRET}"));
    home.save_route(cfg);
    let res = home.router().call_tool("demo", "send", json!({})).await;
    let store = Store::open(&home.paths.db_file).unwrap();
    let status = store
        .list_recent_events(10)
        .unwrap()
        .into_iter()
        .find(|e| e.route == "demo")
        .map(|e| e.status);
    let pinned = store
        .get_upstream_session("demo", "default")
        .unwrap()
        .map(|row| row.session_id);
    if let Ok(r) = &res {
        assert!(
            !serde_json::to_string(r).unwrap().contains(URL_SECRET),
            "the route URL leaked into {r:?}"
        );
    }
    if let Err(e) = &res {
        assert!(
            !e.to_string().contains(URL_SECRET),
            "the route URL leaked into {e}"
        );
    }
    HttpRun {
        res,
        calls: calls.load(Ordering::SeqCst),
        status,
        pinned,
    }
}

async fn assert_http_unknown(on_call: OnCall) {
    let run = http_call(on_call).await;
    assert_unknown(&run.res.unwrap());
    assert_eq!(run.calls, 1, "the call must never be sent twice");
    assert_eq!(run.status, Some(504), "audit records the unknown outcome");
}

#[tokio::test]
async fn http_reply_loss_is_unknown_and_never_resent() {
    assert_http_unknown(OnCall::Drop).await;
}

#[tokio::test]
async fn http_gateway_timeout_is_unknown_and_never_resent() {
    assert_http_unknown(OnCall::GatewayTimeout).await;
}

/// A reply to some other request says nothing about this call.
#[tokio::test]
async fn http_reply_with_another_id_is_unknown() {
    assert_http_unknown(OnCall::WrongId).await;
}

#[tokio::test]
async fn http_null_error_and_result_is_unknown() {
    assert_http_unknown(OnCall::NullErrorAndResult).await;
}

#[tokio::test]
async fn http_null_result_is_unknown() {
    assert_http_unknown(OnCall::NullResult).await;
}

/// The server answered this call, so it may have run: a session error in its answer is reported
/// and never resent, whatever the HTTP status, and the session stays pinned.
#[tokio::test]
async fn http_session_error_after_call_is_reported_not_resent() {
    for status in [
        "200 OK",
        "400 Bad Request",
        "404 Not Found",
        "401 Unauthorized",
    ] {
        let run = http_call(OnCall::SessionError(status)).await;
        assert!(
            matches!(&run.res, Err(McpError::Upstream(m)) if m.contains("session expired")),
            "{status}: {:?}",
            run.res
        );
        assert_eq!(run.calls, 1, "{status}: the call must never be sent twice");
        assert_eq!(run.pinned.as_deref(), Some("s1"), "{status}");
    }
}

/// A result without a usable `content` array or `isError` flag says nothing about the call.
#[tokio::test]
async fn http_unusable_results_are_unknown() {
    for raw in [
        "{}",
        r#"{"content": null}"#,
        r#"{"content": [], "isError": "s3cr3t-query-token"}"#,
        r#"{"content": [null]}"#,
        r#"{"content": [{"text": "no type"}]}"#,
    ] {
        let run = http_call(OnCall::Result(raw)).await;
        assert_unknown(run.res.as_ref().unwrap());
        assert_eq!(run.calls, 1, "{raw}: the call must never be sent twice");
    }
}

/// A refusal without this call's answer may still follow an act: the outcome is unknown and the
/// call is never resent. A 401 asks for a login instead, still without a resend.
#[tokio::test]
async fn http_refusals_of_a_call_are_never_resent() {
    for (status, body) in [
        ("404 Not Found", ""),
        (
            "404 Not Found",
            r#"{"jsonrpc":"2.0","id":999999,"error":{"code":-32001,"message":"Session not found"}}"#,
        ),
        (
            "400 Bad Request",
            r#"{"jsonrpc":"2.0","error":{"code":-32000,"message":"session expired"#,
        ),
        (
            "500 Internal Server Error",
            r#"{"jsonrpc":"2.0","id":999999,"error":{"code":-32000,"message":"bad url /mcp?token=s3cr3t-query-token"}}"#,
        ),
    ] {
        let run = http_call(OnCall::Raw(status, body)).await;
        assert_eq!(
            run.calls, 1,
            "{status} {body}: the call must never be sent twice"
        );
        match &run.res {
            Ok(r) => assert_unknown(r),
            Err(e) => panic!("{status} {body}: expected an unknown outcome, got {e}"),
        }
        assert_eq!(run.status, Some(504), "{status} {body}");
    }

    let run = http_call(OnCall::Raw("401 Unauthorized", "")).await;
    assert_eq!(run.calls, 1, "a refused credential is never resent");
    assert!(
        matches!(
            &run.res,
            Err(McpError::Custody(
                latch::custody::CustodyError::AuthRequired { .. }
            ))
        ),
        "{:?}",
        run.res
    );
    assert_eq!(run.status, Some(401));
}

/// An upstream may echo the route URL in an answered error or an error result: neither repeats
/// it, even past the length an error is cut to.
#[tokio::test]
async fn http_answers_never_repeat_the_route_url() {
    let run = http_call(OnCall::Result(
        r#"{"content": [{"type": "text", "text": "failed: /mcp?token=s3cr3t-query-token"}], "isError": true}"#,
    ))
    .await;
    let res = run.res.unwrap();
    assert!(res.is_error);
    assert!(
        res.content[0]["text"]
            .as_str()
            .unwrap()
            .contains("[redacted]"),
        "{res:?}"
    );

    let long = Box::leak(format!("{} s3cr3t-query-token", "x".repeat(230)).into_boxed_str());
    let run = http_call(OnCall::Error(long)).await;
    let err = run.res.unwrap_err().to_string();
    assert!(!err.contains("s3cr3t"), "{err}");
    assert_eq!(run.calls, 1);
}

/// Answers each `tools/call` with `result: null`.
const NULL_RESULT: &str = r#"import json, sys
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
        res = None
    else:
        continue
    reply = {"jsonrpc": "2.0", "id": mid, "result": res}
    if m == "tools/call" and len(sys.argv) > 2:
        reply["error"] = None
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
"#;

/// `error: null` is no error, so a reply with it and `result: null` answers nothing.
#[tokio::test]
async fn stdio_null_result_is_unknown_and_never_resent() {
    for null_error in [false, true] {
        let home = Home::new("reply-loss-null");
        let script = home.root.join("null_result.py");
        let log = home.root.join("calls.log");
        std::fs::write(&script, NULL_RESULT).unwrap();
        let mut cfg = route("stdio", "keep-alive");
        cfg.command = Some("python3".to_owned());
        cfg.args = vec![
            script.to_string_lossy().into_owned(),
            log.to_string_lossy().into_owned(),
        ];
        if null_error {
            cfg.args.push("null-error".to_owned());
        }
        home.save_route(cfg);
        let router = home.router();
        assert_unknown(&router.call_tool("demo", "send", json!({})).await.unwrap());
        assert_eq!(calls(&log), 1, "the call must never be sent twice");
        assert_eq!(audit_statuses(&home), vec![504], "null_error={null_error}");
        router.shutdown().await;
    }
}

fn audit_statuses(home: &Home) -> Vec<i64> {
    Store::open(&home.paths.db_file)
        .unwrap()
        .list_recent_events(10)
        .unwrap()
        .into_iter()
        .filter(|e| e.route == "demo")
        .map(|e| e.status)
        .collect()
}

/// Logs each `tools/call`, then answers it with an error after `argv[2]` seconds.
const SLOW_ERROR: &str = r#"import json, sys, time
for raw in sys.stdin:
    if not raw.strip():
        continue
    msg = json.loads(raw)
    mid, m = msg.get("id"), msg.get("method")
    if m == "initialize":
        reply = {"result": {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "mock", "version": "1"}}}
    elif m == "tools/list":
        reply = {"result": {"tools": [{"name": "send", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}}
    elif m == "tools/call":
        with open(sys.argv[1], "a") as log:
            log.write("call\n")
        time.sleep(float(sys.argv[2]))
        reply = {"error": {"code": -32000, "message": "refused"}}
    else:
        continue
    reply.update({"jsonrpc": "2.0", "id": mid})
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
"#;

fn slow_error_route(home: &Home, seconds: &str) -> PathBuf {
    let script = home.root.join("slow_error.py");
    let log = home.root.join("calls.log");
    std::fs::write(&script, SLOW_ERROR).unwrap();
    let mut cfg = route("stdio", "keep-alive");
    cfg.command = Some("python3".to_owned());
    cfg.args = vec![
        script.to_string_lossy().into_owned(),
        log.to_string_lossy().into_owned(),
        seconds.to_owned(),
    ];
    home.save_route(cfg);
    log
}

/// Two items share one keep-alive process. The second waits for the process while the first is
/// refused; the batch has then failed, so the second is never written.
#[tokio::test]
async fn a_write_queued_behind_a_failed_sibling_never_leaves() {
    let home = Home::new("reply-loss-queued");
    let log = slow_error_route(&home, "0.5");
    let router = home.router();
    // Both items find the tool listed and reach the process together.
    router.list_tools("demo").await.unwrap();
    let script = r#"return latch.map({1, 2}, function() return latch.call("demo__send", {}) end)"#;
    let res = router.eval_luau(script, None, Vec::new()).await;
    assert!(res.is_err(), "{res:?}");
    assert_eq!(calls(&log), 1, "a queued write left after its batch failed");
    router.shutdown().await;
}

/// A call the eval deadline cuts off after it was written is audited as an unknown outcome.
#[tokio::test]
async fn a_call_cut_off_by_the_eval_deadline_is_audited_unknown() {
    let home = Home::new("reply-loss-deadline");
    let log = slow_error_route(&home, "8");
    let router = home.router();
    let res = router
        .eval_luau(r#"return latch.call("demo__send", {})"#, None, Vec::new())
        .await;
    assert!(matches!(res, Err(McpError::OutcomeUnknown(_))), "{res:?}");
    assert_eq!(calls(&log), 1);
    // The worker drops the call just after the deadline answers.
    let mut statuses = Vec::new();
    for _ in 0..50 {
        statuses = audit_statuses(&home);
        if !statuses.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(statuses, vec![504]);
    router.shutdown().await;
}

/// A daemon that answers `ping`, then reads each other request and closes without a reply.
mod lost_daemon {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::{Command, Output, Stdio};
    use std::sync::{Arc, Mutex};

    use latch_kernel::brand;
    use serde_json::{Value, json};

    pub struct Daemon {
        pub dir: PathBuf,
        state: PathBuf,
        /// The `op` of each request that was not a ping.
        pub ops: Arc<Mutex<Vec<String>>>,
    }

    impl Daemon {
        pub fn start() -> Self {
            // Unix socket paths are short on macOS, so this lives under /tmp.
            let short = &uuid::Uuid::now_v7().simple().to_string()[20..];
            let dir = PathBuf::from(format!("/tmp/lr-{short}"));
            let state = dir.join("s");
            std::fs::create_dir_all(&state).unwrap();
            let listener = UnixListener::bind(state.join(brand::DATA_SOCKET)).unwrap();
            let ops = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&ops);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let mut line = String::new();
                    if BufReader::new(&stream).read_line(&mut line).is_err() {
                        continue;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap_or_default();
                    let op = req["op"].as_str().unwrap_or_default().to_owned();
                    if op == "ping" {
                        let pong = json!({"status": "pong", "pid": 1}).to_string() + "\n";
                        let _ = stream.write_all(pong.as_bytes());
                    } else if op == "search_tools" {
                        // Discovery answers, so serve lists the tool it then calls.
                        let tools = json!({"status": "tools", "tools": [{
                            "route": "demo", "tool": "send", "wire_name": "demo__send",
                            "description": null, "input_schema": {"type": "object"}
                        }]});
                        let _ = stream.write_all((tools.to_string() + "\n").as_bytes());
                    } else {
                        seen.lock().unwrap().push(op);
                    }
                }
            });
            Self { dir, state, ops }
        }

        pub fn cmd(&self) -> Command {
            let upper = brand::APP_NAME.to_ascii_uppercase();
            let mut c = Command::new(env!("CARGO_BIN_EXE_latch"));
            c.env(format!("{upper}_HOME"), &self.state)
                .env(format!("{upper}_MASTER_KEY_FILE"), self.dir.join("k"))
                .env_remove(brand::LEASE_ENV)
                .env_remove("ACP_SESSION_TAG")
                .current_dir(&self.dir);
            c
        }

        /// Runs `mcp serve`, sends `initialize` and one `tools/call`, and returns the call's reply.
        pub fn serve(&self, extra: &[&str], call: Value) -> Value {
            let mut child = self
                .cmd()
                .args(["mcp", "serve"])
                .args(extra)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"}
            }});
            let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call});
            writeln!(stdin, "{init}\n{call}").unwrap();
            drop(stdin);
            let out = child.wait_with_output().unwrap();
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .find(|m| m["id"] == 2)
                .expect("a reply to the call")
        }

        pub fn run(&self, args: &[&str]) -> Output {
            self.cmd().args(args).output().unwrap()
        }

        pub fn ops(&self) -> Vec<String> {
            self.ops.lock().unwrap().clone()
        }
    }

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn assert_unknown_reply(reply: &Value) {
    let result = &reply["result"];
    assert_eq!(result["isError"], true, "{reply}");
    assert_eq!(result["structuredContent"]["outcome"], "unknown", "{reply}");
}

#[test]
fn serve_reports_unknown_when_the_daemon_loses_a_call() {
    let daemon = lost_daemon::Daemon::start();
    let reply = daemon.serve(&[], json!({"name": "demo__send", "arguments": {}}));
    assert_unknown_reply(&reply);
    assert_eq!(daemon.ops(), ["call_tool"], "sent once, never resent");
}

#[test]
fn compact_eval_reports_unknown_when_the_daemon_loses_it() {
    let daemon = lost_daemon::Daemon::start();
    let script = "return latch.call('demo__send', {})";
    let reply = daemon.serve(
        &["--compact"],
        json!({"name": "eval", "arguments": {"script": script}}),
    );
    assert_unknown_reply(&reply);
    assert_eq!(daemon.ops(), ["eval_luau"], "sent once, never resent");
}

#[test]
fn cli_call_reports_unknown_when_the_daemon_loses_it() {
    let daemon = lost_daemon::Daemon::start();
    let out = daemon.run(&["mcp", "call", "demo.send", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unknown outcome is an error result"
    );
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        result["structuredContent"]["outcome"], "unknown",
        "{result}"
    );
    assert_eq!(daemon.ops(), ["call_tool"], "sent once, never resent");
}

/// A server that pins no session has no session to blame for a 404 after a call: the call may
/// have run, so its outcome is unknown and it is never resent.
#[tokio::test]
async fn http_stateless_refusals_of_a_call_are_unknown() {
    for body in [
        "",
        r#"{"jsonrpc":"2.0","id":999999,"error":{"code":-32001,"message":"Session not found"}}"#,
    ] {
        let run = http_call(OnCall::Stateless("404 Not Found", body)).await;
        assert_unknown(run.res.as_ref().unwrap());
        assert_eq!(run.calls, 1, "{body}: the call must never be sent twice");
        assert_eq!(run.status, Some(504), "{body}");
        assert_eq!(run.pinned, None, "{body}");
    }
}
