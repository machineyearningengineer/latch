#![allow(clippy::unwrap_used)]
//! Real-binary checks that agent sessions never share upstream state (PLAN L3): each
//! `latch mcp serve` session keeps its own stdio process and its own HTTP `Mcp-Session-Id`,
//! and lets go of them when it ends.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

const UNGATED: &str =
    "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 99 }\n";

/// Starts `latch mcp serve` under a shell (its agent host), recording its PID in `name`.
fn serve(env: &Env, name: &str) -> (Serve, std::path::PathBuf) {
    let pid = env.tmp.join(name);
    // Fd 3 keeps the agent's stdin for the background job, which `sh` would give /dev/null.
    let script = format!(
        r#"exec 3<&0; "$BIN" mcp serve <&3 3<&- & echo $! > "{}"; wait"#,
        pid.display()
    );
    (Serve::spawn_as(env, &script, ""), pid)
}

/// Stops the `latch mcp serve` this test started, by its PID, then its shell.
fn stop((mut serve, pid): (Serve, std::path::PathBuf)) {
    let pid = std::fs::read_to_string(pid).unwrap();
    let killed = std::process::Command::new("kill")
        .arg(pid.trim())
        .status()
        .unwrap();
    assert!(killed.success());
    let _ = serve.child.wait();
}

/// Closes the agent's stdin and waits for the `latch mcp serve` this test started to exit.
fn close((serve, pid): (Serve, std::path::PathBuf)) {
    let pid = std::fs::read_to_string(pid).unwrap();
    let Serve { stdin, .. } = serve;
    drop(stdin);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !exited(pid.trim().parse().unwrap()) {
        assert!(std::time::Instant::now() < deadline, "serve never exited");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Sends an ungated `tools/call` to `tool` and returns its reply.
fn call(serve: &mut Serve, id: u64, tool: &str) -> Value {
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": tool, "arguments": {"operation": "list"},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(serve.stdin, "{msg}").unwrap();
    loop {
        let reply = serve.rx.recv_timeout(Duration::from_secs(20)).unwrap();
        if reply["id"] == id {
            return reply;
        }
    }
}

/// The text of a reply's content block that starts with `prefix`.
fn block(reply: &Value, prefix: &str) -> String {
    let text = reply["result"]["content"]
        .as_array()
        .and_then(|blocks| {
            blocks
                .iter()
                .filter_map(|b| b["text"].as_str())
                .find(|t| t.starts_with(prefix))
        })
        .map(str::to_owned);
    assert!(text.is_some(), "no {prefix} block: {reply}");
    text.unwrap()
}

/// The PID of the mock stdio process that answered, and how many calls it had answered.
fn process(reply: &Value) -> (u32, u32) {
    let text = block(reply, "process ");
    let words: Vec<&str> = text.split_whitespace().collect();
    (words[1].parse().unwrap(), words[3].parse().unwrap())
}

/// True once `pid` has exited (gone, or a zombie waiting to be reaped).
fn exited(pid: u32) -> bool {
    let out = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let stat = String::from_utf8_lossy(&out.stdout);
    stat.trim().is_empty() || stat.trim().starts_with('Z')
}

fn two_sessions_never_share_a_stdio_process(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    // A process another caller has called is never handed to a session.
    let shared = daemon.then(|| {
        let out = env.run(&[
            "mcp",
            "call",
            "mock.write_thing",
            "--args",
            r#"{"operation":"list"}"#,
            "--json",
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let at = text.find("process ").unwrap();
        let pid: u32 = text[at + 8..]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        pid
    });
    let (mut one, mut two) = (serve(&env, "one.pid"), serve(&env, "two.pid"));
    let a = process(&call(&mut one.0, 1, "mock__write_thing"));
    if let Some(shared) = shared {
        assert_ne!(a.0, shared);
    }
    let b = process(&call(&mut two.0, 1, "mock__write_thing"));
    let a2 = process(&call(&mut one.0, 2, "mock__write_thing"));
    let b2 = process(&call(&mut two.0, 2, "mock__write_thing"));
    // Each session keeps one process of its own: its calls count up there, the other
    // session's never land in it.
    assert_ne!(a.0, b.0, "daemon={daemon}");
    assert_eq!((a.1, a2), (1, (a.0, 2)), "daemon={daemon}");
    assert_eq!((b.1, b2), (1, (b.0, 2)), "daemon={daemon}");
    // A session that ends lets go of its process; the other session keeps its own.
    stop(one);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !exited(a.0) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(exited(a.0), "daemon={daemon}");
    assert_eq!(
        process(&call(&mut two.0, 3, "mock__write_thing")),
        (b.0, 3),
        "daemon={daemon}"
    );
    stop(two);
}

#[test]
fn two_sessions_never_share_a_stdio_process_without_the_daemon() {
    two_sessions_never_share_a_stdio_process(false);
}

#[test]
fn two_sessions_never_share_a_stdio_process_through_the_daemon() {
    two_sessions_never_share_a_stdio_process(true);
}

/// An HTTP MCP server that starts a session on each `initialize`, slowly so that first calls
/// overlap, and answers a call with the session it came under.
fn spawn_http(initialized: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let initialized = Arc::clone(&initialized);
            std::thread::spawn(move || answer(stream, &initialized));
        }
    });
    port
}

fn answer(mut stream: std::net::TcpStream, initialized: &AtomicUsize) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let (mut len, mut session) = (0, String::new());
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let lower = line.trim().to_ascii_lowercase();
        if lower.is_empty() {
            break;
        }
        if let Some(v) = lower.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap();
        }
        if lower.starts_with("mcp-session-id:") {
            session = line.trim()["mcp-session-id:".len()..].trim().to_owned();
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
    let msg: Value = serde_json::from_slice(&body).unwrap();
    let Some(id) = msg.get("id").cloned() else {
        let _ = stream
            .write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        return;
    };
    let (result, extra) = match msg["method"].as_str() {
        Some("initialize") => {
            std::thread::sleep(Duration::from_millis(300));
            let n = initialized.fetch_add(1, Ordering::SeqCst) + 1;
            (
                json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "web", "version": "1"}}),
                format!("mcp-session-id: web-{n}\r\n"),
            )
        }
        Some("tools/list") => (
            json!({"tools": [{"name": "send", "inputSchema": {"type": "object",
                "properties": {"operation": {"type": "string"}}},
                "annotations": {"readOnlyHint": true}}]}),
            String::new(),
        ),
        Some("tools/call") => (
            json!({"content": [{"type": "text", "text": format!("session {session}")}]}),
            String::new(),
        ),
        _ => (json!({}), String::new()),
    };
    let body = json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn two_sessions_never_share_an_http_session(daemon: bool) {
    let env = Env::new();
    let initialized = Arc::new(AtomicUsize::new(0));
    let port = spawn_http(Arc::clone(&initialized));
    std::fs::create_dir_all(&env.state).unwrap();
    std::fs::write(
        env.state.join(brand::CONFIG_FILE),
        format!(
            "[routes.web]\nkind = \"http\"\nurl = \"http://127.0.0.1:{port}/mcp\"\n\
             ungated_operations.send = [\"list\"]\n"
        ),
    )
    .unwrap();
    assert!(env.run(&["up"]).status.success());
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let (mut one, mut two) = (serve(&env, "one.pid"), serve(&env, "two.pid"));
    // A client lists before it calls; the route's tools are known from then on.
    for serve in [&mut one.0, &mut two.0] {
        let mut listed = serve.modern("tools/list", json!({}));
        for _ in 0..50 {
            if listed.to_string().contains("send_web") {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            listed = serve.modern("tools/list", json!({}));
        }
        assert!(listed.to_string().contains("send_web"), "{listed}");
    }
    // Two first calls at once in one session start one upstream session between them: each
    // `initialize` takes long enough that separate ones would name different sessions.
    for id in [101, 102] {
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
            "name": "web__send", "arguments": {"operation": "list"},
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}}}});
        writeln!(one.0.stdin, "{msg}").unwrap();
    }
    let first = [
        one.0.rx.recv_timeout(Duration::from_secs(20)).unwrap(),
        one.0.rx.recv_timeout(Duration::from_secs(20)).unwrap(),
    ];
    let a = block(&first[0], "session ");
    assert_eq!(a, block(&first[1], "session "), "daemon={daemon}");
    let b = block(&call(&mut two.0, 101, "web__send"), "session ");
    assert_ne!(a, b, "daemon={daemon}");
    assert_eq!(block(&call(&mut one.0, 103, "web__send"), "session "), a);
    assert_eq!(block(&call(&mut two.0, 102, "web__send"), "session "), b);
    // The sessions' pins outlive no session: a session that ends clears its own, and leaves
    // the other's.
    let pinned = || -> Vec<String> {
        let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
        let mut rows = db
            .prepare("SELECT session_id FROM upstream_sessions WHERE client_key != 'default'")
            .unwrap();
        let mut ids: Vec<String> = rows
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        ids.sort();
        ids
    };
    {
        let mut both = vec![a.trim_start_matches("session ").to_owned()];
        both.push(b.trim_start_matches("session ").to_owned());
        both.sort();
        assert_eq!(pinned(), both);
    }
    // Through the daemon the pin goes however the session ended. Without it, as it exits.
    if daemon {
        stop(one);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while pinned().len() > 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(pinned(), [b.trim_start_matches("session ").to_owned()]);
        // Revoking the route clears every session's pin on it.
        assert!(env.run(&["revoke", "web"]).status.success());
        assert!(pinned().is_empty());
        stop(two);
    } else {
        close(one);
        assert_eq!(pinned(), [b.trim_start_matches("session ").to_owned()]);
        close(two);
        assert!(pinned().is_empty());
    }
}

#[test]
fn two_sessions_never_share_an_http_session_without_the_daemon() {
    two_sessions_never_share_an_http_session(false);
}

#[test]
fn two_sessions_never_share_an_http_session_through_the_daemon() {
    two_sessions_never_share_an_http_session(true);
}

fn uuid(id: [u8; 16]) -> String {
    uuid::Uuid::from_bytes(id).to_string()
}

fn approve(env: &Env, gate: [u8; 16]) {
    let out = env.run(&["approve", &uuid(gate), "--yes"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A gated task a session starts runs, once approved, on the session's own process.
#[test]
fn a_sessions_gated_task_runs_on_its_process() {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    let (mut one, mut two) = (serve(&env, "one.pid"), serve(&env, "two.pid"));
    let mine = process(&call(&mut one.0, 1, "mock__write_thing"));
    let theirs = process(&call(&mut two.0, 1, "mock__write_thing"));
    assert_ne!(mine.0, theirs.0);
    // `modern` declares tasks, so the gated call becomes a task that waits for approval.
    let started = one.0.modern(
        "tools/call",
        json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
    );
    assert_eq!(started["result"]["resultType"], "task", "{started}");
    let task = started["result"]["taskId"].as_str().unwrap().to_owned();
    approve(&env, env.wait_pending(1)[0].id);
    let done = one.0.settled(&task);
    assert_eq!(
        process(&json!({"result": done["result"]})),
        (mine.0, 2),
        "{done}"
    );
    stop(one);
    stop(two);
}

/// A call still waiting for approval when its session hangs up runs once approved, and the
/// process it ran on goes with it: nothing is left behind under the ended session.
#[test]
fn a_call_approved_after_its_session_ended_leaves_no_process() {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    let mut one = serve(&env, "one.pid");
    let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}});
    let gated = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": {"x": 1}, "_meta": meta}});
    writeln!(one.0.stdin, "{gated}").unwrap();
    let gate = env.wait_pending(1)[0].id;
    // A second call finishes after the hang-up: its reply cannot be written, which ends the
    // connection's writer while the gated call still waits.
    let slow = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": {"operation": "list", "input": {"sleep": 1.0}},
        "_meta": meta}});
    writeln!(one.0.stdin, "{slow}").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    stop(one);
    std::thread::sleep(Duration::from_millis(1500));
    approve(&env, gate);
    let pids = env.upstream_calls().with_extension("pids");
    let ran_both = || std::fs::read_to_string(&pids).is_ok_and(|t| t.lines().count() == 2);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !ran_both() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let text = std::fs::read_to_string(&pids).unwrap();
    let pid: u32 = text.lines().last().unwrap().parse().unwrap();
    while !exited(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(exited(pid));
}
