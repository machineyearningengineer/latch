#![allow(clippy::unwrap_used)]
//! Real-binary checks of cancellation (PLAN L3): an agent's `notifications/cancelled` stops the
//! call it names. One still waiting at its gate is withdrawn and never runs; one already sent
//! is cancelled upstream too, its outcome recorded as unknown, and the session goes on.

use std::io::Write;
use std::time::{Duration, Instant};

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

fn stop((mut serve, pid): (Serve, std::path::PathBuf)) {
    let pid = std::fs::read_to_string(pid).unwrap();
    let killed = std::process::Command::new("kill")
        .arg(pid.trim())
        .status()
        .unwrap();
    assert!(killed.success());
    let _ = serve.child.wait();
}

fn send(serve: &mut Serve, id: u64, arguments: &Value) {
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": arguments,
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(serve.stdin, "{msg}").unwrap();
}

fn cancel(serve: &mut Serve, id: u64) {
    let msg = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": id, "reason": "the agent moved on"}});
    writeln!(serve.stdin, "{msg}").unwrap();
}

/// The replies that arrive within `wait`.
fn replies(serve: &Serve, wait: Duration) -> Vec<Value> {
    let end = Instant::now() + wait;
    let mut got = Vec::new();
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match serve.rx.recv_timeout(left) {
            Ok(reply) => got.push(reply),
            Err(_) => break,
        }
    }
    got
}

/// The replies up to `count`, however slow the machine: it gives up only once none has arrived
/// for ten seconds, as when one is lost.
fn replies_until(serve: &Serve, count: usize) -> Vec<Value> {
    let mut got = Vec::new();
    while got.len() < count {
        match serve.rx.recv_timeout(Duration::from_secs(10)) {
            Ok(reply) => got.push(reply),
            Err(_) => break,
        }
    }
    got
}

fn lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn wait_for(mut what: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while !what() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    what()
}

/// A call cancelled while it waits at its gate: the gate is withdrawn, nothing runs, and the
/// agent gets no reply.
fn a_call_cancelled_at_its_gate_never_runs(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool("");
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut one = serve(&env, "one.pid");
    send(&mut one.0, 1, &json!({"x": 1}));
    let gate = env.wait_pending(1).remove(0);
    cancel(&mut one.0, 1);
    let open = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        latch::store::Store::open(&env.state.join("state.db"))
            .unwrap()
            .list_pending_gates(i64::try_from(now).unwrap(), 50)
            .unwrap()
    };
    assert!(wait_for(|| open().is_empty()), "daemon={daemon}");
    // Approving the withdrawn gate runs nothing.
    let _ = env.run(&[
        "approve",
        &uuid::Uuid::from_bytes(gate.id).to_string(),
        "--yes",
    ]);
    let got = replies(&one.0, Duration::from_secs(2));
    assert!(got.iter().all(|r| r["id"] != 1), "daemon={daemon}: {got:?}");
    assert_eq!(env.upstream_count(), 0, "daemon={daemon}");
    stop(one);
}

#[test]
fn a_call_cancelled_at_its_gate_never_runs_without_the_daemon() {
    a_call_cancelled_at_its_gate_never_runs(false);
}

#[test]
fn a_call_cancelled_at_its_gate_never_runs_through_the_daemon() {
    a_call_cancelled_at_its_gate_never_runs(true);
}

/// A call cancelled after it reached the upstream: the upstream is told, by the id it got;
/// the agent gets no reply; the outcome is audited as unknown; and the session's next call
/// runs on the same process.
fn a_sent_call_is_cancelled_upstream(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut one = serve(&env, "one.pid");
    let received = env.upstream_calls().with_extension("received");
    let cancelled = env.upstream_calls().with_extension("cancelled");
    send(
        &mut one.0,
        1,
        &json!({"operation": "list", "input": {"sleep": 2}}),
    );
    assert!(wait_for(|| lines(&received).len() == 1), "daemon={daemon}");
    cancel(&mut one.0, 1);
    assert!(wait_for(|| lines(&cancelled).len() == 1), "daemon={daemon}");
    assert_eq!(lines(&cancelled), lines(&received), "daemon={daemon}");
    let got = replies(&one.0, Duration::from_secs(1));
    assert!(got.iter().all(|r| r["id"] != 1), "daemon={daemon}: {got:?}");
    // The session goes on, on the same process.
    send(&mut one.0, 2, &json!({"operation": "list"}));
    let next = replies(&one.0, Duration::from_secs(10));
    let next = next.iter().find(|r| r["id"] == 2).unwrap();
    assert!(
        next.to_string().contains("call 2"),
        "daemon={daemon}: {next}"
    );
    let store = latch::store::Store::open(&env.state.join("state.db")).unwrap();
    let statuses: Vec<i64> = store
        .list_recent_events(10)
        .unwrap()
        .iter()
        .map(|e| e.status)
        .collect();
    assert!(statuses.contains(&504), "daemon={daemon}: {statuses:?}");
    stop(one);
}

#[test]
fn a_sent_call_is_cancelled_upstream_without_the_daemon() {
    a_sent_call_is_cancelled_upstream(false);
}

#[test]
fn a_sent_call_is_cancelled_upstream_through_the_daemon() {
    a_sent_call_is_cancelled_upstream(true);
}

/// A call queued behind one that is then cancelled never holds back the cancel: the upstream
/// reads it before the queued call.
fn a_queued_call_never_holds_back_a_cancel(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut one = serve(&env, "one.pid");
    let received = env.upstream_calls().with_extension("received");
    let cancelled = env.upstream_calls().with_extension("cancelled");
    send(
        &mut one.0,
        1,
        &json!({"operation": "list", "input": {"sleep": 2}}),
    );
    assert!(wait_for(|| lines(&received).len() == 1), "daemon={daemon}");
    send(&mut one.0, 2, &json!({"operation": "list"}));
    std::thread::sleep(Duration::from_millis(300));
    cancel(&mut one.0, 1);
    let next = one.0.rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(next["id"], 2, "daemon={daemon}: {next}");
    // Read as the queued call's reply came: the upstream had the cancel first.
    assert_eq!(lines(&cancelled).len(), 1, "daemon={daemon}");
    stop(one);
}

#[test]
fn a_queued_call_never_holds_back_a_cancel_without_the_daemon() {
    a_queued_call_never_holds_back_a_cancel(false);
}

#[test]
fn a_queued_call_never_holds_back_a_cancel_through_the_daemon() {
    a_queued_call_never_holds_back_a_cancel(true);
}

/// A session full of requests still reads a cancel: the running call is cancelled upstream
/// while the others wait behind it.
#[test]
fn a_full_session_still_reads_a_cancel() {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    let mut one = serve(&env, "one.pid");
    let received = env.upstream_calls().with_extension("received");
    let cancelled = env.upstream_calls().with_extension("cancelled");
    send(
        &mut one.0,
        1,
        &json!({"operation": "list", "input": {"sleep": 4}}),
    );
    assert!(wait_for(|| lines(&received).len() == 1));
    // 64 requests in flight, the most a session runs: the rest wait for the first's process.
    for id in 2..=64 {
        send(&mut one.0, id, &json!({"operation": "list"}));
    }
    std::thread::sleep(Duration::from_millis(500));
    cancel(&mut one.0, 1);
    // A session that read the cancel only once a request finished would read it too late.
    assert!(
        wait_for(|| lines(&cancelled).len() == 1),
        "the cancel waited for room"
    );
    let mut got = replies_until(&one.0, 63);
    // Any reply past those is one too many.
    got.extend(replies(&one.0, Duration::from_secs(1)));
    let mut ids: Vec<_> = got.iter().filter_map(|r| r["id"].as_u64()).collect();
    ids.sort_unstable();
    assert_eq!(ids, (2..=64).collect::<Vec<_>>());
    stop(one);
}

/// An HTTP MCP server that answers a `tools/call` after three seconds, recording the id of each
/// call and each cancel it receives.
/// A server whose calls take three seconds; `stateless`, it pins no upstream session.
fn spawn_http(seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>, stateless: bool) -> u16 {
    use std::io::{BufRead, BufReader, Read};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let seen = std::sync::Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut len = 0;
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
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let msg: Value = serde_json::from_slice(&body).unwrap();
                let result = match msg["method"].as_str() {
                    Some("notifications/cancelled") => {
                        let id = &msg["params"]["requestId"];
                        seen.lock().unwrap().push(format!("cancelled {id}"));
                        None
                    }
                    Some("initialize") => Some(json!({"protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}}, "serverInfo": {"name": "web", "version": "1"}})),
                    Some("tools/list") => Some(json!({"tools": [{"name": "send",
                        "inputSchema": {"type": "object", "properties": {"operation": {"type": "string"}}},
                        "annotations": {"readOnlyHint": true}}]})),
                    Some("tools/call") => {
                        seen.lock().unwrap().push(format!("called {}", msg["id"]));
                        std::thread::sleep(Duration::from_secs(3));
                        Some(json!({"content": [{"type": "text", "text": "sent"}]}))
                    }
                    _ => None,
                };
                let body = match (result, msg.get("id")) {
                    (Some(result), Some(id)) => {
                        json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
                    }
                    _ => String::new(),
                };
                let status = if body.is_empty() {
                    "202 Accepted"
                } else {
                    "200 OK"
                };
                // The call runs in an upstream session, which a route revoke ends.
                let session = if msg["method"] == "initialize" && !stateless {
                    "mcp-session-id: s-1\r\n"
                } else {
                    ""
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{session}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

/// Over HTTP too, a call cancelled after it was sent is cancelled at the server, by the id
/// the server got.
#[test]
fn a_sent_http_call_is_cancelled_upstream() {
    a_sent_http_call_is_cancelled(None, false, false, true);
}

/// A cancel the agent sends just before it leaves still reaches the server: the session's end
/// keeps the upstream session the cancel goes out in until it has.
#[test]
fn a_cancel_sent_as_the_agent_leaves_still_reaches_the_server() {
    a_sent_http_call_is_cancelled(None, false, true, true);
}

/// Without the daemon too: `mcp serve` sends it before it exits.
#[test]
fn a_cancel_sent_as_the_agent_leaves_still_reaches_the_server_without_the_daemon() {
    a_sent_http_call_is_cancelled(None, false, true, false);
}

/// A call whose agent session was revoked after the call was sent sends nothing more: its
/// cancel never reaches the server.
#[test]
fn a_revoked_sessions_cancel_is_never_sent() {
    a_sent_http_call_is_cancelled(Some(Revoke::Sessions), false, false, true);
}

/// A call whose route was revoked after the call was sent sends nothing more either.
#[test]
fn a_revoked_routes_cancel_is_never_sent() {
    a_sent_http_call_is_cancelled(Some(Revoke::Route), false, false, true);
}

/// Even on a route that keeps no credential and pins no upstream session.
#[test]
fn a_revoked_stateless_routes_cancel_is_never_sent() {
    a_sent_http_call_is_cancelled(Some(Revoke::Route), true, false, true);
}

#[derive(Clone, Copy)]
enum Revoke {
    Sessions,
    Route,
}

/// Revokes every root lease: the agent sessions' own.
fn revoke_sessions(env: &Env) {
    let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
    let mut roots = db
        .prepare("SELECT id FROM leases WHERE parent_id IS NULL AND revoked_at_ms IS NULL")
        .unwrap();
    let roots: Vec<Vec<u8>> = roots
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(!roots.is_empty());
    for root in roots {
        let id = uuid::Uuid::from_slice(&root).unwrap().to_string();
        assert!(env.run(&["revoke", &id]).status.success());
    }
}

fn a_sent_http_call_is_cancelled(
    revoked: Option<Revoke>,
    stateless: bool,
    leave: bool,
    daemon: bool,
) {
    let env = Env::new();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let port = spawn_http(std::sync::Arc::clone(&seen), stateless);
    std::fs::create_dir_all(&env.state).unwrap();
    std::fs::write(
        env.state.join(latch_kernel::brand::CONFIG_FILE),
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
    let mut one = serve(&env, "one.pid");
    assert!(wait_for(|| {
        one.0
            .modern("tools/list", json!({}))
            .to_string()
            .contains("send_web")
    }));
    let msg = json!({"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {
        "name": "web__send", "arguments": {"operation": "list"},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(one.0.stdin, "{msg}").unwrap();
    let called = || seen.lock().unwrap().iter().any(|s| s.starts_with("called"));
    assert!(wait_for(called));
    if let Some(revoke) = revoked {
        match revoke {
            Revoke::Sessions => revoke_sessions(&env),
            Revoke::Route => assert!(env.run(&["revoke", "web"]).status.success()),
        }
        cancel(&mut one.0, 101);
        std::thread::sleep(Duration::from_secs(4));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen.len(),
            1,
            "a call reached the server after a revoke: {seen:?}"
        );
        stop(one);
        return;
    }
    cancel(&mut one.0, 101);
    if leave {
        let (
            Serve {
                mut child, stdin, ..
            },
            _,
        ) = one;
        drop(stdin);
        assert!(
            wait_for(|| seen.lock().unwrap().len() == 2),
            "{:?}",
            seen.lock().unwrap()
        );
        let _ = child.wait();
        return;
    }
    assert!(wait_for(|| seen.lock().unwrap().len() == 2));
    let seen = seen.lock().unwrap().clone();
    let id = seen[0].trim_start_matches("called ");
    assert_eq!(seen[1], format!("cancelled {id}"));
    let got = replies(&one.0, Duration::from_secs(4));
    assert!(got.iter().all(|r| r["id"] != 101), "{got:?}");
    stop(one);
}
