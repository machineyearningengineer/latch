#![allow(clippy::unwrap_used)]
//! Real-binary checks that calls time out on silence, never on a fixed deadline (PLAN L3): a
//! call that keeps reporting progress runs as long as it needs, through the daemon too, and
//! one that goes quiet past its route's `silence_secs` has an unknown outcome and is never
//! sent again.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

/// A route whose calls need no approval and may be silent for `silence` seconds. A busy runner
/// can stall a server for seconds, so a call that must live gets far more than the half second
/// between its reports.
fn quiet_route(silence: u32) -> String {
    format!(
        "silence_secs = {silence}\n\
         ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = {{ per_day = 99 }}\n"
    )
}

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

/// Sends an ungated `tools/call` to `tool` with `input` and returns its reply.
fn call(serve: &mut Serve, id: u64, tool: &str, input: &Value) -> Value {
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": tool, "arguments": {"operation": "list", "input": input},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(serve.stdin, "{msg}").unwrap();
    loop {
        let reply = serve.rx.recv_timeout(Duration::from_secs(60)).unwrap();
        if reply["id"] == id {
            return reply;
        }
    }
}

fn assert_unknown(reply: &Value) {
    assert_eq!(
        reply["result"]["structuredContent"]["outcome"], "unknown",
        "{reply}"
    );
}

/// Longer than the route's eight seconds of silence and the session's twelve: the upstream
/// reports progress each half second, and the daemon says it is still working.
fn progress_keeps_a_long_call_alive(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(&quiet_route(8));
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut one = serve(&env, "one.pid");
    let started = Instant::now();
    let reply = call(&mut one.0, 1, "mock__write_thing", &json!({"progress": 14}));
    assert!(started.elapsed() >= Duration::from_secs(13));
    assert_ne!(reply["result"]["isError"], true, "{reply}");
    assert!(reply["result"]["content"].is_array(), "{reply}");
    assert_eq!(env.upstream_count(), 1);
    stop(one);
}

#[test]
fn progress_keeps_a_long_call_alive_without_the_daemon() {
    progress_keeps_a_long_call_alive(false);
}

#[test]
fn progress_keeps_a_long_call_alive_through_the_daemon() {
    progress_keeps_a_long_call_alive(true);
}

/// A person may take longer to approve than the route's eight seconds of silence and the
/// session's twelve: the call waits, then runs once. Through the daemon only, as approving
/// without it needs a person at the keyboard.
#[test]
fn a_long_approval_never_times_out_the_call() {
    let env = Env::new();
    env.write_gated_tool("silence_secs = 8\n");
    let mut one = serve(&env, "one.pid");
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": {"x": 1},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(one.0.stdin, "{msg}").unwrap();
    let gate = env.wait_pending(1).remove(0);
    let early = one.0.rx.recv_timeout(Duration::from_secs(15));
    assert!(early.is_err(), "answered before the approval: {early:?}");
    assert_eq!(env.upstream_count(), 0);

    let gate = uuid::Uuid::from_bytes(gate.id).to_string();
    let approve = env.run(&["approve", &gate, "--yes"]);
    assert!(approve.status.success(), "{approve:?}");
    let reply = one.0.rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(reply["id"], 1, "{reply}");
    assert_ne!(reply["result"]["isError"], true, "{reply}");
    assert!(reply["result"]["content"].is_array(), "{reply}");
    assert_eq!(env.upstream_count(), 1);
    stop(one);
}

/// A stdio upstream that says nothing for longer than the route allows: the outcome is
/// unknown as soon as the window passes, and the call is not sent again.
fn a_silent_stdio_call_is_unknown(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(&quiet_route(4));
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut one = serve(&env, "one.pid");
    let received = || {
        std::fs::read_to_string(env.upstream_calls().with_extension("received"))
            .map_or(0, |t| t.lines().count())
    };
    let started = Instant::now();
    let reply = call(&mut one.0, 1, "mock__write_thing", &json!({"sleep": 12}));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_unknown(&reply);
    // Output that is not progress on the call does not count as being heard from: noise,
    // blank lines and other notifications for twelve seconds still end it after four.
    let started = Instant::now();
    let reply = call(&mut one.0, 2, "mock__write_thing", &json!({"noise": 12}));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_unknown(&reply);
    // Each silent process was stopped, so its call never finished, and nothing sent either
    // call again.
    std::thread::sleep(Duration::from_secs(9));
    assert_eq!(received(), 2);
    assert_eq!(env.upstream_count(), 0);
    stop(one);
}

#[test]
fn a_silent_stdio_call_is_unknown_without_the_daemon() {
    a_silent_stdio_call_is_unknown(false);
}

#[test]
fn a_silent_stdio_call_is_unknown_through_the_daemon() {
    a_silent_stdio_call_is_unknown(true);
}

/// An HTTP MCP server whose `tools/call` either streams progress for six seconds before its
/// answer (`stream`), or answers nothing for twelve (`silent`).
fn spawn_http() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            std::thread::spawn(move || answer(stream));
        }
    });
    port
}

fn answer(mut stream: std::net::TcpStream) {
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
    let Some(id) = msg.get("id").cloned() else {
        let _ = stream
            .write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        return;
    };
    let reply = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
    let json_reply = |stream: &mut std::net::TcpStream, body: String| {
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
    };
    match msg["method"].as_str() {
        Some("initialize") => json_reply(
            &mut stream,
            reply(
                json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                "serverInfo": {"name": "web", "version": "1"}}),
            ),
        ),
        Some("tools/list") => json_reply(
            &mut stream,
            reply(
                json!({"tools": [{"name": "send", "inputSchema": {"type": "object",
                "properties": {"operation": {"type": "string"}, "input": {"type": "object"}}},
                "annotations": {"readOnlyHint": true}}]}),
            ),
        ),
        Some("tools/call") if msg["params"]["arguments"]["input"]["silent"] == "headers" => {
            std::thread::sleep(Duration::from_secs(12));
            json_reply(&mut stream, reply(json!({"content": []})));
        }
        Some("tools/call") if msg["params"]["arguments"]["input"]["silent"] == "body" => {
            // Headers, then keep-alives that report nothing, then nothing.
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n",
            );
            for _ in 0..24 {
                let _ = stream.write_all(b": ping\n\n");
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        Some("tools/call") => {
            let token = msg["params"]["_meta"]["progressToken"].clone();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n",
            );
            for step in 0..12 {
                if !token.is_null() {
                    let note = json!({"jsonrpc": "2.0", "method": "notifications/progress",
                        "params": {"progressToken": token, "progress": step}});
                    let _ = write!(stream, "event: message\ndata: {note}\n\n");
                    let _ = stream.flush();
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let done = reply(json!({"content": [{"type": "text", "text": "streamed"}]}));
            let _ = write!(stream, "event: message\ndata: {done}\n\n");
            // The answer is in: whatever follows it must not hold the call.
            for _ in 0..12 {
                let _ = stream.write_all(b": ping\n\n");
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        _ => json_reply(&mut stream, reply(json!({}))),
    }
}

/// Over HTTP, a streamed answer that keeps reporting progress outlasts the route's silence; a
/// server that says nothing past it gives an unknown outcome.
#[test]
fn http_calls_time_out_on_silence_not_length() {
    let env = Env::new();
    let port = spawn_http();
    std::fs::create_dir_all(&env.state).unwrap();
    std::fs::write(
        env.state.join(brand::CONFIG_FILE),
        format!(
            "[routes.web]\nkind = \"http\"\nurl = \"http://127.0.0.1:{port}/mcp\"\n\
             silence_secs = 4\nungated_operations.send = [\"list\"]\n"
        ),
    )
    .unwrap();
    assert!(env.run(&["up"]).status.success());
    let mut one = serve(&env, "one.pid");
    let listed = (0..50).any(|_| {
        let listed = one.0.modern("tools/list", json!({}));
        let found = listed.to_string().contains("send_web");
        if !found {
            std::thread::sleep(Duration::from_millis(100));
        }
        found
    });
    assert!(listed);
    let started = Instant::now();
    let streamed = call(&mut one.0, 101, "web__send", &json!({}));
    assert_eq!(
        streamed["result"]["content"][0]["text"], "streamed",
        "{streamed}"
    );
    assert!(started.elapsed() < Duration::from_secs(11));
    // An agent that asks hears the streamed progress, under its own token.
    let msg = json!({"jsonrpc": "2.0", "id": 104, "method": "tools/call", "params": {
        "name": "web__send", "arguments": {"operation": "list", "input": {}},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}, "progressToken": "web-1"}}});
    writeln!(one.0.stdin, "{msg}").unwrap();
    let mut notes = Vec::new();
    loop {
        let got = one.0.rx.recv_timeout(Duration::from_secs(20)).unwrap();
        if got["id"] == 104 {
            assert_eq!(got["result"]["content"][0]["text"], "streamed", "{got}");
            break;
        }
        if got["method"] == "notifications/progress" {
            notes.push(got["params"].clone());
        }
    }
    assert_eq!(notes.len(), 12, "{notes:?}");
    assert!(
        notes.iter().all(|n| n["progressToken"] == "web-1"),
        "{notes:?}"
    );
    for (id, silent) in [(102, "headers"), (103, "body")] {
        let started = Instant::now();
        let reply = call(&mut one.0, id, "web__send", &json!({"silent": silent}));
        assert!(started.elapsed() < Duration::from_secs(10), "{silent}");
        assert_unknown(&reply);
    }
    stop(one);
}

/// `latch mcp call` waits past the daemon's silence limit for a call that keeps working, and
/// hears that it does; a client that does not ask, as an older one, gets the reply alone.
#[test]
fn a_one_off_call_hears_that_the_daemon_is_working() {
    let env = Env::new();
    env.write_gated_tool(&quiet_route(8));
    let send = |beats: &str| {
        let sock = env.state.join("data.sock");
        let mut stream = std::os::unix::net::UnixStream::connect(sock).unwrap();
        let call = format!(
            r#"{{"op":"call_tool","route":"mock","tool":"write_thing",{beats}"arguments":{{"operation":"list","input":{{"progress":5}}}}}}"#
        );
        writeln!(stream, "{call}").unwrap();
        let lines = BufReader::new(stream).lines().map(Result::unwrap);
        lines.collect::<Vec<_>>()
    };
    let older = send("");
    assert_eq!(older.len(), 1, "{older:?}");
    assert!(older[0].contains("call_result"), "{older:?}");
    let heard = send(r#""beats":true,"#);
    // One each two seconds of a call that takes five, or more on a busy machine.
    let (reply, beats) = heard.split_last().unwrap();
    assert!(reply.contains("call_result"), "{heard:?}");
    assert!(beats.len() >= 2, "{heard:?}");
    assert!(beats.iter().all(|l| l == r#"{"working":1}"#), "{heard:?}");

    let args = r#"{"operation":"list","input":{"progress":14}}"#;
    let out = env.run(&["mcp", "call", "mock.write_thing", "--args", args, "--json"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(!text.contains("unknown"), "{text}");
}
