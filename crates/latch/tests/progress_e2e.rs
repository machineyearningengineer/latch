#![allow(clippy::unwrap_used)]
//! Real-binary checks of progress (PLAN L3): an agent that asks for progress on a call
//! (`_meta.progressToken`) hears that the call waits for approval, naming its gate, and the
//! upstream's own progress, with and without the daemon. One that does not ask hears nothing.

use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

const UNGATED: &str =
    "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 99 }\n";

fn call(serve: &mut Serve, id: u64, arguments: &Value, token: Option<Value>) {
    let mut meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}});
    if let Some(token) = token {
        meta["progressToken"] = token;
    }
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": arguments, "_meta": meta}});
    writeln!(serve.stdin, "{msg}").unwrap();
}

/// The progress notes that arrive before the reply to `id`, and the reply.
fn until_reply(serve: &Serve, id: u64, wait: Duration) -> (Vec<Value>, Value) {
    let end = Instant::now() + wait;
    let mut notes = Vec::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let msg = serve.rx.recv_timeout(left).unwrap();
        if msg["id"] == id {
            return (notes, msg);
        }
        if msg["method"] == "notifications/progress" {
            notes.push(msg["params"].clone());
        }
    }
}

fn increasing(notes: &[Value]) -> bool {
    notes
        .windows(2)
        .all(|w| w[1]["progress"].as_f64() > w[0]["progress"].as_f64())
}

fn deny(env: &Env, gate: &str) {
    let out = env.run(&["gate", gate, "--deny", "--yes"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn setup(daemon: bool, extra: &str) -> Env {
    let env = Env::new();
    env.write_gated_tool(extra);
    let up = env.run(&["up"]);
    assert!(up.status.success());
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    env
}

/// A call waiting for approval tells its agent so, naming the gate, until it is decided.
fn a_waiting_call_reports_its_gate(daemon: bool) {
    let env = setup(daemon, "");
    let mut serve = Serve::spawn(&env, "");
    call(&mut serve, 1, &json!({"x": 1}), Some(json!("t-1")));
    let gate = env.wait_pending(1).remove(0);
    let gate = uuid::Uuid::from_bytes(gate.id).to_string();
    let note = serve.rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let first = Instant::now();
    assert_eq!(
        note["method"], "notifications/progress",
        "daemon={daemon}: {note}"
    );
    assert_eq!(
        note["params"]["progressToken"], "t-1",
        "daemon={daemon}: {note}"
    );
    let message = note["params"]["message"].as_str().unwrap();
    assert!(message.contains(&gate), "daemon={daemon}: {message}");
    // Still waiting ten seconds on: it says so again, about the same gate.
    let again = serve.rx.recv_timeout(Duration::from_secs(15)).unwrap();
    assert!(
        first.elapsed() >= Duration::from_secs(8),
        "repeated at once"
    );
    assert_eq!(
        again["method"], "notifications/progress",
        "daemon={daemon}: {again}"
    );
    assert_eq!(again["params"]["progressToken"], "t-1");
    assert_eq!(again["params"]["message"], note["params"]["message"]);
    assert!(again["params"]["progress"].as_f64() > note["params"]["progress"].as_f64());
    // Denied, which needs no person at the keyboard without the daemon; the wait ends.
    deny(&env, &gate);
    let (late, reply) = until_reply(&serve, 1, Duration::from_secs(20));
    // The next note was ten seconds off: none comes once the gate is decided.
    assert!(late.is_empty(), "daemon={daemon}: {late:?}");
    assert!(
        reply["error"].is_object() || reply["result"]["isError"] == true,
        "daemon={daemon}: {reply}"
    );

    // A call that did not ask hears nothing while it waits.
    call(&mut serve, 2, &json!({"x": 2}), None);
    let gate = env.wait_pending(1).remove(0);
    std::thread::sleep(Duration::from_secs(1));
    let gate = uuid::Uuid::from_bytes(gate.id).to_string();
    deny(&env, &gate);
    let (notes, _) = until_reply(&serve, 2, Duration::from_secs(20));
    assert!(notes.is_empty(), "daemon={daemon}: {notes:?}");
    serve.close();
}

#[test]
fn a_waiting_call_reports_its_gate_without_the_daemon() {
    a_waiting_call_reports_its_gate(false);
}

#[test]
fn a_waiting_call_reports_its_gate_through_the_daemon() {
    a_waiting_call_reports_its_gate(true);
}

/// The upstream's progress reaches the agent under the agent's own token, its message kept and
/// its numbers only ever increasing.
fn upstream_progress_reaches_the_agent(daemon: bool) {
    let env = setup(daemon, UNGATED);
    let mut serve = Serve::spawn(&env, "");
    let args = json!({"operation": "list", "input": {"progress": 2}});
    call(&mut serve, 1, &args, Some(json!(77)));
    let (notes, reply) = until_reply(&serve, 1, Duration::from_secs(20));
    assert!(
        reply["result"]["content"].is_array(),
        "daemon={daemon}: {reply}"
    );
    assert_eq!(notes.len(), 4, "daemon={daemon}: {notes:?}");
    assert!(notes.iter().all(|n| n["progressToken"] == 77), "{notes:?}");
    assert!(increasing(&notes), "daemon={daemon}: {notes:?}");
    assert_eq!(notes[0]["message"], "step 0", "{notes:?}");
    assert_eq!(notes[3]["message"], "step 3", "{notes:?}");
    assert!(
        notes
            .iter()
            .all(|n| n["total"].as_f64() >= n["progress"].as_f64())
    );

    // Without a token, none.
    call(&mut serve, 2, &args, None);
    let (notes, _) = until_reply(&serve, 2, Duration::from_secs(20));
    assert!(notes.is_empty(), "daemon={daemon}: {notes:?}");
    serve.close();
}

#[test]
fn upstream_progress_reaches_the_agent_without_the_daemon() {
    upstream_progress_reaches_the_agent(false);
}

#[test]
fn upstream_progress_reaches_the_agent_through_the_daemon() {
    upstream_progress_reaches_the_agent(true);
}

/// Calls a compact `eval` script makes report to the request running it, each counted on from
/// the last: two calls reporting 0 to 3 reach the agent as eight increasing notes. Calls to a
/// route started for each call, under the same wire id each time, too.
/// The steps are short: both calls share the script's five seconds, on a slow machine too.
fn a_scripts_calls_report_to_its_request(daemon: bool) {
    for lifecycle in ["keep-alive", "on-demand"] {
        a_scripts_calls_report(daemon, lifecycle);
    }
}

fn a_scripts_calls_report(daemon: bool, lifecycle: &str) {
    let env = setup(daemon, &format!("{UNGATED}lifecycle = \"{lifecycle}\"\n"));
    let mut serve = Serve::spawn_as(&env, r#""$BIN" mcp serve --compact"#, "");
    let one = r#"latch.call("mock__write_thing", {operation = "list", input = {progress = 2, pause = 0.02}})"#;
    let script = format!("{one}\nreturn {one}");
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "eval", "arguments": {"script": script},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}, "progressToken": "s-1"}}});
    writeln!(serve.stdin, "{msg}").unwrap();
    let (notes, reply) = until_reply(&serve, 1, Duration::from_secs(30));
    assert!(reply["result"].is_object(), "daemon={daemon}: {reply}");
    assert_ne!(
        reply["result"]["isError"], true,
        "daemon={daemon} {lifecycle}: {reply}"
    );
    assert_eq!(notes.len(), 8, "daemon={daemon} {lifecycle}: {notes:?}");
    assert!(
        notes.iter().all(|n| n["progressToken"] == "s-1"),
        "{notes:?}"
    );
    assert!(increasing(&notes), "daemon={daemon}: {notes:?}");
    serve.close();
}

#[test]
fn a_scripts_calls_report_to_its_request_without_the_daemon() {
    a_scripts_calls_report_to_its_request(false);
}

#[test]
fn a_scripts_calls_report_to_its_request_through_the_daemon() {
    a_scripts_calls_report_to_its_request(true);
}
