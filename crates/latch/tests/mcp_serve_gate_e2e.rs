#![allow(clippy::unwrap_used)]
//! Real-binary checks that `latch mcp serve` negotiates only the protocol versions it implements,
//! that a gated call waits for the operator whatever the client sends, and that a `2026-07-28`
//! task outlives a daemon restart and runs the upstream call once.

use std::time::{Duration, Instant};

use latch::store::m2::GateStatus;
use latch_kernel::brand;

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

#[test]
fn mcp_serve_negotiates_legacy_versions_and_ignores_client_input_responses() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let env = Env::new();
    env.up_with_gated_tool();
    // The agent host is its own process, apart from the test that later approves as operator.
    let mut serve = env
        .sh(r#""$BIN" mcp serve; true"#)
        .current_dir(&env.tmp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = serve.stdin.take().unwrap();
    let stdout = serve.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<serde_json::Value>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(v) = serde_json::from_str(&line) {
                let _ = tx.send(v);
            }
        }
    });
    let mut send = |v: serde_json::Value| writeln!(stdin, "{v}").unwrap();
    let recv = || rx.recv_timeout(Duration::from_secs(20)).unwrap();

    send(
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
    );
    let init = recv();
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25", "{init}");
    let caps = init["result"]["capabilities"].to_string();
    assert!(
        !caps.contains("tasks") && !caps.contains("elicitation"),
        "{caps}"
    );
    send(
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}}}),
    );
    assert_eq!(recv()["result"]["protocolVersion"], "2025-06-18");

    for (id, method) in [(3, "tasks/list"), (4, "tasks/get"), (5, "tasks/update")] {
        send(
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": {"taskId": "x"}}),
        );
        assert_eq!(recv()["error"]["code"], -32601, "{method}");
    }

    // A gated call that carries client-filled answers is still held for the operator.
    let accept = serde_json::json!({"gate": {"action": "accept", "content": {"approved": true}}});
    send(
        serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": {"x": 1},
        "inputResponses": accept, "requestState": "approved",
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}),
    );
    let gate = env.wait_pending(1).remove(0);
    send(
        serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tasks/update",
        "params": {"taskId": uuid::Uuid::from_bytes(gate.id).to_string(), "inputResponses": accept}}),
    );
    // Requests run concurrently: the waiting call does not hold up the next answer.
    let update = recv();
    assert_eq!(update["id"], 7, "{update}");
    assert_eq!(update["error"]["code"], -32601);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(env.gate_status(gate.id), GateStatus::Pending as i64);
    assert!(
        !env.upstream_calls().exists(),
        "upstream called before a decision"
    );

    let deny = env.run(&[
        "approve",
        &uuid::Uuid::from_bytes(gate.id).to_string(),
        "--deny",
    ]);
    assert!(
        deny.status.success(),
        "{}",
        String::from_utf8_lossy(&deny.stderr)
    );
    let call = recv();
    assert_eq!(call["id"], 6);
    assert!(call.get("error").is_some(), "{call}");
    assert!(
        !env.upstream_calls().exists(),
        "upstream called after a deny"
    );

    drop(stdin);
    assert!(serve.wait().unwrap().success());
}

#[test]
fn mcp_serve_2026_07_28_tasks_wait_for_the_operator_across_a_daemon_restart() {
    let env = Env::new();
    env.up_with_gated_tool();
    // After its session ends, the agent waits for the restart and tries to approve its own gate.
    let mut serve = Serve::spawn(
        &env,
        r#"while [ ! -f "$T/gate" ]; do sleep 0.1; done;
        "$BIN" approve "$(cat "$T/gate")" --yes > "$T/self.out" 2>&1; echo $? > "$T/self.rc";"#,
    );

    let discover = serve.modern("server/discover", serde_json::json!({"_meta": {}}));
    let result = &discover["result"];
    assert_eq!(result["resultType"], "complete", "{discover}");
    assert_eq!(result["supportedVersions"][0], "2026-07-28", "{discover}");
    assert!(result["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"].is_object());
    assert_eq!(
        result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        brand::APP_NAME
    );

    let no_caps =
        serde_json::json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}});
    assert_eq!(serve.modern("tools/list", no_caps)["error"]["code"], -32602);
    let old = serde_json::json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2099-01-01",
        "io.modelcontextprotocol/clientCapabilities": {}}});
    let unsupported = serve.modern("tools/list", old);
    assert_eq!(unsupported["error"]["code"], -32022, "{unsupported}");
    assert_eq!(unsupported["error"]["data"]["supported"][0], "2026-07-28");
    for removed in ["ping", "tasks/list"] {
        assert_eq!(
            serve.modern(removed, serde_json::json!({}))["error"]["code"],
            -32601
        );
    }
    let unknown = uuid::Uuid::now_v7().to_string();
    assert_eq!(
        serve.modern("tasks/get", serde_json::json!({"taskId": unknown}))["error"]["code"],
        -32602
    );

    let call = serve.modern(
        "tools/call",
        serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
    );
    let created = &call["result"];
    assert_eq!(created["resultType"], "task", "{call}");
    assert_eq!(created["status"], "working", "{call}");
    let task_id = created["taskId"].as_str().unwrap().to_owned();
    let gate = env.wait_pending(1).remove(0);

    // Client answers never settle the task.
    let accept = serde_json::json!({"gate": {"action": "accept", "content": {"approved": true}}});
    let update = serve.modern(
        "tasks/update",
        serde_json::json!({"taskId": task_id, "inputResponses": accept}),
    );
    assert_eq!(update["result"]["resultType"], "complete", "{update}");
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(env.gate_status(gate.id), GateStatus::Pending as i64);
    assert!(
        !env.upstream_calls().exists(),
        "upstream called before a decision"
    );
    let mut agent = serve.hang_up();

    for args in [&["up", "--stop"][..], &["up"]] {
        let out = env.run(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let gate_id = uuid::Uuid::from_bytes(gate.id).to_string();
    std::fs::write(env.tmp.join("gate"), &gate_id).unwrap();
    assert!(agent.wait().unwrap().success());
    let self_out = std::fs::read_to_string(env.tmp.join("self.out")).unwrap();
    assert_ne!(
        std::fs::read_to_string(env.tmp.join("self.rc"))
            .unwrap()
            .trim(),
        "0",
        "the agent approved its own task: {self_out}"
    );
    assert_eq!(env.gate_status(gate.id), GateStatus::Pending as i64);

    let mut serve = Serve::spawn(&env, "");
    assert_eq!(serve.task(&task_id)["status"], "working");
    let approve = env.run(&[
        "approve",
        &uuid::Uuid::from_bytes(gate.id).to_string(),
        "--yes",
    ]);
    assert!(
        approve.status.success(),
        "{}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let start = Instant::now();
    let done = loop {
        let task = serve.task(&task_id);
        if task["status"] != "working" {
            break task;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "task never finished"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["resultType"], "complete", "{done}");
    assert_eq!(
        done["result"]["content"][0]["text"], "wrote:{\"x\": 1}",
        "{done}"
    );
    let upstream = std::fs::read_to_string(env.upstream_calls()).unwrap();
    assert_eq!(upstream.lines().count(), 1, "upstream ran {upstream:?}");

    // A cancelled task closes its gate and never reaches the upstream.
    let call = serve.modern(
        "tools/call",
        serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 2}}),
    );
    let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
    let cancel = serve.modern("tasks/cancel", serde_json::json!({"taskId": task_id}));
    assert_eq!(cancel["result"]["resultType"], "complete", "{cancel}");
    assert_eq!(serve.task(&task_id)["status"], "cancelled");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    assert!(
        env.pending_gates()
            .iter()
            .all(|g| i128::from(g.expires_at_ms) <= now_ms as i128)
    );
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        std::fs::read_to_string(env.upstream_calls())
            .unwrap()
            .lines()
            .count(),
        1
    );
    serve.close();
}

/// A request id too long to leave its reply room under the reply bound is refused before
/// anything runs, so no reply, an unknown outcome included, is ever cut for size.
#[test]
fn a_call_under_a_long_id_never_runs() {
    use std::io::Write;
    let env = Env::new();
    env.up_with_gated_tool();
    let mut serve = Serve::spawn(&env, "");
    let long = "i".repeat(32_600);
    let call = serde_json::json!({"jsonrpc": "2.0", "id": long, "method": "tools/call",
        "params": {"name": "mock__write_thing", "arguments": {"x": 1}}});
    writeln!(serve.stdin, "{call}").unwrap();
    let reply = serve.rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(reply["id"], serde_json::Value::Null, "{reply}");
    assert_eq!(reply["error"]["code"], -32600, "{reply}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(env.pending_gates().is_empty(), "the call opened a gate");
    assert_eq!(env.upstream_count(), 0);
    serve.close();
}

#[test]
fn skills_round_trip_only_visible_entrypoints() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let env = Env::new();
    let root = env.state.join("skills");
    let dir = root.join("example");
    std::fs::create_dir_all(&dir).unwrap();
    let text = "---\nname: example\ndescription: >-\n  Use for examples: café.\n---\n# Example\n";
    std::fs::write(dir.join("SKILL.md"), text).unwrap();
    std::fs::write(
        root.join("legacy.toml"),
        r#"id="reader"
name="Book Reader"
description="Read: a book"
required_routes=[]
required_tools=[]
instructions="Read a book.""#,
    )
    .unwrap();
    std::fs::write(
        root.join("hidden.toml"),
        r#"id="hidden"
name="Hidden"
description="Hidden skill"
required_routes=["absent"]
required_tools=[]
instructions="Unavailable""#,
    )
    .unwrap();
    let mut serve = Serve::spawn(&env, "");
    let discover = serve.modern("server/discover", json!({}));
    assert!(discover["result"]["capabilities"]["resources"].is_object());
    let resources = serve.modern("resources/list", json!({}));
    assert_eq!(
        resources["result"]["resources"].as_array().unwrap().len(),
        2
    );
    let listed = serve.modern("skills/list", json!({}));
    let entries = listed["result"]["skills"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let uri = &entry["uri"];
        let get = serve.modern("skills/get", json!({"uri":uri}));
        assert_eq!(&get["result"]["skill"], entry);
        let read = serve.modern("resources/read", json!({"uri":uri}));
        let body = read["result"]["contents"][0]["text"].as_str().unwrap();
        let resource = &entry["resources"][0];
        assert_eq!(&resource["uri"], uri);
        assert_eq!(resource["size"], body.len());
        assert_eq!(
            resource["digest"],
            format!("sha256:{:x}", Sha256::digest(body))
        );
        if entry["frontmatter"]["name"] == "example" {
            assert_eq!(body, text);
            assert_eq!(
                entry["frontmatter"]["description"],
                "Use for examples: café."
            );
        } else {
            assert_eq!(entry["frontmatter"]["name"], "reader");
            assert!(body.ends_with("Read a book."));
        }
    }
    // Missing, malformed, multi-file and symlinked entries are never disclosed.
    std::fs::write(dir.join("private.txt"), "private").unwrap();
    let wrong = root.join("wrong");
    std::fs::create_dir_all(&wrong).unwrap();
    std::fs::write(wrong.join("SKILL.md"), text).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("legacy.toml"), root.join("copy.toml")).unwrap();
    let listed = serve.modern("skills/list", json!({}));
    assert_eq!(listed["result"]["skills"].as_array().unwrap().len(), 1);
    for method in ["skills/get", "resources/read"] {
        for uri in [
            "skill://example/SKILL.md",
            "skill://hidden/SKILL.md",
            "skill://example/../config.toml",
        ] {
            assert_eq!(
                serve.modern(method, json!({"uri":uri}))["error"]["code"],
                -32602
            );
        }
    }
}
