#![allow(clippy::unwrap_used)]
//! Real-binary checks that `latch mcp serve` negotiates only the protocol versions it implements,
//! that a gated call waits for the operator whatever the client sends, and that a `2026-07-28`
//! task outlives a daemon restart and runs the upstream call once.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use latch::store::Store;
use latch::store::m2::GateStatus;
use latch_kernel::brand;

struct Env {
    bin: &'static str,
    tmp: PathBuf,
    state: PathBuf,
    key: PathBuf,
}

impl Env {
    fn new() -> Self {
        let short = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let tmp = PathBuf::from(format!("/tmp/lg-{short}"));
        std::fs::create_dir_all(&tmp).unwrap();
        Self {
            bin: env!("CARGO_BIN_EXE_latch"),
            state: tmp.join("s"),
            key: tmp.join("k"),
            tmp,
        }
    }

    fn home_key() -> String {
        format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase())
    }

    fn key_env() -> String {
        format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase())
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(self.bin);
        c.env(Self::home_key(), &self.state)
            .env(Self::key_env(), &self.key)
            .env_remove(brand::LEASE_ENV);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }

    fn sh(&self, script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg(script)
            .env("BIN", self.bin)
            .env("T", &self.tmp)
            .env(Self::home_key(), &self.state)
            .env(Self::key_env(), &self.key)
            .env_remove(brand::LEASE_ENV);
        c
    }

    /// Writes a stdio MCP server with one gated tool and starts the daemon.
    fn up_with_gated_tool(&self) {
        self.write_gated_tool("");
        let up = self.run(&["up"]);
        assert!(
            up.status.success(),
            "{}",
            String::from_utf8_lossy(&up.stderr)
        );
    }

    /// Writes a stdio MCP server with one gated tool to the config, plus `extra` route settings.
    fn write_gated_tool(&self, extra: &str) {
        let server = self.tmp.join("srv.py");
        std::fs::write(
            &server,
            r#"import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "write_thing", "inputSchema": {"type": "object", "properties":{"x":{"type":"integer"},"operation":{"type":"string"}}}}]}
    elif method == "tools/call":
        open(sys.argv[1], "a").write("called\n")
        res = {"content": [{"type": "text", "text": "wrote:" + json.dumps(msg["params"].get("arguments"))}], "isError": False}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
        )
        .unwrap();
        std::fs::create_dir_all(&self.state).unwrap();
        std::fs::write(
            self.state.join(brand::CONFIG_FILE),
            format!(
                "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\"]\nlifecycle = \"keep-alive\"\ngate_tools = [\"write_thing\"]\n{extra}",
                server.display(),
                self.upstream_calls().display()
            ),
        )
        .unwrap();
        let up = self.run(&["up"]);
        assert!(
            up.status.success(),
            "{}",
            String::from_utf8_lossy(&up.stderr)
        );
    }

    /// File the mock upstream appends to on every `tools/call` it receives.
    fn upstream_calls(&self) -> PathBuf {
        self.tmp.join("upstream-calls")
    }

    fn pending_gates(&self) -> Vec<latch::store::m2::GateRow> {
        Store::open(&self.state.join("state.db"))
            .unwrap()
            .list_pending_gates(i64::MIN, 50)
            .unwrap()
    }

    fn wait_pending(&self, n: usize) -> Vec<latch::store::m2::GateRow> {
        let start = Instant::now();
        loop {
            let gates = self.pending_gates();
            if gates.len() >= n {
                return gates;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "expected {n} pending gate(s), saw {}",
                gates.len()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn gate_status(&self, id: [u8; 16]) -> i64 {
        Store::open(&self.state.join("state.db"))
            .unwrap()
            .get_gate_by_id(id)
            .unwrap()
            .unwrap()
            .status
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.run(&["up", "--stop"]);
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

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
    assert_eq!(recv()["error"]["code"], -32601);
    assert!(
        !env.upstream_calls().exists(),
        "upstream called after a deny"
    );

    drop(stdin);
    assert!(serve.wait().unwrap().success());
}

/// One `latch mcp serve` under its own agent host, with replies read on a thread.
struct Serve {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    rx: std::sync::mpsc::Receiver<serde_json::Value>,
    next_id: u64,
}

impl Serve {
    /// `after` runs in the agent host once `mcp serve` exits.
    fn spawn(env: &Env, after: &str) -> Self {
        use std::io::BufRead;
        use std::process::Stdio;
        let mut child = env
            .sh(&format!(r#""$BIN" mcp serve; {after} true"#))
            .current_dir(&env.tmp)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if let Ok(v) = serde_json::from_str(&line) {
                    let _ = tx.send(v);
                }
            }
        });
        Self {
            child,
            stdin,
            rx,
            next_id: 0,
        }
    }

    /// Sends a request with `2026-07-28` metadata (or the given `_meta`) and returns its reply.
    fn modern(&mut self, method: &str, mut params: serde_json::Value) -> serde_json::Value {
        use std::io::Write;
        if params.get("_meta").is_none() {
            params["_meta"] = serde_json::json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities":
                    {"extensions": {"io.modelcontextprotocol/tasks": {}}},
            });
        }
        self.next_id += 1;
        let id = self.next_id;
        writeln!(
            self.stdin,
            "{}",
            serde_json::json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        )
        .unwrap();
        let reply = self.rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    fn task(&mut self, task_id: &str) -> serde_json::Value {
        let reply = self.modern("tasks/get", serde_json::json!({"taskId": task_id}));
        reply["result"].clone()
    }

    /// Ends the session; the agent host runs on.
    fn hang_up(self) -> std::process::Child {
        drop(self.stdin);
        self.child
    }

    fn close(self) {
        assert!(self.hang_up().wait().unwrap().success());
    }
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

impl Env {
    fn restart(&self) {
        for args in [&["up", "--stop"][..], &["up"]] {
            let out = self.run(args);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    fn upstream_count(&self) -> usize {
        std::fs::read_to_string(self.upstream_calls())
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Serve {
    fn settled(&mut self, task_id: &str) -> serde_json::Value {
        let start = Instant::now();
        loop {
            let task = self.task(task_id);
            if task["status"] != "working" {
                return task;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "task never settled"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// A task gated because the ungated allowance was spent still needs the operator after a restart
/// resets that allowance, and a denied task never reaches the upstream.
#[test]
fn a_resumed_task_runs_only_on_approval() {
    let env = Env::new();
    env.write_gated_tool(
        "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 1 }\n",
    );
    let up = env.run(&["up"]);
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    let mut serve = Serve::spawn(&env, "");
    let list = serde_json::json!({"name": "mock__write_thing", "arguments": {"operation": "list"}});
    let first = serve.modern("tools/call", list.clone());
    assert_eq!(first["result"]["resultType"], "complete", "{first}");
    assert_eq!(env.upstream_count(), 1);
    let second = serve.modern("tools/call", list);
    assert_eq!(second["result"]["resultType"], "task", "{second}");
    let task_id = second["result"]["taskId"].as_str().unwrap().to_owned();
    let gate = env.wait_pending(1).remove(0);
    serve.close();

    env.restart();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        env.upstream_count(),
        1,
        "a resumed task ran without approval"
    );
    let mut serve = Serve::spawn(&env, "");
    assert_eq!(serve.task(&task_id)["status"], "working");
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
    let done = serve.settled(&task_id);
    assert_eq!(done["status"], "failed", "{done}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        env.upstream_count(),
        1,
        "a denied task reached the upstream"
    );
    serve.close();
}

/// An older daemon matches only tasks stored as `working`, and may have run one without a claim
/// (an ungated allowance, a spent approval). A task this daemon stores is never `working`, so an
/// older daemon never resumes it. A `working` task reports an unknown outcome after the upgrade,
/// whether its gate was spent or still pending, and a later approval never runs it.
#[test]
fn a_task_from_an_older_daemon_is_unknown_and_never_runs() {
    for spent in [true, false] {
        let env = Env::new();
        env.up_with_gated_tool();
        let mut serve = Serve::spawn(&env, "");
        let call = serve.modern(
            "tools/call",
            serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
        );
        let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
        let gate = env.wait_pending(1).remove(0);
        serve.close();

        let stop = env.run(&["up", "--stop"]);
        assert!(
            stop.status.success(),
            "{}",
            String::from_utf8_lossy(&stop.stderr)
        );
        let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
        let id = *uuid::Uuid::parse_str(&task_id).unwrap().as_bytes();
        let older_daemon_sees: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM mcp_tasks WHERE id = ?1 AND status = 'working'",
                [id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            older_daemon_sees, 0,
            "an older daemon could resume the task"
        );
        // What an older daemon leaves: a `working` task, its gate spent or still pending. A
        // #56-era daemon kept the task's tool selection in `outcome`.
        let legacy = db
            .execute(
                "UPDATE mcp_tasks SET status = 'working', outcome = 'selection-digest' WHERE id = ?1",
                [id.as_slice()],
            )
            .unwrap();
        assert_eq!(legacy, 1);
        if spent {
            let consumed = db
                .execute(
                    "UPDATE gates SET status = 3 WHERE id = ?1",
                    [gate.id.as_slice()],
                )
                .unwrap();
            assert_eq!(consumed, 1);
        }
        drop(db);
        let up = env.run(&["up"]);
        assert!(
            up.status.success(),
            "{}",
            String::from_utf8_lossy(&up.stderr)
        );

        let mut serve = Serve::spawn(&env, "");
        let done = serve.settled(&task_id);
        assert_eq!(done["status"], "completed", "spent={spent}: {done}");
        assert_eq!(
            done["result"]["structuredContent"]["outcome"], "unknown",
            "spent={spent}: {done}"
        );
        if !spent {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis();
            let open = Store::open(&env.state.join("state.db"))
                .unwrap()
                .list_pending_gates(i64::try_from(now).unwrap(), 50)
                .unwrap();
            assert!(open.is_empty(), "the gate is still open");
            // Approving the closed gate fails, and runs nothing either way.
            let _ = env.run(&[
                "approve",
                &uuid::Uuid::from_bytes(gate.id).to_string(),
                "--yes",
            ]);
        }
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(env.upstream_count(), 0, "spent={spent}: the task ran");
        assert_eq!(serve.task(&task_id)["status"], "completed");
        // The audit log says the call may have run, once.
        let unknown: i64 = rusqlite::Connection::open(env.state.join("state.db"))
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM events WHERE lease_id = ?1 AND status = 504",
                [id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            unknown, 1,
            "spent={spent}: no unknown outcome in the audit log"
        );
        serve.close();
    }
}

/// What the stopped daemon left, changed by hand: a task whose gate was approved while no
/// daemon of this version ran (an older one after a downgrade does not stop the task's own agent
/// approving), or whose tool selection no longer matches. Neither runs, and neither leaves a gate
/// to decide.
#[test]
fn a_task_changed_while_the_daemon_was_stopped_never_runs() {
    for change in [
        "UPDATE gates SET status = 1 WHERE lease_id = ?1",
        "UPDATE mcp_tasks SET selection = 'another-selection' WHERE id = ?1",
    ] {
        let env = Env::new();
        env.up_with_gated_tool();
        let mut serve = Serve::spawn(&env, "");
        let call = serve.modern(
            "tools/call",
            serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
        );
        let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
        env.wait_pending(1);
        serve.close();
        let stop = env.run(&["up", "--stop"]);
        assert!(stop.status.success());
        let id = *uuid::Uuid::parse_str(&task_id).unwrap().as_bytes();
        let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
        assert_eq!(db.execute(change, [id.as_slice()]).unwrap(), 1, "{change}");
        drop(db);
        let up = env.run(&["up"]);
        assert!(up.status.success());

        let mut serve = Serve::spawn(&env, "");
        let done = serve.settled(&task_id);
        assert_eq!(done["status"], "failed", "{change}: {done}");
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(env.upstream_count(), 0, "{change}: the task ran");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let open = Store::open(&env.state.join("state.db"))
            .unwrap()
            .list_pending_gates(i64::try_from(now).unwrap(), 50)
            .unwrap();
        assert!(open.is_empty(), "{change}: a gate is still open");
        serve.close();
    }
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
