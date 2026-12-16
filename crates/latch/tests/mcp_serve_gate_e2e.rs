#![allow(clippy::unwrap_used)]
//! Real-binary checks that `latch mcp serve` negotiates only the protocol versions it implements
//! and that a gated call waits for the operator whatever the client sends.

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
        self.write_gated_tool();
        let up = self.run(&["up"]);
        assert!(
            up.status.success(),
            "{}",
            String::from_utf8_lossy(&up.stderr)
        );
    }

    /// Writes a stdio MCP server with one gated tool to the config.
    fn write_gated_tool(&self) {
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
        res = {"tools": [{"name": "write_thing", "inputSchema": {"type": "object"}}]}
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
                "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\"]\nlifecycle = \"keep-alive\"\ngate_tools = [\"write_thing\"]\n",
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

    drop(send);
    drop(stdin);
    assert!(serve.wait().unwrap().success());
}
