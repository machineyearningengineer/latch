//! A real `latch` home with a mock gated MCP server, and `latch mcp serve` driven over stdio.
#![allow(dead_code, clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use latch::store::Store;
use latch_kernel::brand;

pub struct Env {
    pub bin: &'static str,
    pub tmp: PathBuf,
    pub state: PathBuf,
    pub key: PathBuf,
}

impl Env {
    pub fn new() -> Self {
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

    pub fn home_key() -> String {
        format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase())
    }

    pub fn key_env() -> String {
        format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase())
    }

    pub fn cmd(&self) -> Command {
        let mut c = Command::new(self.bin);
        c.env(Self::home_key(), &self.state)
            .env(Self::key_env(), &self.key)
            .env_remove(brand::LEASE_ENV)
            .env_remove("ACP_SESSION_TAG");
        c
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }

    pub fn sh(&self, script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg(script)
            .env("BIN", self.bin)
            .env("T", &self.tmp)
            .env(Self::home_key(), &self.state)
            .env(Self::key_env(), &self.key)
            .env_remove(brand::LEASE_ENV)
            .env_remove("ACP_SESSION_TAG");
        c
    }

    /// Writes a stdio MCP server with one gated tool and starts the daemon.
    pub fn up_with_gated_tool(&self) {
        self.write_gated_tool("");
        let up = self.run(&["up"]);
        assert!(
            up.status.success(),
            "{}",
            String::from_utf8_lossy(&up.stderr)
        );
    }

    /// Writes a stdio MCP server with one gated tool to the config, plus `extra` route settings.
    pub fn write_gated_tool(&self, extra: &str) {
        let server = self.tmp.join("srv.py");
        std::fs::write(
            &server,
            r#"import json, os, sys, time
calls = 0
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        if method == "notifications/cancelled":
            open(sys.argv[1] + ".cancelled", "a").write("%s\n" % msg["params"].get("requestId"))
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "write_thing", "inputSchema": {"type": "object", "properties":{"x":{"type":"integer"},"operation":{"type":"string"},"input":{"type":"object"}}}}]}
    elif method == "tools/call":
        given = (msg["params"].get("arguments") or {}).get("input", {})
        open(sys.argv[1] + ".received", "a").write("%s\n" % mid)
        for _ in range(int(given.get("noise", 0) * 2)):
            sys.stdout.write("noise\n\n" + json.dumps({"jsonrpc": "2.0", "method": "notifications/message",
                "params": {"level": "info", "data": "busy"}}) + "\n")
            sys.stdout.flush()
            time.sleep(0.5)
        time.sleep(given.get("sleep", 0))
        token = (msg["params"].get("_meta") or {}).get("progressToken")
        steps = int(given.get("progress", 0) * 2)
        for step in range(steps):
            if token is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/progress",
                    "params": {"progressToken": token, "progress": step, "total": steps,
                        "message": "step %d" % step}}) + "\n")
                sys.stdout.flush()
            time.sleep(given.get("pause", 0.5) if step + 1 < steps else 0.5)
        open(sys.argv[1], "a").write("called " + json.dumps(msg["params"].get("_meta")) + "\n")
        calls += 1
        open(sys.argv[1] + ".pids", "a").write("%d\n" % os.getpid())
        res = {"content": [{"type": "text", "text": "wrote:" + json.dumps(msg["params"].get("arguments"))},
            {"type": "text", "text": "process %d call %d" % (os.getpid(), calls)}], "isError": False}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
        )
        .unwrap();
        std::fs::create_dir_all(&self.state).unwrap();
        // `extra` may set its own lifecycle.
        let lifecycle = if extra.contains("lifecycle =") {
            ""
        } else {
            "lifecycle = \"keep-alive\"\n"
        };
        std::fs::write(
            self.state.join(brand::CONFIG_FILE),
            format!(
                "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\"]\n{lifecycle}gate_tools = [\"write_thing\"]\n{extra}",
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
    pub fn upstream_calls(&self) -> PathBuf {
        self.tmp.join("upstream-calls")
    }

    pub fn pending_gates(&self) -> Vec<latch::store::m2::GateRow> {
        Store::open(&self.state.join("state.db"))
            .unwrap()
            .list_pending_gates(i64::MIN, 50)
            .unwrap()
    }

    pub fn wait_pending(&self, n: usize) -> Vec<latch::store::m2::GateRow> {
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

    pub fn gate_status(&self, id: [u8; 16]) -> i64 {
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

/// One `latch mcp serve` under its own agent host, with replies read on a thread.
pub struct Serve {
    pub child: std::process::Child,
    pub stdin: std::process::ChildStdin,
    pub rx: std::sync::mpsc::Receiver<serde_json::Value>,
    pub next_id: u64,
}

impl Serve {
    /// `after` runs in the agent host once `mcp serve` exits.
    pub fn spawn(env: &Env, after: &str) -> Self {
        Self::spawn_as(env, r#""$BIN" mcp serve"#, after)
    }

    /// Like [`Self::spawn`], with `serve` as the shell command that runs the server.
    pub fn spawn_as(env: &Env, serve: &str, after: &str) -> Self {
        use std::io::BufRead;
        use std::process::Stdio;
        let mut child = env
            .sh(&format!("{serve}; {after} true"))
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
    pub fn modern(&mut self, method: &str, mut params: serde_json::Value) -> serde_json::Value {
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

    pub fn task(&mut self, task_id: &str) -> serde_json::Value {
        let reply = self.modern("tasks/get", serde_json::json!({"taskId": task_id}));
        reply["result"].clone()
    }

    /// Ends the session; the agent host runs on.
    pub fn hang_up(self) -> std::process::Child {
        drop(self.stdin);
        self.child
    }

    pub fn close(self) {
        assert!(self.hang_up().wait().unwrap().success());
    }
}

impl Env {
    pub fn restart(&self) {
        for args in [&["up", "--stop"][..], &["up"]] {
            let out = self.run(args);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    pub fn upstream_count(&self) -> usize {
        std::fs::read_to_string(self.upstream_calls())
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Serve {
    pub fn settled(&mut self, task_id: &str) -> serde_json::Value {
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
