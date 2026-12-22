#![allow(clippy::unwrap_used, clippy::panic)]
//! Real-binary checks that `latch mcp serve` answers requests concurrently, with and without the
//! daemon: a call that is still running never holds up the next answer, a cancelled request gets
//! no reply, and an id still in flight cannot be reused.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use latch_kernel::brand;
use serde_json::{Value, json};

/// A stdio tool that blocks after it starts until the test lets it finish.
const BLOCKING_SERVER: &str = r#"import json, os, sys, time
calls, started, release = sys.argv[1], sys.argv[2], sys.argv[3]
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        open(calls, "a").write("called\n")
        open(started, "w").write("1")
        while not os.path.exists(release):
            time.sleep(0.02)
        res = {"content": [{"type": "text", "text": "done"}], "isError": False}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#;

struct Env {
    bin: &'static str,
    tmp: PathBuf,
    state: PathBuf,
    key: PathBuf,
}

impl Env {
    fn new(daemon: bool) -> Self {
        let short = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let tmp = PathBuf::from(format!("/tmp/lc-{short}"));
        let state = tmp.join("s");
        std::fs::create_dir_all(&state).unwrap();
        let env = Self {
            bin: env!("CARGO_BIN_EXE_latch"),
            key: tmp.join("k"),
            state,
            tmp,
        };
        let server = env.tmp.join("srv.py");
        std::fs::write(&server, BLOCKING_SERVER).unwrap();
        std::fs::write(
            env.state.join(brand::CONFIG_FILE),
            format!(
                "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\", \"{}\", \"{}\"]\nlifecycle = \"keep-alive\"\n",
                server.display(),
                env.calls().display(),
                env.started().display(),
                env.release().display(),
            ),
        )
        .unwrap();
        if daemon {
            let up = env.cmd().arg("up").output().unwrap();
            assert!(
                up.status.success(),
                "{}",
                String::from_utf8_lossy(&up.stderr)
            );
        }
        env
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(self.bin);
        c.env(
            format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase()),
            &self.state,
        )
        .env(
            format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase()),
            &self.key,
        )
        .env_remove(brand::LEASE_ENV);
        c
    }

    fn calls(&self) -> PathBuf {
        self.tmp.join("calls")
    }

    fn started(&self) -> PathBuf {
        self.tmp.join("started")
    }

    fn release(&self) -> PathBuf {
        self.tmp.join("release")
    }

    fn call_count(&self) -> usize {
        std::fs::read_to_string(self.calls())
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // A failed test may leave the tool blocked; let it finish so nothing outlives the test.
        let _ = std::fs::write(self.release(), "1");
        let _ = self.cmd().args(["up", "--stop"]).output();
        std::thread::sleep(Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

struct Serve {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Value>,
}

impl Serve {
    fn spawn(env: &Env) -> Self {
        let mut child = env
            .cmd()
            .args(["mcp", "serve"])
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
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(v) = serde_json::from_str(&line) {
                    let _ = tx.send(v);
                }
            }
        });
        let mut serve = Self { child, stdin, rx };
        serve.send(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"}}}));
        assert_eq!(serve.recv()["id"], 0);
        serve
    }

    fn send(&mut self, msg: Value) {
        writeln!(self.stdin, "{msg}").unwrap();
    }

    fn recv(&self) -> Value {
        self.rx.recv_timeout(Duration::from_secs(20)).unwrap()
    }

    fn call_slow(&mut self, id: u64) {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "mock__slow", "arguments": {}}}));
    }

    fn ping(&mut self, id: u64) {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "ping"}));
    }

    fn close(self) {
        drop(self.stdin);
        let mut child = self.child;
        assert!(child.wait().unwrap().success());
    }
}

fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn a_running_call_never_holds_up_the_next_answer(daemon: bool) {
    let env = Env::new(daemon);
    let mut serve = Serve::spawn(&env);

    serve.call_slow(1);
    wait_for(&env.started());
    serve.ping(2);
    let pong = serve.recv();
    assert_eq!(pong["id"], 2, "{pong}");
    assert!(pong["result"].is_object(), "{pong}");

    std::fs::write(env.release(), "1").unwrap();
    let call = serve.recv();
    assert_eq!(call["id"], 1, "{call}");
    assert_eq!(call["result"]["content"][0]["text"], "done", "{call}");
    assert_eq!(env.call_count(), 1);
    serve.close();
}

fn a_cancelled_request_gets_no_reply_and_frees_its_id_once_stopped(daemon: bool) {
    let env = Env::new(daemon);
    let mut serve = Serve::spawn(&env);

    serve.call_slow(1);
    wait_for(&env.started());
    serve.send(
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": 1, "reason": "user stopped"}}),
    );
    // The id stays taken until the cancelled call has stopped, so a request reusing it never
    // gets the call's answer; then it is free.
    let start = Instant::now();
    loop {
        serve.ping(1);
        let after = serve.recv();
        assert_eq!(after["id"], 1, "{after}");
        if after["result"].is_object() {
            assert!(after["result"].as_object().unwrap().is_empty(), "{after}");
            break;
        }
        assert_eq!(after["error"]["code"], -32600, "{after}");
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "id 1 never freed"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // The string id "1" is a different request.
    serve.send(json!({"jsonrpc": "2.0", "id": "1", "method": "ping"}));
    assert_eq!(serve.recv()["id"], "1");

    std::fs::write(env.release(), "1").unwrap();
    serve.ping(2);
    let next = serve.recv();
    assert_eq!(next["id"], 2, "the cancelled call was answered: {next}");
    assert!(serve.rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(env.call_count(), 1);
    serve.close();
}

#[test]
fn serve_answers_while_a_call_runs_without_the_daemon() {
    a_running_call_never_holds_up_the_next_answer(false);
}

#[test]
fn serve_answers_while_a_call_runs_through_the_daemon() {
    a_running_call_never_holds_up_the_next_answer(true);
}

#[test]
fn serve_drops_a_cancelled_reply_without_the_daemon() {
    a_cancelled_request_gets_no_reply_and_frees_its_id_once_stopped(false);
}

#[test]
fn serve_drops_a_cancelled_reply_through_the_daemon() {
    a_cancelled_request_gets_no_reply_and_frees_its_id_once_stopped(true);
}

/// Once nobody can read its replies, `serve` stops taking requests and exits, though the client
/// still holds stdin open.
fn serve_stops_when_stdout_fails(daemon: bool) {
    let env = Env::new(daemon);
    let mut child = env
        .cmd()
        .args(["mcp", "serve"])
        .current_dir(&env.tmp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    drop(child.stdout.take());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    )
    .unwrap();
    let start = Instant::now();
    let ended = loop {
        if let Some(ended) = child.try_wait().unwrap() {
            break ended;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("serve kept reading after stdout failed");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(ended.success(), "{ended}");
    drop(stdin);
    assert_eq!(env.call_count(), 0);
}

#[test]
fn serve_stops_when_stdout_fails_without_the_daemon() {
    serve_stops_when_stdout_fails(false);
}

#[test]
fn serve_stops_when_stdout_fails_through_the_daemon() {
    serve_stops_when_stdout_fails(true);
}
