//! A daemon that loses a call after reading it: serve, compact eval and the CLI report `unknown`
//! and never send it again.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};

/// A daemon that answers `ping`, then reads each other request and closes without a reply.
/// With `sessions`, it opens an agent session first and loses the requests made on it;
/// without, it refuses `open_session` as a daemon from before sessions does.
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
        pub fn start(sessions: bool) -> Self {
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
                    let Ok(stream) = stream else { return };
                    // One thread per connection: a session's stays open beside the others.
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || lose(stream, sessions, &seen));
                }
            });
            Self { dir, state, ops }
        }
    }

    /// What discovery answers, so serve lists the tool it then calls.
    fn tools() -> Value {
        json!({"status": "tools", "tools": [{
            "route": "demo", "tool": "send", "wire_name": "demo__send",
            "description": null, "input_schema": {"type": "object"}
        }]})
    }

    fn lose(mut stream: std::os::unix::net::UnixStream, sessions: bool, seen: &Mutex<Vec<String>>) {
        let mut read = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        if read.read_line(&mut line).is_err() {
            return;
        }
        let req: Value = serde_json::from_str(&line).unwrap_or_default();
        let op = req["op"].as_str().unwrap_or_default().to_owned();
        if op == "open_session" && !sessions {
            let old = json!({"status": "error", "code": "bad_request",
                            "message": "could not decode data request"});
            let _ = stream.write_all((old.to_string() + "\n").as_bytes());
        } else if op == "open_session" {
            let nonce = "A".repeat(43);
            let challenge = json!({"status": "session_challenge", "nonce": nonce});
            let _ = stream.write_all((challenge.to_string() + "\n").as_bytes());
            let _ = read.read_line(&mut String::new());
            let opened = json!({"status": "session_opened", "lease": "x",
                            "lease_id": "l", "expires_at_ms": u64::MAX >> 12});
            let _ = stream.write_all((opened.to_string() + "\n").as_bytes());
            // Discovery answers here too; the first other request loses the connection.
            for frame in read.lines().map_while(Result::ok) {
                let frame: Value = serde_json::from_str(&frame).unwrap_or_default();
                let op = frame["request"]["op"].as_str().unwrap_or_default();
                if op != "search_tools" {
                    seen.lock().unwrap().push(op.to_owned());
                    return;
                }
                let reply = json!({"id": frame["id"], "response": tools()});
                let _ = stream.write_all((reply.to_string() + "\n").as_bytes());
            }
        } else if op == "ping" {
            let pong = json!({"status": "pong", "pid": 1}).to_string() + "\n";
            let _ = stream.write_all(pong.as_bytes());
        } else if op == "search_tools" {
            let _ = stream.write_all((tools().to_string() + "\n").as_bytes());
        } else {
            seen.lock().unwrap().push(op);
        }
    }

    impl Daemon {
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

/// On an agent session's connection, and per request to a daemon from before sessions.
#[test]
fn serve_reports_unknown_when_the_daemon_loses_a_call() {
    for sessions in [true, false] {
        let daemon = lost_daemon::Daemon::start(sessions);
        let reply = daemon.serve(&[], json!({"name": "demo__send", "arguments": {}}));
        assert_unknown_reply(&reply);
        assert_eq!(daemon.ops(), ["call_tool"], "sent once, never resent");
    }
}

#[test]
fn compact_eval_reports_unknown_when_the_daemon_loses_it() {
    for sessions in [true, false] {
        let daemon = lost_daemon::Daemon::start(sessions);
        let script = "return latch.call('demo__send', {})";
        let reply = daemon.serve(
            &["--compact"],
            json!({"name": "eval", "arguments": {"script": script}}),
        );
        assert_unknown_reply(&reply);
        assert_eq!(daemon.ops(), ["eval_luau"], "sent once, never resent");
    }
}

#[test]
fn cli_call_reports_unknown_when_the_daemon_loses_it() {
    let daemon = lost_daemon::Daemon::start(true);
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

/// Tools still work, but the person is told why the session gets no browser.
#[test]
fn serve_says_when_an_older_daemon_does_not_know_its_agent() {
    for sessions in [true, false] {
        let daemon = lost_daemon::Daemon::start(sessions);
        let told = |arguments: &[&str]| {
            let out = daemon.run(&[&["mcp", "serve"], arguments].concat());
            assert!(out.status.success(), "{out:?}");
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            said.matches("does not know this session as agent 'codex'")
                .count()
        };
        assert_eq!(told(&["--agent", "codex"]), 1, "sessions={sessions}");
        assert_eq!(told(&[]), 0, "sessions={sessions}");
    }
}
