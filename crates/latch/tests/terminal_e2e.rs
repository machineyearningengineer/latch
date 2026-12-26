#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic)]
//! What a terminal does to the MCP servers latch starts from it: Ctrl-C and closing it stop them,
//! and a server of a one-shot command may ask on it.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use latch_kernel::brand;

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

#[path = "support/held_server.rs"]
mod held_server;

const SERVER: &str = include_str!("fixtures/held_server.py");
/// Runs a command on a terminal of its own. Each line it reads is typed there, `^C` as Ctrl-C;
/// `close` closes the terminal. It ends with the command, after printing what that showed.
const TERMINAL: &str = r#"
import os, pty, sys, threading
pid, tty = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
def show():
    while True:
        try:
            shown = os.read(tty, 4096)
        except OSError:
            return
        if not shown:
            return
        os.write(1, shown)
line = sys.stdin.readline().strip()
if line == "close":
    os.close(tty)
else:
    os.write(tty, b"\x03" if line == "^C" else line.encode() + b"\n")
    show()
os.waitpid(pid, 0)
"#;

struct Terminal(Child);

impl Terminal {
    fn run(env: &Env, args: &[&str]) -> Self {
        let mut python = Command::new("python3");
        python.args(["-c", TERMINAL, env.bin]).args(args);
        for (key, value) in env.cmd().get_envs() {
            match value {
                Some(value) => python.env(key, value),
                None => python.env_remove(key),
            };
        }
        let piped = python.stdin(Stdio::piped()).stdout(Stdio::piped());
        Self(piped.spawn().unwrap())
    }

    fn types(&mut self, line: &str) {
        writeln!(self.0.stdin.as_mut().unwrap(), "{line}").unwrap();
    }

    /// What the command showed, once it ended.
    fn ends(&mut self) -> String {
        let start = Instant::now();
        while self.0.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(20), "still running");
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut shown = String::new();
        let mut out = self.0.stdout.take().unwrap();
        out.read_to_string(&mut shown).unwrap();
        shown
    }
}

impl Drop for Terminal {
    /// A test that failed closes the terminal, which ends what still runs on it.
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn home(launch: &str) -> Env {
    let env = Env::new();
    std::fs::write(env.tmp.join("server.py"), SERVER).unwrap();
    std::fs::write(env.tmp.join("hold-held"), "").unwrap();
    std::fs::create_dir_all(&env.state).unwrap();
    let route = format!("[routes.held]\nkind = \"stdio\"\n{launch}lifecycle = \"keep-alive\"\n");
    let route = route.replace("ROOT", &env.tmp.display().to_string());
    std::fs::write(env.state.join(brand::CONFIG_FILE), route).unwrap();
    env
}

const DIRECT: &str = "command = \"python3\"\nargs = [\"ROOT/server.py\", \"ROOT\"]\n";

fn waits_for(env: &Env, line: &str) {
    let start = Instant::now();
    loop {
        let log = std::fs::read_to_string(env.tmp.join("log")).unwrap_or_default();
        if log.lines().any(|l| l == line) {
            return;
        }
        let waited = start.elapsed();
        assert!(waited < Duration::from_secs(20), "no {line:?} in {log:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Allow two seconds for the server to exit.
fn stops(env: &Env) -> bool {
    let start = Instant::now();
    while held_server::running(&env.tmp) {
        if start.elapsed() >= Duration::from_secs(2) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Ends the terminal of a one-shot call that is running, by `how`.
fn a_one_shot_call_stops_its_server(how: &str) {
    let env = home(DIRECT);
    let args = ["mcp", "call", "held.ping", "--args", r#"{"name":"held"}"#];
    let mut terminal = Terminal::run(&env, &args);
    waits_for(&env, "held held");
    terminal.types(how);
    terminal.ends();
    assert!(stops(&env), "the server still runs");
}

#[test]
fn ctrl_c_stops_the_server_of_a_one_shot_call() {
    a_one_shot_call_stops_its_server("^C");
}

#[test]
fn a_closed_terminal_stops_the_server_of_a_one_shot_call() {
    a_one_shot_call_stops_its_server("close");
}

/// Make the server ignore the terminal, so only latch can stop it on either OS.
#[test]
fn a_closed_terminal_stops_a_listing_even_if_the_server_ignores_hangup() {
    let env = home(
        "command = \"sh\"\nargs = [\"-c\", \"trap '' HUP; exec python3 ROOT/server.py ROOT\"]\n",
    );
    std::fs::write(env.tmp.join("hold-tools-list"), "").unwrap();
    let mut terminal = Terminal::run(&env, &["mcp", "list", "held"]);
    waits_for(&env, "held tools-list");
    terminal.types("close");
    terminal.ends();
    assert!(stops(&env), "the listing server still runs");
}

#[test]
fn a_server_of_a_one_shot_call_can_ask_on_the_terminal() {
    let env = home(
        "command = \"sh\"\nargs = [\"-c\", \"echo asked >> ROOT/log; read -r word < /dev/tty; \
         echo got $word >> ROOT/log; exec python3 ROOT/server.py ROOT\"]\n",
    );
    let args = ["mcp", "call", "held.ping", "--args", r#"{"name":"free"}"#];
    let mut terminal = Terminal::run(&env, &args);
    waits_for(&env, "asked");
    terminal.types("sesame");
    waits_for(&env, "got sesame");
    let shown = terminal.ends();
    assert!(shown.contains("free"), "{shown}");
}

/// The daemon's servers do not hear from its terminal, so the daemon stops them.
#[test]
fn a_foreground_daemon_stops_its_servers_with_its_terminal() {
    for how in ["^C", "close"] {
        let env = home(DIRECT);
        let mut terminal = Terminal::run(&env, &["up", "--foreground"]);
        let start = Instant::now();
        while !env.state.join("data.sock").exists() {
            assert!(start.elapsed() < Duration::from_secs(20), "no daemon");
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut serve = Serve::spawn(&env, "");
        let call = serde_json::json!({"name": "held__ping", "arguments": {"name": "free"}});
        let reply = serve.modern("tools/call", call);
        assert_eq!(reply["result"]["content"][0]["text"], "free", "{reply}");
        // The session stays open: closing it would stop its server.
        assert!(held_server::running(&env.tmp), "the server is already gone");
        terminal.types(how);
        terminal.ends();
        assert!(stops(&env), "{how}: the server still runs");
        serve.hang_up().wait().unwrap();
    }
}
