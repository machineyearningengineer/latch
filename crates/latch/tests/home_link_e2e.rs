//! What an SSH key that may run `latch home serve` alone can reach, and what happens to
//! connections when home's daemon stops answering, is replaced, or serves others no more.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use latch::store::Store;
use serde_json::{Value, json};
use support::{Agent, Net};

/// Another machine's side of `latch home serve`, byte for byte.
struct Raw {
    child: Child,
    out: BufReader<std::process::ChildStdout>,
}

const DATA: u8 = 0;
const CLOSED: u8 = 1;
const REFUSED: u8 = 2;
const OPEN: u8 = 3;
const OPENED: u8 = 4;

impl Raw {
    fn start(net: &Net, name: &str) -> Self {
        let mut child = net
            .command(name, env!("CARGO_BIN_EXE_latch"))
            .args(["home", "serve"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut hello = String::new();
        out.read_line(&mut hello).unwrap();
        let hello: Value = serde_json::from_str(&hello).unwrap();
        assert!(hello["refused"].is_null(), "{hello}");
        Self { child, out }
    }

    fn send(&mut self, kind: u8, id: u32, body: &[u8]) {
        let mut frame = vec![kind];
        frame.extend(id.to_be_bytes());
        frame.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
        frame.extend(body);
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&frame)
            .unwrap();
    }

    fn read(&mut self) -> (u8, u32, Vec<u8>) {
        let mut head = [0; 9];
        self.out.read_exact(&mut head).unwrap();
        let number = |at: usize| u32::from_be_bytes(head[at..at + 4].try_into().unwrap());
        let mut body = vec![0; usize::try_from(number(5)).unwrap()];
        self.out.read_exact(&mut body).unwrap();
        (head[0], number(1), body)
    }

    fn open(&mut self, id: u32) {
        self.send(OPEN, id, b"");
        assert_eq!(self.read(), (OPENED, id, vec![]));
    }

    fn ask(&mut self, id: u32, request: &Value) {
        self.send(DATA, id, format!("{request}\n").as_bytes());
    }

    /// The reply on connection `id`, which then ends.
    fn reply(&mut self, id: u32) -> Value {
        let mut text = Vec::new();
        loop {
            match self.read() {
                (DATA, from, body) if from == id => text.extend(body),
                (CLOSED, from, _) if from == id => return serde_json::from_slice(&text).unwrap(),
                other => unreachable!("{other:?}"),
            }
        }
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn home() -> Net {
    let net = Net::new();
    net.machine("home");
    net.with_logins("home");
    net
}

fn away(net: &Net) -> Agent {
    net.machine("away");
    net.ok("away", &["home", "me@home"]);
    Agent::start(net, "away")
}

/// A server's stderr can have anything in it.
#[test]
fn another_machine_reaches_no_logs() {
    let net = home();
    let mut raw = Raw::start(&net, "home");
    let refused = [
        json!({"op": "logs", "route": "files", "limit": 10}),
        json!({"op": "top"}),
    ];
    for (id, request) in (1..).zip(&refused) {
        raw.open(id);
        raw.ask(id, request);
        let reply = raw.reply(id);
        assert_eq!(reply["code"], "denied", "{reply}");
    }
    raw.open(9);
    raw.ask(9, &json!({"op": "list_routes"}));
    let reply = raw.reply(9);
    assert_eq!(reply["status"], "routes", "{reply}");
}

#[test]
fn a_newer_connection_that_speaks_first_stalls_no_older_one() {
    let net = home();
    let mut raw = Raw::start(&net, "home");
    raw.open(1);
    raw.open(2);
    for id in [2, 1] {
        raw.ask(id, &json!({"op": "ping"}));
        assert_eq!(raw.reply(id)["status"], "pong");
    }
}

/// Who must approve depends on the connections there are, and not on what a command says.
#[test]
fn home_off_ends_the_connections_of_other_machines() {
    let net = home();
    let enrolled_needed = || {
        let said = net.fails("home", &["mcp", "call", "files.erase"]);
        assert!(said.contains("none is enrolled"), "{said}");
    };
    // A greeting alone changes nothing.
    let before = net.settings("home");
    let mut raw = Raw::start(&net, "home");
    assert_eq!(net.settings("home"), before);
    raw.open(1);
    enrolled_needed();

    let said = net.ok("home", &["home", "off"]);
    assert!(said.contains("for its own agents"), "{said}");
    assert_eq!(raw.read(), (CLOSED, 1, vec![]));
    assert_eq!(net.settings("home"), before);

    // One that connects again is let in, and the rule is back before it can ask for anything.
    raw.open(2);
    enrolled_needed();
}

#[test]
fn a_frozen_daemon_at_home_is_an_error_soon() {
    let net = home();
    let mut agent = away(&net);
    assert!(
        agent
            .call("read_files")
            .to_string()
            .contains("files on home")
    );
    let pid = std::fs::read_to_string(net.paths("home").root.join("daemon.lock")).unwrap();
    let signal = |name: &str| {
        let sent = Command::new("/bin/kill").args([name, pid.trim()]).status();
        assert!(sent.unwrap().success());
    };
    signal("-STOP");
    let started = Instant::now();
    let said = std::thread::scope(|scope| {
        let new = scope.spawn(|| net.fails("away", &["mcp", "call", "files.read"]));
        let old = scope.spawn(|| {
            agent.send("tools/call", json!({"name": "read_files", "arguments": {}}));
            agent.reply_in(Duration::from_secs(60)).to_string()
        });
        let off = scope.spawn(|| net.fails("home", &["home", "off"]));
        [new, old, off].map(|said| said.join().unwrap())
    });
    let took = started.elapsed();
    signal("-CONT");
    assert!(said[0].contains("does not answer"), "{said:?}");
    assert!(said[2].contains(&format!("PID {}", pid.trim())), "{said:?}");
    assert!(said[1].contains("\"isError\":true"), "{said:?}");
    assert!(took < Duration::from_secs(40), "{took:?}: {said:?}");
}

/// The build that serves is asked about for each connection, and not once.
#[test]
fn a_daemon_replaced_by_an_older_one_is_not_used() {
    let net = home();
    let mut agent = away(&net);
    assert!(
        agent
            .call("read_files")
            .to_string()
            .contains("files on home")
    );
    net.ok("home", &["up", "--stop"]);
    let older = UnixListener::bind(net.paths("home").data_sock).unwrap();
    std::thread::spawn(move || {
        for stream in older.incoming().map_while(Result::ok) {
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            let _ = stream.read_line(&mut line);
            assert!(!line.contains("call"), "asked an older daemon: {line}");
            let refused =
                json!({"status": "error", "code": "bad_request", "message": "no variant"});
            let _ = writeln!(stream.get_mut(), "{refused}");
        }
    });
    let said = agent.call("read_files").to_string();
    assert!(said.contains("older build"), "{said}");
}

/// A frame for a connection that was refused, or never opened, harms no other.
#[test]
fn a_refused_connection_says_why() {
    let net = home();
    let mut raw = Raw::start(&net, "home");
    raw.ask(7, &json!({"op": "ping"}));
    net.ok("home", &["up", "--stop"]);
    raw.send(OPEN, 1, b"");
    let (kind, id, why) = raw.read();
    assert_eq!((kind, id), (REFUSED, 1));
    let why = String::from_utf8(why).unwrap();
    assert!(why.contains("latch up"), "{why}");
    let store = Store::open(&net.paths("home").db_file).unwrap();
    assert!(store.list_recent_events(1).unwrap().is_empty());
}
