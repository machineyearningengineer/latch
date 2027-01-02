//! This machine's own servers beside a home that does not answer, a daemon here that is an older
//! build, and routes that come, go or ask for a login while home is another machine.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use support::{Agent, Net};

/// `lap` uses `home`, and has the stdio routes `own`. Home has `files`, which runs there.
fn away(own: &[&str]) -> Net {
    let net = Net::new();
    for name in ["home", "lap"] {
        net.machine(name);
    }
    net.with_logins("home");
    add(
        &net,
        "lap",
        &own.iter()
            .map(|r| stdio(&net, "lap", r))
            .collect::<String>(),
    );
    net.ok("lap", &["home", "me@home"]);
    net
}

fn stdio(net: &Net, name: &str, route: &str) -> String {
    format!(
        "\n[routes.{route}]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\", \"{name}\"]\n",
        net.root.join("files.py").display(),
        net.root.join("ran").display(),
    )
}

fn add(net: &Net, name: &str, text: &str) {
    let path = net.paths(name).config_file;
    let before = std::fs::read_to_string(&path).unwrap_or_default();
    std::fs::write(path, format!("{before}{text}")).unwrap();
    net.ok(name, &["up", "--reload"]);
}

/// Home's daemon, stopped where it is until this is dropped.
struct Frozen(String);

impl Frozen {
    fn new(net: &Net) -> Self {
        let lock = net.paths("home").root.join("daemon.lock");
        let pid = std::fs::read_to_string(lock).unwrap().trim().to_owned();
        let frozen = Self(pid);
        frozen.signal("-STOP");
        frozen
    }

    fn signal(&self, name: &str) {
        let sent = Command::new("/bin/kill").args([name, &self.0]).status();
        assert!(sent.unwrap().success());
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        self.signal("-CONT");
    }
}

/// What `run` returns, which takes no longer than home may hold it up, and some to start.
fn soon<T>(what: &str, run: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let said = run();
    let took = started.elapsed();
    assert!(took < Duration::from_secs(10), "{what}: {took:?}");
    said
}

#[test]
fn a_frozen_home_holds_up_this_machines_own_for_a_moment_only() {
    // `files` is on both, so it is home's.
    let net = away(&["tools", "files"]);
    let mut agent = Agent::start(&net, "lap");
    for (tool, says) in [
        ("read_tools", "files on lap"),
        ("read_files", "files on home"),
        ("send_mail", "sent"),
    ] {
        assert!(agent.call(tool).to_string().contains(says), "{tool}");
    }
    let frozen = Frozen::new(&net);
    let said = soon("call", || net.ok("lap", &["mcp", "call", "tools.read"]));
    assert!(said.contains("files on lap"), "{said}");
    let mut new = soon("serve", || Agent::start(&net, "lap"));
    let listed = soon("list", || new.ask("tools/list", json!({}))).to_string();
    assert!(
        listed.contains("read_tools") && !listed.contains("read_files"),
        "{listed}"
    );
    for agent in [&mut agent, &mut new] {
        let said = soon("call in a session", || agent.call("read_tools")).to_string();
        assert!(said.contains("files on lap"), "{said}");
    }
    let said = new.call("read_files").to_string();
    assert!(
        said.contains("me@home") && !said.contains("files on"),
        "{said}"
    );

    // Home's own calls wait for it longer than that.
    agent.send("tools/call", json!({"name": "send_mail", "arguments": {}}));
    let said = std::thread::scope(|scope| {
        let call = scope.spawn(|| net.ok("lap", &["mcp", "call", "files.read"]));
        std::thread::sleep(Duration::from_secs(6));
        assert!(!call.is_finished(), "{}", call.join().unwrap());
        drop(frozen);
        call.join().unwrap()
    });
    assert!(said.contains("files on home"), "{said}");
    let said = agent.reply().to_string();
    assert!(said.contains("sent"), "{said}");
}

/// A session that began when this machine had no route of its own.
#[test]
fn a_route_added_later_is_used_by_the_same_session() {
    let net = away(&[]);
    let mut agent = Agent::start(&net, "lap");
    assert!(agent.call("send_mail").to_string().contains("sent"));
    add(&net, "lap", &stdio(&net, "lap", "tools"));
    let listed = agent.ask("tools/list", json!({})).to_string();
    assert!(listed.contains("read_tools"), "{listed}");
    let said = agent.call("read_tools").to_string();
    assert!(said.contains("files on lap"), "{said}");
}

#[test]
fn a_server_here_that_asks_for_a_login_is_not_sent_to_one() {
    let net = away(&[]);
    let locked = format!(
        "\n[routes.locked]\nkind = \"http\"\nurl = \"{}/mcp\"\n",
        net.mail.url
    );
    add(&net, "lap", &locked);
    let said = net.fails("lap", &["mcp", "call", "locked.read"]);
    assert!(said.contains("which only home keeps"), "{said}");
    assert!(!said.contains("latch login"), "{said}");
}

/// The daemon of 0.5.0 answers each call that home is elsewhere, and to restart the agent.
#[test]
fn an_older_daemon_here_is_named_as_what_to_restart() {
    let net = away(&["tools"]);
    net.ok("lap", &["up", "--stop"]);
    let older = UnixListener::bind(net.paths("lap").data_sock).unwrap();
    std::thread::spawn(move || {
        for stream in older.incoming().map_while(Result::ok) {
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            let _ = stream.read_line(&mut line);
            let asked: Value = serde_json::from_str(&line).unwrap_or_default();
            let said = if asked["op"] == "ping" {
                json!({"status": "pong", "pid": 1})
            } else {
                json!({"status": "error", "code": "home", "message": "home is me@home. Restart this agent"})
            };
            let _ = writeln!(stream.get_mut(), "{said}");
        }
    });
    let said = net.fails("lap", &["mcp", "call", "tools.read"]);
    assert!(said.contains("latch up --restart"), "{said}");
    assert!(!said.contains("Restart this agent"), "{said}");
}
