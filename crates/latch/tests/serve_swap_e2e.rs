#![allow(clippy::unwrap_used)]
//! `latch mcp serve` switches to a newly installed build between requests: its client stays
//! connected, nothing it sends is lost, and its session goes on.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[path = "support/copy.rs"]
mod copy;

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Counts its calls, so a call that reached another process of it shows. Its tool's definition
/// follows the file it is given.
const COUNTER: &str = r#"import json, os, sys, time
calls = 0
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "count", "inputSchema": {"type": "object", "properties": {"sleep": {"type": "integer"}, open(sys.argv[1]).read(): {"type": "integer"}}}}]}
    else:
        time.sleep(msg["params"]["arguments"].get("sleep", 0))
        calls += 1
        res = {"content": [{"type": "text", "text": "process %d call %d" % (os.getpid(), calls)}]}
    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}), flush=True)
"#;

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let root = Path::new("/tmp").join(format!("ls-{}", uuid::Uuid::now_v7()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        copy::binary(env!("CARGO_BIN_EXE_latch"), root.join("latch"));
        fs::write(root.join("counter.py"), COUNTER).unwrap();
        fs::write(root.join("about"), "sleep").unwrap();
        fs::write(
            root.join("config.toml"),
            format!(
                "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [{:?}, {:?}]\nlifecycle = \"keep-alive\"\n",
                root.join("counter.py"),
                root.join("about")
            ),
        )
        .unwrap();
        Self(root)
    }

    fn latch(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(self.0.join("latch"));
        cmd.args(args)
            .env("LATCH_HOME", &self.0)
            .env("LATCH_MASTER_KEY_FILE", self.0.join("key"))
            .env("LATCH_HTTP_PORT", "0")
            .env_remove("LATCH_AUTO_RESTART");
        cmd
    }

    /// Starts the daemon, which keeps its build unless it `follows` the installed one.
    fn daemon(&self, follows: bool) -> Proc {
        let mut cmd = self.latch(&["up", "--foreground"]);
        if !follows {
            cmd.env("LATCH_AUTO_RESTART", "0");
        }
        let daemon = Proc(cmd.spawn().unwrap());
        let start = Instant::now();
        while !self.0.join("data.sock").exists() {
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    fn install(&self) {
        copy::binary(self.0.join("latch"), self.0.join("new"));
        fs::rename(self.0.join("new"), self.0.join("latch")).unwrap();
    }

    /// Which daemon image bound the socket.
    fn bound(&self) -> Option<(u64, i64)> {
        let meta = self.0.join("data.sock").metadata().ok()?;
        Some((meta.ino(), meta.ctime_nsec()))
    }

    fn leases(&self) -> i64 {
        rusqlite::Connection::open(self.0.join("state.db"))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM leases WHERE parent_id IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Client {
    proc: Proc,
    stdin: std::process::ChildStdin,
    lines: Receiver<Value>,
    /// Replies read while waiting for something else.
    replies: BTreeMap<u64, Value>,
    relisted: usize,
}

impl Client {
    fn new(home: &Home) -> Self {
        let mut client = Self::attach(home.latch(&["mcp", "serve"]));
        client.send(
            1,
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
        );
        client.reply(1);
        client
    }

    fn attach(mut serve: Command) -> Self {
        let mut child = serve
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                let msg = serde_json::from_str(&line).unwrap();
                if tx.send(msg).is_err() {
                    return;
                }
            }
        });
        Self {
            proc: Proc(child),
            stdin,
            lines,
            replies: BTreeMap::new(),
            relisted: 0,
        }
    }

    fn send(&mut self, id: u64, method: &str, params: Value) {
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{msg}").unwrap();
    }

    fn call(&mut self, id: u64, sleep: u64) {
        let params = json!({"name": "count_mock", "arguments": {"sleep": sleep}});
        self.send(id, "tools/call", params);
    }

    /// Reads one message within `wait`, if there is one.
    fn read(&mut self, wait: Duration) -> bool {
        let Ok(msg) = self.lines.recv_timeout(wait) else {
            return false;
        };
        if let Some(id) = msg["id"].as_u64() {
            assert!(
                self.replies.insert(id, msg).is_none(),
                "{id} answered twice"
            );
        } else if msg["method"] == "notifications/tools/list_changed" {
            self.relisted += 1;
        }
        true
    }

    fn reply(&mut self, id: u64) -> Value {
        while !self.replies.contains_key(&id) {
            assert!(self.read(Duration::from_secs(20)), "no reply to {id}");
        }
        self.replies.remove(&id).unwrap()
    }

    fn text(&mut self, id: u64) -> String {
        let reply = self.reply(id);
        let text = reply["result"]["content"][0]["text"].as_str();
        text.unwrap_or_else(|| unreachable!("{reply}")).to_owned()
    }
}

/// A client keeps its connection, its session and what it has open upstream through two new
/// builds, and every message it sends meanwhile is answered once.
#[test]
fn a_client_keeps_its_session_through_new_builds() {
    let home = Home::new();
    let _daemon = home.daemon(false);
    let mut client = Client::new(&home);
    client.send(2, "tools/list", json!({}));
    assert_eq!(client.reply(2)["result"]["tools"][0]["name"], "count_mock");
    client.call(3, 0);
    let first = client.text(3);
    let process = first.strip_suffix("call 1").unwrap().to_owned();
    let leases = home.leases();

    let mut id = 100;
    for round in 1..=2 {
        home.install();
        // A call still running when the new build is first found.
        client.call(10 + round, 12);
        let start = Instant::now();
        while client.relisted < usize::try_from(round).unwrap() {
            assert!(start.elapsed() < Duration::from_secs(45), "never switched");
            // A slow machine may answer late. Past 64 open requests latch refuses more.
            let answered = client.replies.range(101..).count();
            if usize::try_from(id - 100).unwrap() - answered >= 32 {
                client.read(Duration::from_millis(7));
                continue;
            }
            // Messages in pieces, with gaps no longer than the switch takes.
            id += 1;
            let msg = json!({"jsonrpc": "2.0", "id": id, "method": "ping"}).to_string();
            let (a, b) = msg.split_at(20);
            client.stdin.write_all(a.as_bytes()).unwrap();
            client.stdin.flush().unwrap();
            std::thread::sleep(Duration::from_millis(3));
            writeln!(client.stdin, "{b}").unwrap();
            while client.read(Duration::from_millis(7)) {}
        }
        // The call ended before the switch: a build never leaves one behind.
        let done = 2 * round;
        assert_eq!(client.text(10 + round), format!("{process}call {done}"));
        client.call(20 + round, 0);
        let next = done + 1;
        assert_eq!(client.text(20 + round), format!("{process}call {next}"));
    }
    for ping in 101..=id {
        let reply = client.reply(ping);
        assert_eq!(reply["result"], json!({}), "{reply}");
    }
    // The same session throughout: no build opened another.
    assert_eq!(home.leases() - leases, 0);
    assert!(client.proc.0.try_wait().unwrap().is_none());
}

/// The daemon and its client both switch. The session's lease goes on, still revocable, and a
/// tool that changed meanwhile is refused until the client has read its new definition.
#[test]
fn a_switch_forgets_neither_the_lease_nor_what_the_client_read() {
    let home = Home::new();
    let _daemon = home.daemon(true);
    let mut client = Client::new(&home);
    client.send(2, "tools/list", json!({}));
    client.reply(2);
    client.call(3, 0);
    client.text(3);
    let (bound, leases) = (home.bound(), home.leases());

    fs::write(home.0.join("about"), "pause").unwrap();
    let _ = fs::remove_dir_all(home.0.join("cache"));
    home.install();
    let start = Instant::now();
    while client.relisted == 0 || home.bound().is_none() || home.bound() == bound {
        assert!(start.elapsed() < Duration::from_secs(45), "never switched");
        client.read(Duration::from_millis(50));
    }
    client.call(4, 0);
    let refused = client.reply(4).to_string();
    assert!(refused.contains("definition changed"), "{refused}");
    client.send(5, "tools/list", json!({}));
    let listed = client.reply(5).to_string();
    assert!(listed.contains("pause"), "{listed}");
    client.call(6, 0);
    assert!(client.text(6).ends_with("call 1"));
    assert_eq!(home.leases(), leases);

    let lease: Vec<u8> = rusqlite::Connection::open(home.0.join("state.db"))
        .unwrap()
        .query_row("SELECT id FROM leases WHERE parent_id IS NULL", [], |r| {
            r.get(0)
        })
        .unwrap();
    let lease = uuid::Uuid::from_slice(&lease).unwrap().to_string();
    let revoked = home.latch(&["revoke", &lease]).output().unwrap();
    assert!(revoked.status.success(), "{revoked:?}");
    client.call(7, 0);
    let refused = client.reply(7).to_string();
    assert!(refused.contains("no longer valid"), "{refused}");
}

/// A profile's limits outlast the build that read them, and are not read again.
#[test]
fn a_switch_keeps_what_the_profile_exposes() {
    let home = Home::new();
    let config = home.0.join("config.toml");
    let routes = fs::read_to_string(&config).unwrap();
    let profile = "[profiles.job]\nread_only_tools = true\n[[profiles.job.virtual_tools]]\nname = \"tally\"\nroute = \"mock\"\ntool = \"count\"\ndescription = \"Count once.\"\nfixed = { sleep = 0 }\n";
    fs::write(&config, format!("{routes}{profile}")).unwrap();
    let _daemon = home.daemon(false);
    let mut client = Client::attach(home.latch(&["mcp", "serve", "--profile", "job"]));
    client.send(1, "initialize", json!({"protocolVersion": "2025-11-25"}));
    client.reply(1);
    client.send(2, "tools/list", json!({}));
    client.reply(2);
    fs::write(&config, routes).unwrap();
    home.install();
    let start = Instant::now();
    while client.relisted == 0 {
        assert!(start.elapsed() < Duration::from_secs(45), "never switched");
        client.read(Duration::from_millis(50));
    }
    client.send(3, "tools/list", json!({}));
    let tools = client.reply(3)["result"]["tools"].clone();
    assert_eq!(tools.as_array().unwrap().len(), 1, "{tools}");
    assert_eq!(tools[0]["name"], "tally_mock");
    client.call(4, 0);
    assert!(client.reply(4).to_string().contains("Unknown tool"));
    client.send(5, "tools/call", json!({"name": "tally_mock"}));
    assert!(client.text(5).ends_with("call 1"));
}

/// Without a daemon the client's upstream servers are this process's own. It keeps its build
/// rather than stop them.
#[test]
fn a_client_with_its_own_upstream_servers_keeps_its_build() {
    let home = Home::new();
    let mut client = Client::new(&home);
    client.send(2, "tools/list", json!({}));
    client.reply(2);
    client.call(3, 0);
    let first = client.text(3);
    home.install();
    std::thread::sleep(Duration::from_secs(12));
    client.call(4, 0);
    let process = first.strip_suffix("call 1").unwrap();
    assert_eq!(client.text(4), format!("{process}call 2"));
    assert_eq!(client.relisted, 0);
}

/// A build that lists tools another way than the last one still takes a call by the name its
/// client was shown, until the client has listed the tools again.
#[test]
fn a_build_that_lists_tools_differently_takes_the_old_names_first() {
    let home = Home::new();
    let _daemon = home.daemon(false);
    let state = home.0.join("state");
    let last = json!({"session": null, "legacy_session": true, "servers": null, "blocked": [], "surface": {}, "compact": false, "seen": {}});
    fs::write(&state, last.to_string()).unwrap();
    let serve = home.latch(&["mcp", "serve", "--compact"]);
    let mut shell = Command::new("/bin/sh");
    shell
        .args(["-c", "exec \"$@\" 9<\"$STATE\"", "sh"])
        .arg(serve.get_program())
        .args(serve.get_args())
        .envs(serve.get_envs().filter_map(|(k, v)| Some((k, v?))))
        .env_remove("LATCH_AUTO_RESTART")
        .env("STATE", &state)
        .env("LATCH_SERVE_STATE_FD", "9");
    let mut client = Client::attach(shell);
    assert!(client.read(Duration::from_secs(20)));
    assert_eq!(client.relisted, 1);
    client.call(1, 0);
    assert!(client.text(1).ends_with("call 1"));
    client.send(2, "tools/list", json!({}));
    let listed = client.reply(2)["result"]["tools"].to_string();
    assert!(!listed.contains("count_mock\""), "{listed}");
    client.call(3, 0);
    assert!(client.reply(3).to_string().contains("error"));
}
