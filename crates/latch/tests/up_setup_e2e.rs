#![allow(clippy::unwrap_used)]
//! Real-binary checks of `latch up --setup`: one command sets a machine up, a second changes
//! nothing, and what is missing is named. Commands on a `PATH` of their own stand in for
//! Tailscale, the service manager and the agents, so nothing here reaches this machine's.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use latch::store::Store;
use latch::store::inbox::Cursor;
use serde_json::Value;

/// Tailscale: `$S/ts` holds its state, `$S/routes` what it serves, `$S/log` every change.
const TAILSCALE: &str = r#"#!/bin/sh
S=${0%/bin/*}
case "$1 $2" in
  "status --json") printf '{"BackendState":"%s","Self":{"DNSName":"box.tail.ts.net."}}' "$(cat "$S/ts")" ;;
  "serve status") [ ! -f "$S/routes" ] || cat "$S/routes" ;;
  "serve --bg")
    echo "$*" >> "$S/log"
    [ ! -f "$S/no-https" ] || { echo "Serve is not enabled on your tailnet"; exit 1; }
    port=${3#--https=}
    printf '{"TCP":{"%s":{"HTTPS":true}},"Web":{"box.tail.ts.net:%s":{"Handlers":{"/":{"Proxy":"%s"}}}}}' "$port" "$port" "$4" > "$S/routes" ;;
  "serve --https=4732") echo "$*" >> "$S/log"; rm "$S/routes" ;;
  *) exit 1 ;;
esac
"#;

/// systemd and launchd: starting the unit starts the daemon, as the real ones do.
const MANAGER: &str = r#"#!/bin/sh
S=${0%/bin/*}
[ ! -f "$S/no-session" ] || exit 1
case "$*" in
  *is-active*|list*) [ -f "$S/active" ] ;;
  *enable*|load*)
    echo "$*" >> "$S/log"
    : > "$S/active"
    "$LATCH_BIN" up --foreground >/dev/null 2>&1 & echo $! > "$S/pid" ;;
esac
"#;

/// Claude Code and Codex, which keep one line per server.
const AGENT: &str = r#"#!/bin/sh
S=${0%/bin/*}; f="$S/servers-${0##*/}"
case "$2" in
  get) grep "^$3 " "$f" 2>/dev/null || { echo "No MCP server named '$3' found."; exit 1; } ;;
  add) echo "$*" >> "$S/log"; shift 2; [ "$1" != --scope ] || shift 2; echo "$*" >> "$f" ;;
esac
"#;

struct Machine {
    dir: tempfile::TempDir,
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let machine = Self { dir };
        std::fs::create_dir_all(machine.path("bin")).unwrap();
        std::fs::create_dir_all(machine.path("home/.cursor")).unwrap();
        machine.write("ts", "Running");
        // The managers clear the environment, so the binary's path is written into them.
        let manager = MANAGER.replace("$LATCH_BIN", env!("CARGO_BIN_EXE_latch"));
        for (name, script) in [
            ("tailscale", TAILSCALE),
            ("systemctl", &manager),
            ("launchctl", &manager),
            ("claude", AGENT),
            ("codex", AGENT),
        ] {
            let path = machine.path("bin").join(name);
            std::fs::write(&path, script).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // A file key, so a Mac's Keychain is never asked. The service has no such setting.
        std::fs::create_dir_all(machine.path("home/.latch")).unwrap();
        machine
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    fn latch(&self, args: &[&str]) -> (bool, String) {
        let Output {
            status,
            mut stdout,
            stderr,
        } = Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(args)
            .env_clear()
            .env("HOME", self.path("home"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("LATCH_HTTP_PORT", "0")
            .output()
            .unwrap();
        stdout.extend(stderr);
        (
            status.success(),
            String::from_utf8_lossy(&stdout).into_owned(),
        )
    }

    /// Every file the person's agents, service manager and latch read, and what was changed.
    fn state(&self) -> String {
        [
            "log",
            "routes",
            "servers-claude",
            "servers-codex",
            "home/.cursor/mcp.json",
            "home/.latch/inbox.json",
            "home/.config/systemd/user/latch.service",
            "home/Library/LaunchAgents/dev.latch.daemon.plist",
        ]
        .map(|name| format!("{name}: {}", self.read(name)))
        .join("\n")
    }

    fn port(&self) -> u16 {
        let settings: Value = serde_json::from_str(&self.read("home/.latch/inbox.json")).unwrap();
        settings["port"].as_u64().unwrap().try_into().unwrap()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.latch(&["up", "--stop"]);
    }
}

/// One request on loopback, as Tailscale Serve would forward it.
fn request(port: u16, head: &str, body: &str) -> String {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        stream,
        "{head} HTTP/1.1\r\nHost: box.tail.ts.net:4732\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    )
    .unwrap();
    let origin = "https://box.tail.ts.net:4732";
    write!(stream, "Origin: {origin}\r\n\r\n{body}").unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
}

fn pair_a_phone(home: &Path) {
    let store = Store::open(&home.join(".latch/state.db")).unwrap();
    assert!(
        store
            .list_inbox_devices(&Cursor::START, 9)
            .unwrap()
            .is_empty()
    );
    store
        .insert_inbox_device(&latch::store::inbox::InboxDevice {
            kid: "phone-1".into(),
            public_key: [1; 32],
            label: "phone".into(),
            paired_at_ms: 1,
            revoked_at_ms: None,
        })
        .unwrap();
}

/// macOS keeps the daemon's key in the login Keychain, which a test must not touch.
#[cfg(not(target_os = "macos"))]
#[test]
fn one_command_sets_up_and_a_second_changes_nothing() {
    let machine = Machine::new();
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    for part in [
        "service: latch.service running",
        "agent:   Claude Code now has the latch server",
        "agent:   Codex now has the latch server",
        "agent:   Cursor now has the latch server",
        "inbox:   https://box.tail.ts.net:4732",
        "Code: ",
    ] {
        assert!(said.contains(part), "no '{part}' in: {said}");
    }
    let bin = env!("CARGO_BIN_EXE_latch");
    assert_eq!(
        machine.read("servers-claude"),
        format!("latch -- {bin} mcp serve --agent claude-code\n")
    );
    let port = machine.port();
    assert!(
        machine
            .read("routes")
            .contains(&format!("127.0.0.1:{port}"))
    );

    // The page answers, and only the inbox is there.
    assert!(request(port, "GET /", "").contains("location: /v1/inbox/"));
    assert!(request(port, "GET /v1/meta/pull", "").starts_with("HTTP/1.1 404"));
    let page = request(port, "GET /v1/inbox/", "");
    assert!(
        page.contains(r#"<span id="command">latch inbox</span>"#),
        "{page}"
    );
    let hello = request(port, "POST /v1/inbox/pair", r#"{"start":true}"#);
    assert!(hello.contains("pair_hello"), "{hello}");

    pair_a_phone(&machine.path("home"));
    let before = machine.state();
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    assert!(said.contains("phones:  1 paired"), "{said}");
    assert!(!said.contains("Code: "), "{said}");
    assert_eq!(machine.state(), before);

    let (ok, said) = machine.latch(&["inbox", "unpair", "phone-1"]);
    assert!(ok, "{said}");
    let (ok, said) = machine.latch(&["inbox", "off"]);
    assert!(ok, "{said}");
    assert!(!machine.path("routes").exists());
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[cfg(not(target_os = "macos"))]
#[test]
fn what_is_missing_is_named() {
    let machine = Machine::new();
    let fails = |part: &str| {
        let (ok, said) = machine.latch(&["up", "--setup"]);
        assert!(!ok, "{said}");
        assert!(said.contains(part), "no '{part}' in: {said}");
        assert!(!machine.path("home/.latch/inbox.json").exists(), "{said}");
    };
    std::fs::write(machine.path("no-session"), "").unwrap();
    machine.write("ts", "Stopped");
    fails("no systemd user session");
    std::fs::remove_file(machine.path("no-session")).unwrap();
    fails("Tailscale is not connected. Run: tailscale up");
    machine.write("ts", "Running");
    machine.write("no-https", "");
    fails("Turn on HTTPS certificates");
    std::fs::remove_file(machine.path("no-https")).unwrap();
    // Someone else's route on that port is left alone.
    let theirs =
        r#"{"Web":{"box.tail.ts.net:4732":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:9"}}}}}"#;
    machine.write("routes", theirs);
    fails("publishes something else");
    assert_eq!(machine.read("routes"), theirs);
    std::fs::remove_file(machine.path("bin/tailscale")).unwrap();
    if !Path::new("/usr/bin/tailscale").exists() {
        fails("Tailscale is not installed");
    }

    // An address of the person's own needs no Tailscale.
    let own = ["up", "--setup", "--inbox-url", "https://latch.example.com"];
    let (ok, said) = machine.latch(&own);
    assert!(ok, "{said}");
    assert!(said.contains("Forward it to http://127.0.0.1:"), "{said}");
    let (ok, said) = machine.latch(&["doctor"]);
    assert!(!ok, "{said}");
    assert!(said.contains("no phone is paired"), "{said}");
}

/// Once set up, `latch doctor` names what stopped working since.
#[cfg(not(target_os = "macos"))]
#[test]
fn doctor_notices_a_route_that_went_away() {
    let machine = Machine::new();
    let (ok, said) = machine.latch(&["doctor"]);
    assert!(ok, "{said}");
    assert!(said.contains("inbox:   not set up"), "{said}");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    pair_a_phone(&machine.path("home"));
    for (routes, part) in [
        ("{}", "does not publish https://box.tail.ts.net:4732"),
        (
            &machine.read("routes").replacen(
                '{',
                r#"{"AllowFunnel":{"box.tail.ts.net:4732":true},"#,
                1,
            ),
            "opens https://box.tail.ts.net:4732 to the internet",
        ),
    ] {
        machine.write("routes", routes);
        let (ok, said) = machine.latch(&["doctor"]);
        assert!(!ok, "{said}");
        assert!(said.contains(part), "no '{part}' in: {said}");
        assert!(said.contains("no passkey yet"), "{said}");
        assert!(said.contains("note: no phone gets notifications"), "{said}");
    }
}
