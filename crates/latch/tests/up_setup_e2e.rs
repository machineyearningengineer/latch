// macOS keeps the daemon's key in the login Keychain, which a test must not touch.
#![cfg(not(target_os = "macos"))]
#![allow(clippy::unwrap_used)]
//! Real-binary checks of `latch up --setup`: one command sets a machine up, a second changes
//! nothing, and what is missing is named. Commands on a `PATH` of their own stand in for
//! Tailscale, the service manager and the agents, so nothing here reaches this machine's.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, PoisonError};

use latch::store::Store;
use latch::store::inbox::Cursor;
use serde_json::Value;

/// Tailscale: `$S/ts` holds its state, `$S/routes` what it serves, `$S/log` every change.
const TAILSCALE: &str = r#"#!/bin/sh
S=${0%/bin/*}
echo 'Warning: client version "2" != tailscaled server version "1"' >&2
case "$1 $2" in
  "status --json") printf '{"BackendState":"%s","Self":{"DNSName":"%s.tail.ts.net."}}' "$(cat "$S/ts")" "$(cat "$S/host")" ;;
  "serve status") [ ! -f "$S/routes" ] || cat "$S/routes" ;;
  "serve --bg")
    echo "$*" >> "$S/log"
    [ ! -f "$S/not-operator" ] || { echo "Access denied: serve config denied" >&2; exit 1; }
    [ ! -f "$S/no-https" ] || { echo "Serve is not enabled on your tailnet"; exit 1; }
    port=${3#--https=}
    printf '{"TCP":{"%s":{"HTTPS":true}},"Web":{"%s.tail.ts.net:%s":{"Handlers":{"/":{"Proxy":"%s"}}}}}' "$port" "$(cat "$S/host")" "$port" "$4" > "$S/routes" ;;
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
    [ ! -f "$S/active" ] || exit 0
    : > "$S/active"
    # A session of its own: the daemon outlives the terminal, as a service does.
    setsid "$LATCH_BIN" up --foreground >/dev/null 2>&1 & echo $! > "$S/pid" ;;
  *daemon-reload*) cp "$S/home/.config/systemd/user/latch.service" "$S/loaded" ;;
  *stop*|unload*)
    [ ! -f "$S/loaded" ] || cp "$S/loaded" "$S/loaded-at-stop"
    echo "$*" >> "$S/log"; rm -f "$S/active"
    [ -f "$S/slow-stop" ] || { kill "$(cat "$S/pid")"; exit; }
    # As launchd: back at once. The old daemon answers pings for a while, but takes no command.
    rm "$S/home/.latch/ctl.sock"
    { sleep 1; kill "$(cat "$S/pid")"; } & ;;
esac
"#;

/// Whether the person's services outlive their last session. `no-linger` refuses to change it.
const LOGINCTL: &str = r#"#!/bin/sh
S=${0%/bin/*}
case "$*" in
  show-user*) echo "Linger=$(cat "$S/linger")" ;;
  *enable-linger*) [ ! -f "$S/no-linger" ] && printf yes > "$S/linger" ;;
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

/// The inbox's port is the machine's, so one test at a time.
static PORT: Mutex<()> = Mutex::new(());

/// Browser Relay: `$S/relay` holds its answer, `$S/relay-on` whether it is on and `$S/relay-key`
/// whether it ever ran. An older one knows no `--latch`.
const RELAY: &str = r#"#!/bin/sh
S=${0%/bin/*}
[ -f "$S/relay" ] || { echo "up takes only --session" >&2; exit 1; }
[ "$1 $2" = "up --latch" ] && [ ${#3} = 43 ] || exit 1
if [ "$4" = --check ]; then
  key=null; origin=null; on=false
  [ ! -f "$S/relay-key" ] || key=$(sed 's/.*"host_key":\("[^"]*"\).*/\1/' "$S/relay")
  [ ! -f "$S/relay-on" ] || { on=true; origin=$(sed 's/.*"origin":\("[^"]*"\).*/\1/' "$S/relay"); }
  does='"turn on the action policy","put latch in charge"'
  undo='"browser-relay latch off","browser-relay policy off","browser-relay down"'
  [ $on = false ] || { does=; undo=; }
  echo "{\"host_key\":$key,\"origin\":$origin,\"on\":$on,\"does\":[$does],\"undo\":[$undo]}"
  exit
fi
: > "$S/relay-on"; : > "$S/relay-key"
echo "the policy is on" >&2
echo called >> "$S/relay-log"
cp "$S/home/.latch/config.toml" "$S/config-then"
cat "$S/relay"
"#;

struct Machine {
    dir: tempfile::TempDir,
    _port: MutexGuard<'static, ()>,
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let machine = Self {
            dir,
            _port: PORT.lock().unwrap_or_else(PoisonError::into_inner),
        };
        std::fs::create_dir_all(machine.path("bin")).unwrap();
        std::fs::create_dir_all(machine.path("home/.cursor")).unwrap();
        machine.write("ts", "Running");
        machine.write("host", "box");
        machine.write("linger", "yes");
        // The managers clear the environment, so the binary's path is written into them.
        let manager = MANAGER.replace("$LATCH_BIN", env!("CARGO_BIN_EXE_latch"));
        for (name, script) in [
            ("tailscale", TAILSCALE),
            ("systemctl", &manager),
            ("launchctl", &manager),
            ("loginctl", LOGINCTL),
            ("claude", AGENT),
            ("codex", AGENT),
        ] {
            let path = machine.path("bin").join(name);
            std::fs::write(&path, script).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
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
        self.latch_with(args, &[])
    }

    fn latch_with(&self, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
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
            .env("LATCH_NO_OPEN", "1")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        stdout.extend(stderr);
        (
            status.success(),
            String::from_utf8_lossy(&stdout).into_owned(),
        )
    }

    /// The same at a terminal, as a person runs it: one stream, with everything in order.
    fn at_terminal(&self, env: &[(&str, &str)]) -> (bool, String) {
        self.at_terminal_with("", env)
    }

    fn at_terminal_with(&self, redirect: &str, env: &[(&str, &str)]) -> (bool, String) {
        let bin = env!("CARGO_BIN_EXE_latch");
        let out = Command::new("/usr/bin/script")
            .args(["-qec", &format!("{bin} up --setup {redirect}"), "/dev/null"])
            .stdin(std::process::Stdio::null())
            .env_clear()
            .env("HOME", self.path("home"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("LATCH_HTTP_PORT", "0")
            .env("LATCH_NO_OPEN", "1")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).replace('\r', "");
        (out.status.success(), said)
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

    // MCP servers start from the service as they do from the person's shell.
    let unit = machine.read("home/.config/systemd/user/latch.service");
    let path = format!("Environment=\"PATH={}:", machine.path("bin").display());
    assert!(unit.contains(&path), "{unit}");

    // Again, from a shell with another PATH.
    pair_a_phone(&machine.path("home"));
    let before = machine.state();
    let path = format!("{}:/bin:/usr/bin", machine.path("bin").display());
    let (ok, said) = machine.latch_with(&["up", "--setup"], &[("PATH", &path)]);
    assert!(ok, "{said}");
    assert!(said.contains("phones:  1 paired"), "{said}");
    assert!(!said.contains("Code: "), "{said}");
    assert_eq!(machine.state(), before);

    // A service from before latch kept the PATH is written again, and restarted once.
    let unit_file = "home/.config/systemd/user/latch.service";
    let old: String = unit
        .lines()
        .filter(|l| !l.starts_with("Environment="))
        .map(|l| format!("{l}\n"))
        .collect();
    machine.write(unit_file, &old);
    let pid = machine.read("pid");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    assert_eq!(machine.read(unit_file), unit);
    assert_ne!(machine.read("pid"), pid);

    let (ok, said) = machine.latch(&["inbox", "unpair", "phone-1"]);
    assert!(ok, "{said}");
    let (ok, said) = machine.latch(&["inbox", "off"]);
    assert!(ok, "{said}");
    assert!(!machine.path("routes").exists());
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}

/// A service that is still stopping when it is asked to shut down is replaced all the same.
#[test]
fn a_service_that_stops_slowly_is_replaced() {
    let machine = Machine::new();
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    let unit_file = "home/.config/systemd/user/latch.service";
    machine.write(unit_file, "[Service]\n");
    machine.write("loaded", "[Service]\n");
    machine.write("slow-stop", "");
    let pid = machine.read("pid");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    assert!(said.contains("service: latch.service running"), "{said}");
    assert!(machine.path("active").exists(), "{said}");
    assert_ne!(machine.read("pid"), pid);
    // systemd stopped it by the unit as it is now, with the time that one gives.
    assert_eq!(machine.read("loaded-at-stop"), machine.read(unit_file));
    std::fs::remove_file(machine.path("slow-stop")).unwrap();
}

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
    machine.write("not-operator", "");
    fails("sudo tailscale set --operator=$USER");
    std::fs::remove_file(machine.path("not-operator")).unwrap();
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

    // A service would not see this variable, so it would run with another key.
    let key = machine.path("key").display().to_string();
    machine.write("key", &"ab".repeat(32));
    let (ok, said) = machine.latch(&["up", "--stop"]);
    assert!(ok, "{said}");
    let state = machine.state();
    let (ok, said) = machine.latch_with(&["up", "--setup"], &[("LATCH_MASTER_KEY_FILE", &key)]);
    assert!(
        !ok && said.contains("LATCH_MASTER_KEY_FILE is set"),
        "{said}"
    );
    assert_eq!(machine.state(), state);

    // An address of the person's own needs no Tailscale.
    let own = ["up", "--setup", "--inbox-url", "https://latch.example.com"];
    let (ok, said) = machine.latch(&own);
    assert!(ok, "{said}");
    assert!(said.contains("Forward it to http://127.0.0.1:"), "{said}");
    let (ok, said) = machine.latch(&["doctor"]);
    assert!(!ok, "{said}");
    assert!(said.contains("no phone is paired"), "{said}");
}

const NOTICE: &str = "This is about to:";

/// Relay's answer to `up --latch`.
fn relay_says(origin: &str, pair: &str, restart: bool) -> String {
    use base64::Engine as _;
    let host = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key();
    let host = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(host.to_bytes());
    format!(r#"{{"host_key":"{host}","origin":"{origin}","pair":{pair},"restart":{restart}}}"#)
}

fn with_relay() -> Machine {
    use std::os::unix::fs::PermissionsExt as _;
    let machine = Machine::new();
    let program = machine.path("bin/browser-relay");
    std::fs::write(&program, RELAY).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    machine.write("home/.latch/config.toml", "[defaults]\n");
    machine
}

const VIEWER: &str = "https://box.tail.ts.net";
/// Doctor does not count it as something to fix.
const ON_ITS_OWN: &str = "  note: Browser Relay is not behind latch";

/// Browser Relay goes behind latch's one server, after the person is told, and what they took
/// back stays so.
#[test]
fn the_browser_comes_with_it() {
    let machine = with_relay();
    let config = "home/.latch/config.toml";
    let (ok, said) = machine.at_terminal(&[]);
    assert!(!ok && said.contains("If it is an older version"), "{said}");
    assert!(!machine.read(config).contains("routes"), "{said}");
    // One that doesn't answer may be behind latch, so it is not called on its own.
    for args in [&["up", "--setup"][..], &["doctor"]] {
        let (ok, said) = machine.latch(args);
        assert!(!ok && said.contains("If it is an older version"), "{said}");
        assert!(!said.contains("not behind latch"), "{said}");
    }

    let link = r#""https://box.tail.ts.net/#once""#;
    machine.write("relay", &relay_says(VIEWER, link, false));
    let (ok, said) = machine.at_terminal(&[]);
    assert!(ok, "{said}");
    // The notice comes before Relay is asked for anything, and latch changes nothing until then.
    let notice = said.find(NOTICE).unwrap();
    assert!(notice < said.find("the policy is on").unwrap(), "{said}");
    assert!(!machine.read("config-then").contains("routes"));
    for part in [
        "turn on the action policy",
        "put latch in charge",
        "for 30 days: claude-code, codex, cursor\n",
        "latch browser revoke agent codex\n",
        "browser-relay latch off\n",
        "browser-relay policy off\n",
        "browser-relay down\n",
    ] {
        assert!(said.contains(part), "no '{part}' in: {said}");
    }
    assert!(
        !said.contains("#once"),
        "the link goes to the phone only: {said}"
    );
    let routes = machine.read(config);
    let program = machine.path("bin/browser-relay");
    for part in ["lease_channel = true", &program.display().to_string()] {
        assert!(routes.contains(part), "no '{part}' in: {routes}");
    }
    assert!(
        machine
            .read("home/.latch/inbox.json")
            .contains(r#""viewer": "https://box.tail.ts.net""#)
    );

    // Again, once a phone is paired: nothing changes, it is quiet, and a revoked agent stays out.
    pair_a_phone(&machine.path("home"));
    let (ok, said) = machine.latch(&["browser", "revoke", "agent", "codex"]);
    assert!(ok, "{said}");
    machine.write("relay", &relay_says(VIEWER, "null", false));
    let before = (machine.state(), machine.read(config));
    for (ok, said) in [machine.at_terminal(&[]), machine.latch(&["up", "--setup"])] {
        assert!(ok, "{said}");
        assert!(said.contains("codex may not use it any more"), "{said}");
        assert!(!said.contains(NOTICE), "{said}");
    }
    assert_eq!((machine.state(), machine.read(config)), before);

    // The machine's new name reaches Relay only in a terminal, so a script and doctor say that.
    machine.write("host", "new");
    for args in [&["up", "--setup"][..], &["doctor"]] {
        let (ok, said) = machine.latch(args);
        assert!(
            !ok && said.contains("have no link to the viewer. In a terminal"),
            "{said}"
        );
    }

    // An address that is not this machine's own is never taken from Relay.
    let link = r#""https://elsewhere.test/#once""#;
    machine.write("relay", &relay_says("https://elsewhere.test", link, true));
    let (ok, said) = machine.at_terminal(&[]);
    assert!(!ok && said.contains("restart it to finish"), "{said}");
    assert!(said.contains("have no link"), "{said}");
    assert!(!said.contains("paired with the viewer"), "{said}");
    assert!(!machine.read("home/.latch/inbox.json").contains("viewer"));
}

/// Nobody reads the notice in a script or an agent's shell, so the browser stays as it is there.
#[test]
fn the_browser_waits_for_a_person_who_can_read_the_notice() {
    let machine = with_relay();
    let config = "home/.latch/config.toml";
    std::fs::remove_dir(machine.path("home/.cursor")).unwrap();
    machine.write("relay", &relay_says(VIEWER, "null", false));
    // Relay on its own is as the person has it, so nothing is missing.
    let off = |(ok, said): (bool, String), missing: bool, what: &str| {
        assert!(ok != missing && said.contains(what), "{said}");
        assert!(
            said.contains("In a terminal, run: latch up --setup"),
            "{said}"
        );
        assert!(!said.contains(NOTICE), "{said}");
        // The rest of setup is done.
        assert!(
            said.contains("inbox:   https://box.tail.ts.net:4732"),
            "{said}"
        );
    };
    let first = "Browser Relay is not behind latch";
    off(machine.latch(&["up", "--setup"]), false, first);
    off(machine.at_terminal(&[("CLAUDECODE", "1")]), false, first);
    let (_, said) = machine.latch(&["doctor"]);
    assert!(said.contains(ON_ITS_OWN), "{said}");
    assert!(!machine.path("relay-log").exists());
    assert!(!machine.read(config).contains("routes"));

    let (ok, said) = machine.at_terminal(&[]);
    assert!(
        ok && said.contains("for 30 days: claude-code, codex\n"),
        "{said}"
    );

    // An agent that came later is told of too, or not let in.
    std::fs::create_dir(machine.path("home/.cursor")).unwrap();
    let asked = machine.read("relay-log");
    off(
        machine.latch(&["up", "--setup"]),
        true,
        "cursor may not use the browser yet",
    );
    assert_eq!(machine.read("relay-log"), asked);
    let (ok, said) = machine.at_terminal(&[]);
    assert!(ok && said.contains("for 30 days: cursor\n"), "{said}");
    assert!(!said.contains("turn on the action policy"), "{said}");
    let (ok, said) = machine.at_terminal(&[]);
    assert!(ok && !said.contains(NOTICE), "{said}");
}

/// What the person turned off or untrusted is not turned on again without telling them who gets in.
#[test]
fn a_browser_that_was_turned_off_is_told_of_again() {
    let machine = with_relay();
    let config = "home/.latch/config.toml";
    machine.write("relay", &relay_says(VIEWER, "null", false));
    let (ok, said) = machine.at_terminal(&[]);
    assert!(ok, "{said}");
    let asked = machine.read("relay-log");

    std::fs::remove_file(machine.path("relay-on")).unwrap();
    let (ok, said) = machine.latch(&["doctor"]);
    assert!(
        !ok && said.contains("agents do not reach it through latch"),
        "{said}"
    );
    // Its standard error goes to a file, so nobody reads the notice.
    let file = machine.path("err").display().to_string();
    let (ok, said) = machine.at_terminal_with(&format!("2> {file}"), &[]);
    assert!(
        !ok && said.contains("browser control is not turned on"),
        "{said}"
    );
    assert!(!machine.read("err").contains(NOTICE));
    assert_eq!(machine.read("relay-log"), asked);
    let (ok, said) = machine.at_terminal(&[]);
    assert!(ok && said.contains(NOTICE), "{said}");
    assert!(said.contains("codex (30 days left)"), "{said}");
    assert!(!said.contains("for 30 days:"), "{said}");

    // Relay moved, so the route's command is gone.
    let program = machine.path("bin/browser-relay").display().to_string();
    let routes = machine.read(config);
    machine.write(config, &routes.replace(&program, "/gone/browser-relay"));
    let (ok, said) = machine.at_terminal(&[]);
    assert!(ok && said.contains(NOTICE), "{said}");
    assert_eq!(machine.read(config), routes);

    // Its route is gone, as after a run that stopped before its last step, and Relay still leaves
    // its decisions to latch.
    machine.write(config, "[defaults]\n");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(
        !ok && said.contains("browser control is not turned on"),
        "{said}"
    );
    let (ok, said) = machine.latch(&["doctor"]);
    assert!(
        !ok && said.contains("agents do not reach it through latch"),
        "{said}"
    );
    // With Relay's part of the notice's undo done too, it is on its own.
    std::fs::remove_file(machine.path("relay-on")).unwrap();
    let (_, said) = machine.latch(&["doctor"]);
    assert!(said.contains(ON_ITS_OWN), "{said}");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok && !machine.read(config).contains("routes"), "{said}");
    machine.write(config, &routes);
    machine.write("relay-on", "");

    // An address of the person's own leaves the viewer where it is.
    let own = ["up", "--setup", "--inbox-url", "https://latch.example.com"];
    let (ok, said) = machine.latch(&own);
    assert!(ok && !said.contains("have no link"), "{said}");
    let inbox = "home/.latch/inbox.json";
    let viewer = r#""viewer": "https://box.tail.ts.net""#;
    assert!(machine.read(inbox).contains(viewer));
    let kept = machine.read(inbox);
    // Tailscale is off for now, so nothing says that the name is another.
    machine.write("ts", "Stopped");
    let (ok, said) = machine.latch(&own);
    assert!(ok && machine.read(inbox) == kept, "{said}");
    machine.write("ts", "Running");
    // Not if the machine has another name by now: the old address leads nowhere. That holds as the
    // inbox moves, and later when it stays where it is, named again or not.
    let moving = kept
        .replace("https://latch.example.com", "https://box.tail.ts.net:4732")
        .replace(r#""served": false"#, r#""served": true"#);
    machine.write("host", "new");
    for (before, args) in [(&moving, &own[..]), (&kept, &own), (&kept, &own[..2])] {
        machine.write(inbox, before);
        let (ok, said) = machine.latch(args);
        assert!(!ok && said.contains("have no link"), "{said}");
        assert!(!machine.read(inbox).contains("viewer"), "{said}");
    }
    // One the person set is theirs, unless it has this machine's old name.
    for (theirs, stays) in [
        ("https://viewer.example.com", true),
        ("https://box.tail.ts.net:8443", false),
        ("https://new.tail.ts.net:8443", true),
    ] {
        machine.write(inbox, &kept.replace("https://box.tail.ts.net", theirs));
        let (ok, said) = machine.latch(&own);
        assert_eq!(
            (ok, machine.read(inbox).contains(theirs)),
            (stays, stays),
            "{said}"
        );
    }
    machine.write("host", "box");
    machine.write(inbox, &kept);

    pair_a_phone(&machine.path("home"));
    let (ok, said) = machine.latch(&["inbox", "unpair", "phone-1"]);
    assert!(
        ok && said.contains("browser-relay revoke --device"),
        "{said}"
    );

    let store = Store::open(&machine.path("home/.latch/state.db")).unwrap();
    let kid = store.relay_hosts().unwrap().remove(0).kid;
    drop(store);
    let (ok, said) = machine.latch(&["browser", "untrust", &kid]);
    assert!(ok, "{said}");
    let asked = machine.read("relay-log");
    for (ok, said) in [machine.at_terminal(&[]), machine.latch(&["doctor"])] {
        assert!(
            !ok && said.contains("Browser Relay was untrusted"),
            "{said}"
        );
        assert!(!said.contains(NOTICE), "{said}");
    }
    assert_eq!(machine.read("relay-log"), asked);
}

/// The address follows the machine: a new name, or one of the person's own.
#[test]
fn an_address_that_moves_leaves_no_route_behind() {
    let machine = Machine::new();
    machine.write("linger", "no");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    assert!(said.contains("keeps running after you log out"), "{said}");
    assert_eq!(machine.read("linger"), "yes");

    machine.write("host", "new");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    assert!(
        said.contains("inbox:   https://new.tail.ts.net:4732"),
        "{said}"
    );
    assert!(machine.read("routes").contains("new.tail.ts.net:4732"));

    machine.write("linger", "no");
    machine.write("no-linger", "");
    let own = ["up", "--setup", "--inbox-url", "https://latch.example.com"];
    let (ok, said) = machine.latch(&own);
    assert!(
        !ok && said.contains("sudo loginctl enable-linger"),
        "{said}"
    );
    assert!(
        said.contains("inbox:   https://latch.example.com"),
        "{said}"
    );
    assert!(
        !machine.path("routes").exists(),
        "latch's own route is gone"
    );
    // On a desktop the session lasts as long as the person needs it.
    let (ok, said) = machine.latch_with(&["up", "--setup"], &[("WAYLAND_DISPLAY", "wayland-1")]);
    assert!(ok, "{said}");
}

/// Once set up, `latch doctor` names what stopped working since.
#[test]
fn doctor_notices_a_route_that_went_away() {
    let machine = Machine::new();
    let (ok, said) = machine.latch(&["doctor"]);
    assert!(ok, "{said}");
    assert!(said.contains("inbox:   not set up"), "{said}");
    let (ok, said) = machine.latch(&["up", "--setup"]);
    assert!(ok, "{said}");
    pair_a_phone(&machine.path("home"));
    // Someone removed the server from an agent.
    machine.write("servers-codex", "");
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
        assert!(said.contains("note: Codex has no latch server"), "{said}");
        assert!(!said.contains("Claude Code has no"), "{said}");
        assert!(said.contains("no passkey yet"), "{said}");
        assert!(said.contains("note: no phone gets notifications"), "{said}");
    }
}
