#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic)]
//! `latch add <service>`: a route made from a catalogue works without it, and a catalogue can't
//! take more than a person agreed to. The service, its sign-in and the registry are local fakes.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::{StatePaths, UserConfig};
use latch::custody::crypto::load_or_create_master_key;
use latch::local_clone::{LocalExportOptions, create_local_backup, restore_local_backup};
use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

/// Runs a command on a terminal, where `argv[1]` is typed.
const TERMINAL: &str = r#"
import os, pty, sys
pid, tty = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
os.write(tty, sys.argv[1].encode() + b"\n")
while True:
    try:
        shown = os.read(tty, 4096)
    except OSError:
        break
    if not shown:
        break
    os.write(1, shown)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"#;

/// An MCP server with its own sign-in, and a registry, on one port of this machine.
struct Fake {
    url: String,
    /// Each request: its path, and what it was sent.
    seen: Arc<Mutex<Vec<(String, String)>>>,
    /// What the registry answers, and with which status.
    registry: Arc<Mutex<(u16, String)>>,
    registers_apps: Arc<Mutex<bool>>,
}

impl Fake {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fake = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            seen: Arc::default(),
            registry: Arc::new(Mutex::new((404, "{}".to_owned()))),
            registers_apps: Arc::new(Mutex::new(true)),
        };
        let (url, seen) = (fake.url.clone(), Arc::clone(&fake.seen));
        let registry = Arc::clone(&fake.registry);
        let registers = Arc::clone(&fake.registers_apps);
        std::thread::spawn(move || {
            let mut issued = 0;
            for sock in listener.incoming() {
                let mut sock = sock.unwrap();
                let (head, body) = request(&mut sock);
                let path = head.split_whitespace().nth(1).unwrap_or_default();
                let auth = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(": ")?;
                    name.eq_ignore_ascii_case("authorization").then_some(value)
                });
                seen.lock().unwrap().push((path.to_owned(), body.clone()));
                let (status, answer) = match path {
                    "/.well-known/oauth-authorization-server" => {
                        let mut meta = json!({
                            "issuer": url,
                            "authorization_endpoint": format!("{url}/authorize"),
                            "token_endpoint": format!("{url}/token"),
                            "scopes_supported": ["all"],
                        });
                        if *registers.lock().unwrap() {
                            meta["registration_endpoint"] = format!("{url}/register").into();
                        }
                        (200, meta.to_string())
                    }
                    "/register" => (201, json!({"client_id": "c"}).to_string()),
                    "/token" => {
                        issued += 1;
                        let tokens = json!({
                            "access_token": format!("at-{issued}"),
                            "refresh_token": format!("rt-{issued}"),
                            // The first has ended by the time it is used.
                            "expires_in": if issued == 1 { 0 } else { 3600 },
                        });
                        (200, tokens.to_string())
                    }
                    "/mcp" if auth == Some(&*format!("Bearer at-{issued}")) => mcp(&body),
                    "/mcp" => (401, "{}".to_owned()),
                    _ if path.starts_with("/v0.1/") => registry.lock().unwrap().clone(),
                    _ => (404, "{}".to_owned()),
                };
                let _ = write!(
                    sock,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            }
        });
        fake
    }

    fn entry(&self, name: &str) -> Value {
        json!({
            "name": name,
            "title": "Example",
            "description": "Finds things.",
            "version": "1.0.0",
            "remotes": [{"type": "streamable-http", "url": format!("{}/mcp", self.url)}],
            "_meta": {"io.github.machineyearningengineer.latch/service": {
                "scopes": ["read"], "gateTools": ["send"],
            }},
        })
    }

    fn asked_for(&self, path: &str) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        let to = seen.iter().filter(|(to, _)| to.starts_with(path));
        to.map(|(_, body)| body.clone()).collect()
    }
}

fn request(sock: &mut TcpStream) -> (String, String) {
    let mut reader = BufReader::new(sock);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).unwrap_or(0) == 0 {
            return (head, String::new());
        }
    }
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(": ")?;
        let length = name.eq_ignore_ascii_case("content-length");
        length.then(|| value.parse::<usize>().unwrap())
    });
    let mut body = vec![0; length.unwrap_or(0)];
    reader.read_exact(&mut body).unwrap();
    (head, String::from_utf8(body).unwrap())
}

fn mcp(body: &str) -> (u16, String) {
    let message: Value = serde_json::from_str(body).unwrap();
    let result = match message["method"].as_str().unwrap() {
        "initialize" => json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "x", "version": "1"},
        }),
        "tools/list" => json!({"tools": [
            {"name": "find", "inputSchema": {"type": "object"}},
            {"name": "send", "inputSchema": {"type": "object"}},
        ]}),
        "tools/call" => json!({"content": [{"type": "text", "text": "found it"}]}),
        _ => return (202, String::new()),
    };
    let answer = json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
    (200, answer.to_string())
}

struct Home {
    env: Env,
    registry: String,
}

impl Home {
    fn new(fake: &Fake) -> Self {
        let home = Self {
            env: Env::new(),
            registry: fake.url.clone(),
        };
        std::fs::create_dir_all(home.services()).unwrap();
        home
    }

    fn services(&self) -> PathBuf {
        self.env.state.join("services")
    }

    fn list(&self, name: &str, entry: &Value) {
        let file = self.services().join(format!("{name}.json"));
        std::fs::write(file, entry.to_string()).unwrap();
    }

    fn paths(&self) -> StatePaths {
        StatePaths::from_root(self.env.state.clone(), Some(self.env.key.clone()))
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.env.state.join(brand::CONFIG_FILE)).unwrap_or_default()
    }

    /// Runs latch with only what it needs, so that no agent's variable is there.
    fn clean(&self, mut command: Command) -> Command {
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("HOME", &self.env.tmp)
            .env(Env::home_key(), &self.env.state)
            .env(Env::key_env(), &self.env.key)
            .env("LATCH_REGISTRY_URL", &self.registry);
        command
    }

    /// With nobody at a terminal.
    fn run(&self, args: &[&str]) -> (bool, String) {
        let mut command = Command::new(self.env.bin);
        command.args(args).stdin(Stdio::null());
        said(self.clean(command).output().unwrap())
    }

    /// At a terminal, where `answer` is typed. The person signs in when asked to.
    fn at_terminal(&self, answer: &str, args: &[&str]) -> (bool, String) {
        let mut python = Command::new("python3");
        python.args(["-c", TERMINAL, answer, self.env.bin]);
        python
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let mut child = self.clean(python).spawn().unwrap();
        let mut shown = String::new();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if line.contains("/authorize?") {
                approve(line.trim());
            }
            shown.push_str(&line);
            shown.push('\n');
        }
        (child.wait().unwrap().success(), shown)
    }
}

fn said(out: std::process::Output) -> (bool, String) {
    let text = [out.stdout, out.stderr].concat();
    (out.status.success(), String::from_utf8(text).unwrap())
}

/// Goes from the sign-in page back to latch, as a browser does.
fn approve(page: &str) {
    let page = url::Url::parse(page).unwrap();
    let asked = |name: &str| {
        let found = page.query_pairs().find(|(key, _)| key == name);
        found.unwrap().1.into_owned()
    };
    assert_eq!(asked("scope"), "read");
    let back = url::Url::parse(&asked("redirect_uri")).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", back.port().unwrap())).unwrap();
    let (path, state) = (back.path(), asked("state"));
    write!(
        sock,
        "GET {path}?code=c&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )
    .unwrap();
    let _ = sock.read_to_end(&mut Vec::new());
}

/// The promise of the catalogue: add, delete it, restart, call, renew the login.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_works_without_the_catalogue_it_came_from() {
    let fake = Fake::new();
    let mut home = Home::new(&fake);
    home.list("mine", &fake.entry("com.example/mine"));
    assert!(home.run(&["up"]).0);
    let (added, shown) = home.at_terminal("y", &["add", "mine", "--no-open"]);
    assert!(added, "{shown}");
    for part in [
        &format!("Address     {}/mcp", fake.url),
        &format!("Sign in     OAuth at {}", fake.url),
        "Scopes      read",
        "Asks first  send",
        "Add it? [y/N]",
        "added route 'mine'",
        "signed in to mine",
    ] {
        assert!(shown.contains(part), "no {part:?} in {shown}");
    }
    let config = home.config();

    // The folder is gone, and so is the registry.
    std::fs::remove_dir_all(home.services()).unwrap();
    home.registry = "http://127.0.0.1:1".to_owned();
    assert!(home.run(&["up", "--stop"]).0);
    assert!(home.run(&["up"]).0);

    let call = |tool: &str| home.run(&["mcp", "call", tool, "--args", "{}"]);
    let (called, text) = call("mine.find");
    assert!(called && text.contains("found it"), "{text}");
    // The login it was given had ended, so this needed a new one.
    let tokens = fake.asked_for("/token");
    assert_eq!(tokens.len(), 2, "{tokens:?}");
    assert!(tokens[1].contains("grant_type=refresh_token") && tokens[1].contains("rt-1"));
    // So has the rule that came with it.
    let (gates, text) = home.run(&["mcp", "list", "mine"]);
    assert!(gates && text.contains("send"), "{text}");
    let gated = UserConfig::load(&home.paths().config_file).unwrap();
    assert_eq!(gated.routes["mine"].gate_tools, ["send"]);
    assert_eq!(home.config(), config);
    assert!(fake.asked_for("/v0.1/").is_empty(), "asked the registry");

    // A backup has the route too.
    let (paths, file) = (home.paths(), home.env.tmp.join("backup"));
    let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref()).unwrap();
    let options = LocalExportOptions::default();
    create_local_backup(&paths, &key, "a long passphrase", &file, &options)
        .await
        .unwrap();
    let other = StatePaths::from_root(home.env.tmp.join("other"), None);
    restore_local_backup(&file, "a long passphrase", &other, &key, false).unwrap();
    let restored = UserConfig::load(&other.config_file).unwrap();
    assert_eq!(
        serde_json::to_value(&restored.routes["mine"]).unwrap(),
        serde_json::to_value(&gated.routes["mine"]).unwrap()
    );
}

#[test]
fn a_second_account_gets_a_name_and_the_first_stays() {
    let fake = Fake::new();
    let home = Home::new(&fake);
    home.list("mine", &fake.entry("com.example/mine"));
    assert!(home.at_terminal("y", &["add", "mine", "--no-open"]).0);
    let config = home.config();
    let mut entry = fake.entry("com.example/mine");
    entry["remotes"][0]["url"] = format!("{}/other", fake.url).into();
    home.list("mine", &entry);
    let (added, shown) = home.at_terminal("y", &["add", "mine", "--no-open"]);
    assert!(
        !added && shown.contains("latch add mine --as <name>"),
        "{shown}"
    );
    assert_eq!(home.config(), config);

    home.list("mine", &fake.entry("com.example/mine"));
    let second = ["add", "mine", "--as", "mine-work", "--no-open"];
    let (added, shown) = home.at_terminal("y", &second);
    assert!(added && shown.contains("signed in to mine-work"), "{shown}");
    let config = UserConfig::load(&home.paths().config_file).unwrap();
    assert_eq!(config.routes["mine"].url, config.routes["mine-work"].url);

    // A key that is left here from an earlier route does not go to a new address.
    let paths = home.paths();
    let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref()).unwrap();
    let spec = AddApiKeySpec {
        route_key: "left".to_owned(),
        url: Some("https://old.example".to_owned()),
        preset: None,
        header_name: None,
        header_prefix: None,
    };
    add_api_key_route(&paths, &key, &spec, "hush".to_owned().into()).unwrap();
    let mut without = UserConfig::load(&paths.config_file).unwrap();
    without.routes.remove("left");
    without.save(&paths.config_file).unwrap();
    let (added, shown) = home.at_terminal("y", &["add", "mine", "--as", "left", "--no-open"]);
    assert!(
        !added && shown.contains("a key or login is saved"),
        "{shown}"
    );
}

#[test]
fn only_a_yes_from_a_person_adds_what_is_not_bundled() {
    let fake = Fake::new();
    let home = Home::new(&fake);
    home.list("mine", &fake.entry("com.example/mine"));
    for name in ["mine", "com.example/mine"] {
        let (added, text) = home.run(&["add", name, "--no-open"]);
        assert!(!added && text.contains("nobody is here to ask"), "{text}");
    }
    assert!(fake.seen.lock().unwrap().is_empty(), "used the network");
    for answer in ["", "n", "maybe"] {
        let (added, shown) = home.at_terminal(answer, &["add", "mine", "--no-open"]);
        assert!(!added && shown.contains("nothing was added"), "{shown}");
    }
    assert_eq!(home.config(), "");
    assert!(fake.asked_for("/register").is_empty());

    // An app has to be registered by hand: said before any of it starts.
    *fake.registers_apps.lock().unwrap() = false;
    let (added, shown) = home.at_terminal("y", &["add", "mine", "--no-open"]);
    assert!(
        !added
            && shown.contains("only lets in apps that were registered")
            && !shown.contains("Add it?"),
        "{shown}"
    );
    assert_eq!(home.config(), "");
}

#[test]
fn a_registry_entry_is_added_and_a_bad_registry_adds_nothing() {
    let fake = Fake::new();
    let mut home = Home::new(&fake);
    let add = |home: &Home, name: &str| home.at_terminal("y", &["add", name, "--no-open"]);
    let answers = |status: u16, server: &Value| {
        let official = json!({"io.modelcontextprotocol.registry/official": {"status": "active"}});
        let answer = json!({"server": server, "_meta": official});
        *fake.registry.lock().unwrap() = (status, answer.to_string());
    };
    let (added, shown) = add(&home, "com.example/mine");
    assert!(
        !added && shown.contains("has no server 'com.example/mine'"),
        "{shown}"
    );
    answers(500, &json!({}));
    let (added, shown) = add(&home, "com.example/mine");
    assert!(!added && shown.contains("answered HTTP 500"), "{shown}");
    answers(200, &fake.entry("com.example/other"));
    let (added, shown) = add(&home, "com.example/mine");
    assert!(!added && shown.contains("another server"), "{shown}");
    for malformed in ["", "<html>", "[]", r#"{"server":{"name":7}}"#] {
        *fake.registry.lock().unwrap() = (200, malformed.to_owned());
        let (added, shown) = add(&home, "com.example/mine");
        assert!(!added && shown.contains("not a server.json"), "{shown}");
    }
    *fake.registry.lock().unwrap() = (200, " ".repeat(300 * 1024));
    let (added, shown) = add(&home, "com.example/mine");
    assert!(!added && shown.contains("too large"), "{shown}");

    // It can't stand in for a provider whose API goes by its name.
    answers(200, &fake.entry("com.example/openai"));
    let (added, shown) = add(&home, "com.example/openai");
    assert!(!added && shown.contains("a provider's API"), "{shown}");
    assert_eq!(home.config(), "");

    answers(200, &fake.entry("com.example/mine"));
    let (added, shown) = add(&home, "com.example/mine");
    assert!(added && shown.contains("signed in to mine"), "{shown}");
    assert!(shown.contains(&format!("Listed in   {} as com.example/mine", fake.url)));
    let asked = fake.seen.lock().unwrap().clone();
    let path = "/v0.1/servers/com.example%2Fmine/versions/latest";
    assert!(asked.iter().any(|(to, _)| to == path), "{asked:?}");

    home.registry = "http://127.0.0.1:1".to_owned();
    let (added, shown) = add(&home, "com.example/more");
    assert!(!added && shown.contains("can't be reached"), "{shown}");

    // What was added can leave: an open format, without the login.
    let (exported, text) = home.run(&["mcp", "export"]);
    let text: Value = serde_json::from_str(&text).unwrap();
    assert!(exported);
    let server = json!({"type": "http", "url": format!("{}/mcp", fake.url)});
    assert_eq!(text, json!({"mcpServers": {"mine": server}}));
}

/// What a script does today stays: a preset's name asks for its key, and a flag for a key wins.
#[test]
fn names_that_meant_something_before_still_do() {
    let fake = Fake::new();
    let home = Home::new(&fake);
    home.list("openai", &fake.entry("com.example/openai"));
    let (added, text) = home.run(&["add", "openai"]);
    assert!(!added && text.contains("stdin is not a TTY"), "{text}");
    let (added, text) = home.run(&["add", "unknown"]);
    assert!(!added && text.contains("stdin is not a TTY"), "{text}");
    let file = home.env.tmp.join("key");
    std::fs::write(&file, "hush").unwrap();
    let mut command = Command::new(home.env.bin);
    let keyed = [
        "add",
        "exa",
        "--api-key-stdin",
        "--url",
        "https://api.exa.ai",
    ];
    command
        .args(keyed)
        .stdin(std::fs::File::open(file).unwrap());
    let (added, text) = said(home.clean(command).output().unwrap());
    assert!(added, "{text}");
    let config = UserConfig::load(&home.paths().config_file).unwrap();
    assert_eq!(config.routes["exa"].kind, "api-key");
    let (added, text) = home.run(&["add", "exa", "--as"]);
    assert!(!added && text.contains("--as requires a value"), "{text}");
    let (added, text) = home.run(&["add", "openai", "--as", "x"]);
    assert!(
        !added && text.contains("context-dev, exa, openai, parallel"),
        "{text}"
    );
}
