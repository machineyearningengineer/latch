#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic)]
//! `latch add <service>`: a route made from a catalogue works without it, and a catalogue can't
//! take more than a person agreed to. The service, its sign-in and the registry are local fakes.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::{StatePaths, UserConfig};
use latch::custody::crypto::load_or_create_master_key;
use latch::custody::oauth::now_unix_ms;
use latch::local_clone::{LocalExportOptions, create_local_backup, restore_local_backup};
use latch::store::Store;
use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;
#[path = "support/catalogue_elsewhere.rs"]
mod elsewhere;
#[path = "support/home.rs"]
mod machines;
#[path = "support/paired.rs"]
mod paired;

/// Runs a command on a terminal, where `argv[1]` is typed.
const TERMINAL: &str = r#"
import os, pty, select, subprocess, sys
# This end keeps the terminal open, so that nothing is lost when the command ends.
tty, its = pty.openpty()
run = subprocess.Popen(sys.argv[2:], stdin=its, stdout=its, stderr=its, start_new_session=True)
os.write(tty, sys.argv[1].encode() + b"\n")
while True:
    ended = run.poll() is not None
    if select.select([tty], [], [], 0.05)[0]:
        os.write(1, os.read(tty, 4096))
    elif ended:
        break
sys.exit(run.returncode)
"#;

/// An MCP server with its own sign-in, and a registry, on one port of this machine.
struct Fake {
    url: String,
    /// Each request: its path, and what it was sent.
    seen: Arc<Mutex<Vec<(String, String)>>>,
    /// What the registry answers, and with which status.
    registry: Arc<Mutex<(u16, String)>>,
    registers_apps: Arc<Mutex<bool>>,
    /// What to say otherwise about the sign-in, one for each time it is asked.
    says: Arc<Mutex<VecDeque<Value>>>,
    /// The status of what it says about the sign-in.
    metadata: Arc<Mutex<u16>>,
    /// What it calls itself, one for each time it is asked, and nothing after that.
    names: Arc<Mutex<VecDeque<String>>>,
    /// It lets in anybody.
    open: Arc<Mutex<bool>>,
}

impl Fake {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fake = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            seen: Arc::default(),
            registry: Arc::new(Mutex::new((404, "{}".to_owned()))),
            registers_apps: Arc::new(Mutex::new(true)),
            says: Arc::default(),
            names: Arc::default(),
            metadata: Arc::new(Mutex::new(200)),
            open: Arc::default(),
        };
        let (url, seen) = (fake.url.clone(), Arc::clone(&fake.seen));
        let registry = Arc::clone(&fake.registry);
        let registers = Arc::clone(&fake.registers_apps);
        let (says, names) = (Arc::clone(&fake.says), Arc::clone(&fake.names));
        let (metadata, open) = (Arc::clone(&fake.metadata), Arc::clone(&fake.open));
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
                let name = || names.lock().unwrap().pop_front();
                let (status, answer) = match path {
                    "/.well-known/oauth-protected-resource/mcp" => match name() {
                        Some(name) => {
                            let meta = json!({"resource": name, "authorization_servers": [url]});
                            (200, meta.to_string())
                        }
                        None => (404, "{}".to_owned()),
                    },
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
                        let other = says.lock().unwrap().pop_front();
                        for (key, value) in other.iter().flat_map(|o| o.as_object().unwrap()) {
                            meta[key] = value.clone();
                        }
                        (*metadata.lock().unwrap(), meta.to_string())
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
                    "/mcp" | "/tools" | "/tools/"
                        if auth == Some(&*format!("Bearer at-{issued}")) =>
                    {
                        mcp(&body)
                    }
                    "/mcp" | "/tools" | "/tools/" if *open.lock().unwrap() => mcp(&body),
                    "/mcp" | "/tools" | "/tools/" => (401, "{}".to_owned()),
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
    /// The person turns the sign-in down.
    declines: bool,
}

impl Home {
    fn new(fake: &Fake) -> Self {
        let home = Self {
            env: Env::new(),
            registry: fake.url.clone(),
            declines: false,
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
            .env("LATCH_REGISTRY_URL", &self.registry)
            .env("LATCH_NO_OPEN", "1");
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
        // It would open the browser of whoever runs the test.
        assert!(args.contains(&"--no-open"), "{args:?}");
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
            if line.trim().starts_with("http") && line.contains("/authorize?") {
                answer_sign_in(line.trim(), self.declines);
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
fn answer_sign_in(page: &str, declines: bool) {
    let page = url::Url::parse(page).unwrap();
    let asked = |name: &str| {
        let found = page.query_pairs().find(|(key, _)| key == name);
        found.unwrap().1.into_owned()
    };
    let back = url::Url::parse(&asked("redirect_uri")).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", back.port().unwrap())).unwrap();
    let (path, state) = (back.path(), asked("state"));
    let answer = if declines {
        "error=access_denied"
    } else {
        "code=c"
    };
    // At once, as latch reads it once.
    let request = format!("GET {path}?{answer}&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    sock.write_all(request.as_bytes()).unwrap();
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
        "&scope=read&",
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
    // Each names the command that stores a key, not the other.
    for args in [&["add", "exa", "--no-open"][..], &["login", "exa"]] {
        let (done, text) = home.run(args);
        let says = text.contains("latch add exa --api-key-stdin --url <address>");
        assert!(!done && says && !text.contains("latch login"), "{text}");
    }
    let (added, text) = home.run(&["add", "exa", "--as"]);
    assert!(!added && text.contains("--as requires a value"), "{text}");
    let (added, text) = home.run(&["add", "openai", "--as", "x"]);
    assert!(
        !added && text.contains("context-dev, exa, openai, parallel"),
        "{text}"
    );
}

/// The server is asked once about its sign-in, and the login goes where the person was told.
#[test]
fn what_a_person_agrees_to_is_what_happens() {
    let fake = Fake::new();
    let home = Home::new(&fake);
    let mut entry = fake.entry("com.example/mine");
    entry["_meta"] = json!({});
    home.list("mine", &entry);
    let add =
        |args: &[&str]| home.at_terminal("y", &[&["add", "mine", "--no-open"], args].concat());
    let of = |path: &str| format!("{}{path}", fake.url);
    for (says, why) in [
        (
            json!({"authorization_endpoint": of("/authorize?scope=write")}),
            "another sign-in request in it",
        ),
        (
            json!({"authorization_endpoint": of("/authorize?request_uri=x")}),
            "another sign-in request in it",
        ),
        (
            json!({"authorization_endpoint": "https://xn--xa-hlc.ai/a"}),
            "can look like others",
        ),
        (
            json!({"authorization_endpoint": "javascript:alert(1)"}),
            "does not use HTTPS",
        ),
        (
            json!({"token_endpoint": "http://evil.example/token"}),
            "does not use HTTPS",
        ),
        (
            json!({"token_endpoint": of("/a/../token")}),
            "not written the way it is used",
        ),
        (
            json!({"registration_endpoint": "https://u:p@evil.example/"}),
            "a user name",
        ),
        (
            json!({"scopes_supported": vec!["a-rather-long-scope"; 100]}),
            "more scopes than can be shown",
        ),
        (
            json!({"scopes_supported": ["a\u{1b}[2K"]}),
            "a scope that is not valid",
        ),
        // Too large to be read at all.
        (
            json!({"more": "x".repeat(300 * 1024)}),
            "could not discover",
        ),
    ] {
        fake.says.lock().unwrap().push_back(says);
        let (added, shown) = add(&[]);
        assert!(!added && shown.contains(why), "no {why:?} in {shown}");
        assert!(!shown.contains("Add it?"), "{shown}");
        assert_eq!(home.config(), "");
    }

    let other = json!({
        "authorization_endpoint": of("/authorize?other"),
        "token_endpoint": of("/other"),
        "scopes_supported": ["all", "admin"],
    });
    // The part of the request that latch sends may be there, and is sent once.
    let first = json!({
        "authorization_endpoint": of("/authorize?response_type=code"),
        "registration_endpoint": of("/register").replace("127.0.0.1", "localhost"),
    });
    fake.says.lock().unwrap().extend([first, other]);
    let (added, shown) = add(&[]);
    assert!(added && shown.contains("Scopes      all\n"), "{shown}");
    let (_, link) = shown.split_once("Sign in to mine:").unwrap();
    assert_eq!(link.matches("response_type=").count(), 1, "{shown}");
    let port = fake.url.rsplit(':').next().unwrap();
    let registers = format!("Registers   latch as an app at http://localhost:{port}\n");
    assert!(shown.contains(&registers), "{shown}");
    assert!(
        shown.contains("  Name        Example\n  About       Finds things.\n"),
        "{shown}"
    );
    assert!(
        shown.contains("/authorize?response_type=") && shown.contains("&scope=all&"),
        "{shown}"
    );
    assert_eq!(fake.asked_for("/token").len(), 1);
    assert!(fake.asked_for("/other").is_empty());
    fake.says.lock().unwrap().clear();

    // All of it, or none of it: either is said, and asked for as it is.
    for (name, scopes, said, asked) in [
        ("all-of-it", json!(["*"]), "* (all permissions", "&scope=*&"),
        ("none-of-it", json!([]), "none asked for", "&state="),
    ] {
        entry["_meta"] =
            json!({"io.github.machineyearningengineer.latch/service": {"scopes": scopes}});
        home.list("mine", &entry);
        let (added, shown) = add(&["--as", name]);
        let (before, after) = shown.split_once("Add it?").unwrap();
        assert!(
            added && before.contains(said) && after.contains(asked),
            "{shown}"
        );
        assert_eq!(
            after.contains("scope="),
            asked.contains("scope="),
            "{shown}"
        );
    }
}

#[test]
fn a_sign_in_that_can_not_be_found_is_not_taken_for_none() {
    let fake = Fake::new();
    let home = Home::new(&fake);
    let add = |latch: Value| {
        let mut entry = fake.entry("com.example/mine");
        entry["_meta"] = json!({"io.github.machineyearningengineer.latch/service": latch});
        home.list("mine", &entry);
        home.at_terminal("y", &["add", "mine", "--no-open"])
    };
    // (lets in anybody, the metadata's status, latch's part of the entry)
    for (open, status, latch) in [
        (false, 404, json!({})),
        (false, 404, json!({"scopes": ["read"]})),
        (true, 404, json!({"scopes": ["read"]})),
        (true, 404, json!({"signIn": "oauth"})),
        (true, 302, json!({})),
        (true, 500, json!({})),
        (true, 429, json!({})),
    ] {
        *fake.open.lock().unwrap() = open;
        *fake.metadata.lock().unwrap() = status;
        let (added, shown) = add(latch.clone());
        assert!(
            !added && shown.contains("Nothing was added"),
            "{open} {status} {latch}: {shown}"
        );
        assert_eq!(home.config(), "");
    }
    *fake.open.lock().unwrap() = true;
    *fake.metadata.lock().unwrap() = 404;
    let (added, shown) = add(json!({}));
    assert!(added && shown.contains("Sign in     none"), "{shown}");
    let config = UserConfig::load(&home.paths().config_file).unwrap();
    assert_eq!(config.routes["mine"].kind, "http");
}

#[test]
fn a_sign_in_that_was_not_finished_is_carried_on() {
    let fake = Fake::new();
    let mut home = Home::new(&fake);
    home.list("mine", &fake.entry("com.example/mine"));
    let add = |home: &Home| home.at_terminal("y", &["add", "mine", "--no-open"]);
    let pending = |home: &Home| -> i64 {
        let db = rusqlite::Connection::open(home.paths().db_file).unwrap();
        let count = "SELECT COUNT(*) FROM oauth_pending";
        db.query_row(count, [], |row| row.get(0)).unwrap()
    };
    home.declines = true;
    let (added, shown) = add(&home);
    assert!(
        !added && shown.contains("run the same command again"),
        "{shown}"
    );
    assert_eq!(pending(&home), 0);
    let config = home.config();

    // Another address under the same name is another route.
    let mut entry = fake.entry("com.example/mine");
    entry["remotes"][0]["url"] = format!("{}/other", fake.url).into();
    home.list("mine", &entry);
    let (added, shown) = add(&home);
    assert!(
        !added && shown.contains("there is a route 'mine' already"),
        "{shown}"
    );
    home.list("mine", &fake.entry("com.example/mine"));

    // One that was cut short has left this.
    let store = Store::open(&home.paths().db_file).unwrap();
    store
        .put_oauth_pending("cut-short", "mine", b"x", now_unix_ms() - 1)
        .unwrap();
    home.declines = false;
    // It names all of its server, and only once.
    fake.names.lock().unwrap().push_back(fake.url.clone());
    let (added, shown) = add(&home);
    let access = format!("  Access to   {}\n", fake.url);
    assert!(shown.contains(&access), "{shown}");
    assert!(
        added && shown.contains("added before and not signed in"),
        "{shown}"
    );
    assert!(
        shown.contains("signed in to mine") && !shown.contains("added route"),
        "{shown}"
    );
    assert_eq!((home.config(), pending(&home)), (config, 0));
    // The login is for what was shown, and so is the renewal that the first call needs.
    let (called, text) = home.run(&["mcp", "call", "mine.find", "--args", "{}"]);
    assert!(called, "{text}");
    let page = url::Url::parse(
        shown
            .lines()
            .find(|l| l.contains("&state="))
            .unwrap()
            .trim(),
    );
    let mut forms = vec![page.unwrap().query().unwrap().to_owned()];
    forms.extend(fake.asked_for("/token"));
    assert_eq!(forms.len(), 3, "{forms:?}");
    for form in forms {
        let named: Vec<_> = url::form_urlencoded::parse(form.as_bytes())
            .filter(|(key, _)| key == "resource")
            .map(|(_, value)| value.into_owned())
            .collect();
        assert_eq!(named, [fake.url.as_str()], "{form}");
    }
    let (added, shown) = add(&home);
    assert!(
        !added && shown.contains("there is a route 'mine' already"),
        "{shown}"
    );
}

/// `latch run` gives each route a variable, and a new route never takes another's.
#[test]
fn a_name_with_the_variable_of_another_is_refused() {
    let fake = Fake::new();
    let home = Home::new(&fake);
    home.list("mine", &fake.entry("com.example/mine"));
    let add = |name: &str| home.at_terminal("y", &["add", "mine", "--as", name, "--no-open"]);
    assert!(add("one-more").0);
    let preset = "name = \"own\"\nbase_url = \"https://own.example\"\nauth_header = \"x\"\nbase_url_env = \"THEIRS_BASE_URL\"\n";
    std::fs::create_dir_all(home.env.state.join("presets")).unwrap();
    std::fs::write(home.env.state.join("presets/own.toml"), preset).unwrap();
    let config = home.config();
    for name in ["One-More", "one_more", "OpenAI", "openai", "theirs", "Own"] {
        let (added, shown) = add(name);
        assert!(!added && shown.contains("another name"), "{name}: {shown}");
        assert_eq!(home.config(), config);
    }
}
