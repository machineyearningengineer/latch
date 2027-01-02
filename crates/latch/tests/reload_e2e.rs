#![allow(clippy::unwrap_used)]
//! Real-binary checks that a running daemon loads a config that `latch restore` and `latch receive`
//! save: a login that comes with a new URL must never go to the old one. And one that is here already
//! must not go to a new URL that comes without a login, unless a person says so.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch::custody::OAuthTokenSet;
use latch::custody::crypto::load_or_create_master_key;
use latch::custody::oauth::now_unix_ms;
use latch::daemon::ipc::{DataRequest, send_data};
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;
#[path = "support/oauth_provider.rs"]
mod oauth_provider;
use oauth_provider::{Machine, Rules, provider, resource, static_client};

/// An MCP server that notes the access token of each request, empty if it has none.
struct Server {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn new() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let noted = Arc::clone(&noted);
                std::thread::spawn(move || answer(stream.unwrap(), &noted));
            }
        });
        Self { url, seen }
    }

    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

fn answer(mut stream: std::net::TcpStream, noted: &Mutex<Vec<String>>) -> Option<()> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let (mut len, mut token) = (0, String::new());
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(": ").unwrap_or((line, ""));
        match name.to_ascii_lowercase().as_str() {
            "content-length" => len = value.parse().ok()?,
            "authorization" => value.clone_into(&mut token),
            _ => {}
        }
    }
    noted.lock().unwrap().push(token);
    let mut body = vec![0; len];
    reader.read_exact(&mut body).ok()?;
    let msg: Value = serde_json::from_slice(&body).ok()?;
    let result = match msg["method"].as_str()? {
        "initialize" => json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
            "serverInfo": {"name": "web", "version": "1"}}),
        "tools/list" => json!({"tools": [{"name": "look", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": true}}]}),
        _ => json!({"content": [{"type": "text", "text": "seen"}]}),
    };
    let body = json!({"jsonrpc": "2.0", "id": msg["id"], "result": result}).to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()
}

/// A home with the route `web` at `url`, logged in with `access`.
fn home(url: &str, access: &str) -> Env {
    let env = Env::new();
    std::fs::create_dir_all(&env.state).unwrap();
    std::fs::write(
        env.state.join(latch_kernel::brand::CONFIG_FILE),
        format!("[routes.web]\nkind = \"oauth2\"\nurl = \"{url}\"\n"),
    )
    .unwrap();
    let key = load_or_create_master_key(&env.state, Some(&env.key)).unwrap();
    let mut store = Store::open(&env.state.join("state.db")).unwrap();
    let origin = url.trim_end_matches("/mcp");
    let account = store.upsert_account(&UpsertAccount {
        owner_id: store.ensure_local_owner(1).unwrap(),
        route_key: "web",
        kind: "oauth2",
        destination_origin: origin,
        issuer: Some(origin),
        token_origin: Some(origin),
        config_json: "{}",
        now_ms: 1,
    });
    let account = account.unwrap().id;
    let login = OAuthTokenSet {
        access_token: access.to_owned(),
        refresh_token: Some("refresh".to_owned()),
        expires_at_ms: Some(now_unix_ms() + 3_600_000),
        token_type: "Bearer".to_owned(),
        scope: None,
        client_id: "client".to_owned(),
        client_secret: None,
        token_endpoint: format!("{origin}/token"),
        token_endpoint_auth_method: "none".to_owned(),
        issuer: origin.to_owned(),
        resource: None,
    };
    let login = serde_json::to_vec(&login).unwrap();
    let sealed = key.seal(&account, &login).unwrap();
    let stored = store.put_or_cas_secret(account, None, &sealed, 1);
    stored.unwrap().stored().unwrap();
    env
}

const PASS: [&str; 2] = ["--passphrase-env", "TEST_PASSPHRASE"];

fn output(env: &Env, args: &[&str]) -> std::process::Output {
    let mut cmd = env.cmd();
    cmd.args(args)
        .env("TEST_PASSPHRASE", "correct horse battery");
    cmd.output().unwrap()
}

fn run(env: &Env, args: &[&str]) {
    fine(&output(env, args));
}

fn fine(out: &std::process::Output) {
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!said.contains("warning"), "{said}");
}

/// `latch send` from `env`, and what the other machine receives it with.
fn send(env: &Env, more: &[&str]) -> (std::process::Child, String) {
    let mut send = env
        .cmd()
        .args(["send", "--bind", "127.0.0.1:0"])
        .args(more)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let said = BufReader::new(send.stderr.take().unwrap()).lines();
    let target = said.map_while(Result::ok).find_map(|line| {
        let (_, target) = line.split_once(" receive ")?;
        Some(target.to_owned())
    });
    (send, target.unwrap())
}

/// What `to` says as it receives all that `from` has, its login too. If `to` takes nothing, the
/// login goes back, so this can be done again.
fn receive(from: &Env, to: &Env) -> std::process::Output {
    let (mut send, target) = send(from, &["--move-oauth"]);
    let out = output(to, &["receive", &target]);
    let sent = send.wait().unwrap();
    assert_eq!(sent.success(), out.status.success(), "{out:?}");
    out
}

/// The token stored for `web`, if any.
fn stored(env: &Env) -> Option<String> {
    let key = load_or_create_master_key(&env.state, Some(&env.key)).unwrap();
    let store = Store::open(&env.state.join("state.db")).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let account = store.get_account(owner, "web").unwrap().unwrap().id;
    let sealed = store.get_secret(account).unwrap()?;
    let login = key.unseal(&account, &sealed.ciphertext).unwrap();
    let login: OAuthTokenSet = serde_json::from_slice(login.as_slice()).unwrap();
    Some(login.access_token)
}

fn config(env: &Env) -> String {
    std::fs::read_to_string(env.state.join(latch_kernel::brand::CONFIG_FILE)).unwrap()
}

#[test]
fn a_running_daemon_uses_a_received_url() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    run(&to, &["up"]);
    let call = ["mcp", "call", "web.look"];
    run(&to, &call);
    let seen = old.seen();
    assert!(seen.contains(&"Bearer old".to_owned()), "{seen:?}");

    fine(&receive(&from, &to));
    run(&to, &call);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
    let seen = new.seen();
    assert!(
        !seen.is_empty() && seen.iter().all(|s| s == "Bearer new"),
        "{seen:?}"
    );
}

/// A backup has no login, so these routes need none.
#[test]
fn a_running_daemon_uses_a_restored_url() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    for env in [&from, &to] {
        run(env, &["revoke", "web"]);
        let path = env.state.join(latch_kernel::brand::CONFIG_FILE);
        std::fs::write(path, config(env).replace("oauth2", "http")).unwrap();
    }
    run(&to, &["up"]);
    let call = ["mcp", "call", "web.look"];
    run(&to, &call);
    assert!(!old.seen().is_empty());

    run(&to, &["restore", &copy(&from), PASS[0], PASS[1]]);
    run(&to, &call);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
    assert!(!new.seen().is_empty());
}

/// Calls that run all the while must not carry one server's login to the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_login_never_goes_to_the_old_url_while_calls_run() {
    let servers = [Server::new(), Server::new()];
    let urls = [servers[0].url.clone(), servers[1].url.clone()];
    let to = home(&servers[1].url, "one");
    run(&to, &["up"]);
    let stop = Arc::new(AtomicBool::new(false));
    let clients: Vec<_> = (0..8)
        .map(|_| {
            let (stop, sock) = (Arc::clone(&stop), to.state.join("data.sock"));
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    let call = DataRequest::CallTool {
                        listed_as: None,
                        route: "web".to_owned(),
                        tool: "look".to_owned(),
                        arguments: json!({}),
                        acp_session: None,
                        selection: None,
                    };
                    // One made while the login changes may fail.
                    let _ = send_data(&sock, &call).await;
                }
            })
        })
        .collect();
    let to = tokio::task::spawn_blocking(move || {
        for turn in 0..10 {
            let from = home(&urls[turn % 2], ["zero", "one"][turn % 2]);
            fine(&receive(&from, &to));
            std::thread::sleep(Duration::from_millis(100));
        }
        to
    });
    let to = to.await.unwrap();
    stop.store(true, Ordering::Relaxed);
    for client in clients {
        client.await.unwrap();
    }
    for (server, own) in servers.iter().zip(["Bearer zero", "Bearer one"]) {
        let seen = server.seen();
        let wrong = seen.iter().filter(|token| *token != own).count();
        assert!(seen.len() > 20, "too few calls: {}", seen.len());
        assert_eq!(wrong, 0, "of {} requests", seen.len());
    }
    assert_eq!(stored(&to).as_deref(), Some("one"));
}

fn signal(env: &Env, signal: &str) {
    let pid = std::fs::read_to_string(env.state.join("daemon.lock")).unwrap();
    let kill = std::process::Command::new("kill")
        .args([signal, pid.trim()])
        .status();
    assert!(kill.unwrap().success());
}

/// A daemon that is stopped keeps the old URL, and gets no time without end to say so.
#[test]
fn a_received_login_changes_nothing_for_a_stopped_daemon() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    run(&to, &["up"]);
    let before = config(&to);
    signal(&to, "-STOP");
    let start = Instant::now();
    let out = receive(&from, &to);
    let took = start.elapsed();
    signal(&to, "-CONT");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && said.contains("nothing was changed"),
        "{said}"
    );
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert_eq!(config(&to), before);
    assert_eq!(stored(&to).as_deref(), Some("old"));
    fine(&receive(&from, &to));
    assert_eq!(stored(&to).as_deref(), Some("new"));
}

/// The daemon can't load the new config, so it would send the new login to the old URL.
#[test]
fn a_login_is_not_stored_until_the_daemon_can_load_its_url() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    run(&to, &["up"]);
    let db = rusqlite::Connection::open(to.state.join("state.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER no BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'no luck'); END",
    )
    .unwrap();
    let out = receive(&from, &to);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    for part in [
        "did not load the new config",
        "no luck",
        "'web' has its new URL",
    ] {
        assert!(said.contains(part), "no {part} in: {said}");
    }
    assert_eq!(stored(&to), None);
    output(&to, &["mcp", "call", "web.look"]);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");

    db.execute_batch("DROP TRIGGER no").unwrap();
    fine(&receive(&from, &to));
    run(&to, &["mcp", "call", "web.look"]);
    assert!(new.seen().iter().all(|token| token == "Bearer new"));
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
}

/// The daemon has loaded the routes then: an inbox that can't listen has nothing to do with them.
#[test]
fn a_received_login_does_not_depend_on_the_approval_inbox() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    run(&to, &["up"]);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let inbox = json!({"origin": "https://inbox.example", "port": port}).to_string();
    std::fs::write(to.state.join("inbox.json"), inbox).unwrap();
    let reload = output(&to, &["up", "--reload"]);
    assert!(
        !reload.status.success(),
        "the inbox could listen: {reload:?}"
    );
    fine(&receive(&from, &to));
    run(&to, &["mcp", "call", "web.look"]);
    assert!(new.seen().contains(&"Bearer new".to_owned()));
}

/// A backup of `env` as a person makes it to copy a machine: its routes, and no login.
fn copy(env: &Env) -> String {
    let archive = env.tmp.join("copy.latch").display().to_string();
    let out = output(env, &["backup", &archive, PASS[0], PASS[1]]);
    assert!(out.status.success(), "{out:?}");
    archive
}

/// `to` after its login, saved for `old`, was not sent to `new`.
fn kept(to: &Env, old: &Server, new: &Server) {
    assert_eq!(stored(to).as_deref(), Some("old"));
    run(to, &["mcp", "call", "web.look"]);
    assert_eq!(new.seen(), [""; 0], "sent to the new URL");
    let seen = old.seen();
    assert!(seen.contains(&"Bearer old".to_owned()), "{seen:?}");
}

#[test]
fn a_saved_login_does_not_go_to_a_restored_url_unasked() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    let archive = copy(&from);
    run(&to, &["up"]);
    let before = config(&to);
    for more in [&[][..], &["--json"], &["--replace"]] {
        let args = [&["restore", &archive, PASS[0], PASS[1]], more].concat();
        let out = output(&to, &args);
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{more:?}: {said}");
        for part in [&old.url, &new.url, "nobody was there to ask"] {
            assert!(said.contains(part), "{more:?}: no {part} in: {said}");
        }
        if more == ["--json"] {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            let kept = json!([{"route": "web", "kept": old.url, "offered": new.url}]);
            assert_eq!(report["url_kept"], kept);
        }
        assert!(config(&to).contains(&old.url), "{more:?}: {}", config(&to));
        kept(&to, &old, &new);
    }
    // The config it can't read may have had any URL for the login.
    std::fs::write(to.state.join(latch_kernel::brand::CONFIG_FILE), "not toml").unwrap();
    let out = output(&to, &["restore", &archive, "--replace", PASS[0], PASS[1]]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!config(&to).contains(&new.url), "{}", config(&to));
    // Its own URL is no other one.
    std::fs::write(to.state.join(latch_kernel::brand::CONFIG_FILE), before).unwrap();
    run(&to, &["restore", &copy(&to), PASS[0], PASS[1]]);
}

/// What came can't draw over the address the person reads.
#[test]
fn an_address_is_shown_without_its_control_characters() {
    let (old, new) = (Server::new(), Server::new());
    let hidden = format!("{}\\u001b[2K\\r\\u202e", new.url);
    let (from, to) = (home(&hidden, "new"), home(&old.url, "old"));
    let out = output(&to, &["restore", &copy(&from), PASS[0], PASS[1]]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains(&format!("{}%1B[2K%E2%80%AE\n", new.url)),
        "{said}"
    );
    assert!(!said.contains(['\u{1b}', '\r', '\u{202e}']), "{said:?}");
}

#[test]
fn a_route_a_lost_config_no_longer_has_is_said_to_be_left_out() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    std::fs::write(to.state.join("config.toml"), "not toml").unwrap();
    let archive = copy(&from);
    let out = output(&to, &["restore", &archive, PASS[0], PASS[1], "--replace"]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("is left out"), "{said}");
    assert!(!said.contains("stays as it is"), "{said}");
}

#[test]
fn a_saved_login_does_not_go_to_a_received_url_unasked() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    run(&to, &["up"]);
    let (mut send, target) = send(&from, &[]);
    let out = output(&to, &["receive", &target]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(send.wait().unwrap().success());
    kept(&to, &old, &new);
}

/// The file `latch import mcporter` reads, with `web` at `url`.
fn servers(env: &Env, url: &str) -> String {
    let file = env.tmp.join("mcporter.json");
    let web = json!({"baseUrl": url, "auth": "oauth", "oauthClientId": "client",
        "oauthClientSecret": "s"});
    let more = json!({"baseUrl": "https://more.example/mcp"});
    let servers = json!({"mcpServers": {"web": web, "more": more}});
    std::fs::write(&file, servers.to_string()).unwrap();
    file.display().to_string()
}

#[test]
fn a_saved_login_does_not_go_to_an_imported_url_unasked() {
    let (old, new) = (Server::new(), Server::new());
    let to = home(&old.url, "old");
    run(&to, &["up"]);
    let out = output(&to, &["import", "mcporter", &servers(&to, &new.url)]);
    let said = String::from_utf8_lossy(&out.stderr);
    kept(&to, &old, &new);
    assert_eq!(out.status.code(), Some(1), "{said}");
    for part in [&old.url, &new.url, "nobody was there to ask", "stays as it"] {
        assert!(said.contains(part), "no {part} in: {said}");
    }
    assert!(!said.contains("client secret"), "{said}");
    // The other server is imported all the same.
    assert!(String::from_utf8_lossy(&out.stdout).contains("imported 1 routes"));
    assert!(config(&to).contains("https://more.example/mcp"));
    // Its own URL is no other one.
    run(&to, &["import", "mcporter", &servers(&to, &old.url)]);
    kept(&to, &old, &new);
}

/// A URL can have a password or a token in it, and what is printed is often kept.
#[test]
fn an_address_is_shown_without_its_secrets() {
    let (from, to) = (
        home(
            "https://me:hush-1@new.example/mcp?key=hush-2&a=b&hush-3&hush-8==&hush-9=&hush-10=%3D&hush-11=%3d=#hush-4",
            "new",
        ),
        home("https://hush-5@old.example/mcp?token=hush-6", "old"),
    );
    let archive = copy(&from);
    for more in [&[][..], &["--json"]] {
        let args = [&["restore", &archive, PASS[0], PASS[1]], more].concat();
        let out = output(&to, &args);
        let said = format!("{out:?}");
        assert_eq!(out.status.code(), Some(1), "{said}");
        assert!(!said.contains("hush") && !said.contains("me:"), "{said}");
        for part in [
            "https://***@new.example/mcp?key=***&a=***&***&***&***&***&***#***",
            "https://***@old.example/mcp?token=***",
        ] {
            assert!(said.contains(part), "no {part} in: {said}");
        }
        assert!(!said.contains("They differ"), "{said}");
    }
    let from = home("https://hush-7@old.example/mcp?token=hush-6", "new");
    let out = output(&to, &["restore", &copy(&from), PASS[0], PASS[1]]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("They differ in a part that is not shown"),
        "{said}"
    );
    assert!(config(&to).contains("hush-5@old.example"));
}

/// What `latch` with `args` says in a terminal, and its exit code. `answer` is typed once it asks,
/// after `meanwhile`.
#[cfg(target_os = "linux")]
fn in_terminal(
    env: &Env,
    args: &str,
    (answer, agent): (&str, bool),
    meanwhile: impl FnOnce(),
) -> (Option<i32>, String) {
    let mut script = std::process::Command::new("/usr/bin/script");
    let command = format!("{} {args}", env.bin);
    script.args(["-qec", &command, "/dev/null"]).env_clear();
    script.env("PATH", "/usr/bin:/bin");
    script.env("LATCH_NO_OPEN", "1");
    script
        .env(Env::home_key(), &env.state)
        .env(Env::key_env(), &env.key);
    script.env("TEST_PASSPHRASE", "correct horse battery");
    if agent {
        script.env("CLAUDECODE", "1");
    }
    script.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = script.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (mut said, mut byte) = (Vec::new(), [0]);
    while !said.ends_with(b"[y/N] ") && stdout.read(&mut byte).unwrap() == 1 {
        said.push(byte[0]);
    }
    meanwhile();
    // It may have ended without asking.
    let _ = writeln!(stdin, "{answer}");
    stdout.read_to_end(&mut said).unwrap();
    let status = child.wait().unwrap();
    drop(stdin);
    (status.code(), String::from_utf8_lossy(&said).into_owned())
}

#[cfg(target_os = "linux")]
#[test]
fn a_person_may_send_a_saved_login_to_an_imported_url() {
    let (old, new) = (Server::new(), Server::new());
    let to = home(&old.url, "old");
    let import = format!("import mcporter {}", servers(&to, &new.url));
    run(&to, &["up"]);
    let (code, said) = in_terminal(&to, &import, ("n", false), || ());
    assert!(
        code == Some(0) && said.contains("imported 1 routes"),
        "{said}"
    );
    kept(&to, &old, &new);
    let (code, said) = in_terminal(&to, &import, ("y", false), || ());
    assert!(
        code == Some(0) && said.contains("imported 2 routes"),
        "{said}"
    );
    assert!(
        said.contains("web: its client secret was not copied"),
        "{said}"
    );
    run(&to, &["mcp", "call", "web.look"]);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
    assert!(new.seen().contains(&"Bearer old".to_owned()));
}

/// Nothing can be sent there, so a yes would only lose the URL that works.
#[cfg(target_os = "linux")]
#[test]
fn a_url_that_cannot_be_read_is_refused_without_asking() {
    let (old, new) = (Server::new(), Server::new());
    let to = home(&old.url, "old");
    run(&to, &["up"]);
    for bad in ["https://", "https:hush:hush", "hush"] {
        let from = home(bad, "new");
        let restore = format!("restore {} {} {}", copy(&from), PASS[0], PASS[1]);
        let import = format!("import mcporter {}", servers(&to, bad));
        for command in [restore, import] {
            let (code, said) = in_terminal(&to, &command, ("y", false), || ());
            assert_eq!(code, Some(1), "{said}");
            assert!(
                said.contains("another URL: one that can't be read"),
                "{said}"
            );
            assert!(said.contains("stays as it is here"), "{said}");
            for wrong in ["[y/N]", "nobody was there", "hush"] {
                assert!(!said.contains(wrong), "{wrong} in: {said}");
            }
            kept(&to, &old, &new);
        }
    }
}

/// The URL is saved then, and the daemon has the old one.
#[cfg(target_os = "linux")]
#[test]
fn a_yes_the_daemon_cannot_load_is_an_error() {
    let (old, new) = (Server::new(), Server::new());
    let to = home(&old.url, "old");
    let import = format!("import mcporter {}", servers(&to, &new.url));
    run(&to, &["up"]);
    let (code, said) = in_terminal(&to, &import, ("y", false), || {
        let db = rusqlite::Connection::open(to.state.join("state.db")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'no luck'); END",
        )
        .unwrap();
    });
    assert_eq!(code, Some(1), "{said}");
    for part in [
        "still uses the old URL of 'web'",
        "no luck",
        "up --restart",
        "imported 2 routes",
    ] {
        assert!(said.contains(part), "no {part} in: {said}");
    }
    assert!(config(&to).contains(&new.url));
}

/// The config changes, or breaks, while the person reads the question.
#[cfg(target_os = "linux")]
#[test]
fn a_yes_that_cannot_be_carried_out_imports_nothing() {
    let (old, new) = (Server::new(), Server::new());
    let to = home(&old.url, "old");
    let import = format!("import mcporter {}", servers(&to, &new.url));
    let file = to.state.join(latch_kernel::brand::CONFIG_FILE);
    let before = config(&to);
    for (text, why) in [
        (
            before.replace(&old.url, "https://third.example"),
            "was changed meanwhile",
        ),
        (
            "key = \"hush\" oops".to_owned(),
            "the config here can't be read",
        ),
    ] {
        std::fs::write(&file, &before).unwrap();
        let (code, said) = in_terminal(&to, &import, ("y", false), || {
            std::fs::write(&file, &text).unwrap();
        });
        assert!(code == Some(1) && said.contains(why), "{said}");
        assert!(said.contains("imported 1 routes"), "{said}");
        for wrong in ["client secret", "hush"] {
            assert!(!said.contains(wrong), "{wrong} in: {said}");
        }
        assert_eq!(config(&to), text);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_config_that_cannot_be_read_is_not_said_to_lack_the_route() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    let restore = format!("restore {} {} {}", copy(&from), PASS[0], PASS[1]);
    let file = to.state.join(latch_kernel::brand::CONFIG_FILE);
    let (_, said) = in_terminal(&to, &restore, ("n", false), || {
        std::fs::write(&file, "not toml").unwrap();
    });
    assert!(said.contains("The config here can't be read"), "{said}");
    assert!(!said.contains("is left out"), "{said}");
    assert!(!said.contains("stays as it is"), "{said}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_person_may_send_a_saved_login_to_a_new_url() {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    let archive = copy(&from);
    run(&to, &["up"]);
    let command = format!("restore {archive} {} {}", PASS[0], PASS[1]);
    let restore = |answer: &str, agent: bool| in_terminal(&to, &command, (answer, agent), || ());
    // An agent can't say yes for the person.
    let (code, said) = restore("y", true);
    assert!(
        code == Some(1) && said.contains("nobody was there"),
        "{said}"
    );
    kept(&to, &old, &new);
    for answer in ["n", ""] {
        let (code, said) = restore(answer, false);
        assert!(code == Some(0) && said.contains("stays as it is"), "{said}");
        kept(&to, &old, &new);
    }
    let (code, said) = restore("y", false);
    assert!(
        code == Some(0) && said.contains("restored 1 route(s)"),
        "{said}"
    );
    run(&to, &["mcp", "call", "web.look"]);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
    assert!(new.seen().contains(&"Bearer old".to_owned()));
    assert_eq!(stored(&to).as_deref(), Some("old"));
}

/// `env` as a machine whose person signs in to `web` at `url`, which they have put in its config.
fn signing_in(env: &Env, old: &Server, url: &str) -> Machine {
    let file = env.state.join(latch_kernel::brand::CONFIG_FILE);
    std::fs::write(file, config(env).replace(&old.url, url)).unwrap();
    let paths = latch::config::StatePaths::from_root(env.state.clone(), Some(env.key.clone()));
    let store = Store::open(&paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    Machine {
        // `env` removes its own.
        dir: env.tmp.join("machine"),
        key: load_or_create_master_key(&env.state, Some(&env.key)).unwrap(),
        account: store.get_account(owner, "web").unwrap().unwrap(),
        oauth: static_client(),
        resource: url.to_owned(),
        paths,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_login_does_not_go_to_a_url_edited_by_hand() {
    let old = Server::new();
    let to = home(&old.url, "old");
    run(&to, &["up"]);
    run(&to, &["mcp", "call", "web.look"]);
    assert!(old.seen().contains(&"Bearer old".to_owned()));
    let provider = provider(Rules::default()).await;
    let machine = signing_in(&to, &old, &resource(&provider));
    // The daemon can't load the config.
    let db = rusqlite::Connection::open(to.state.join("state.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER no BEFORE INSERT ON accounts BEGIN SELECT RAISE(ABORT, 'no luck'); END",
    )
    .unwrap();
    let said = machine.login_while(&provider, || ()).await.unwrap_err();
    let said = said.to_string();
    for part in ["did not load the config", "no luck", "up --restart"] {
        assert!(said.contains(part), "no {part} in: {said}");
    }
    assert_eq!(stored(&to).as_deref(), Some("old"));
    db.execute_batch("DROP TRIGGER no").unwrap();

    machine.login_while(&provider, || ()).await.unwrap();
    assert_eq!(stored(&to).as_deref(), Some("at-2"));
    // The provider has no tools, so this fails.
    output(&to, &["mcp", "call", "web.look"]);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
}
