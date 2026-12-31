#![allow(clippy::unwrap_used)]
//! Real-binary checks that a running daemon loads a config that `latch restore` and `latch receive`
//! save: a login that comes with a new URL must never go to the old one.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use latch::custody::OAuthTokenSet;
use latch::custody::crypto::load_or_create_master_key;
use latch::custody::oauth::now_unix_ms;
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

/// An MCP server that notes the access token of each request.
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
    let mut len = 0;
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
            "authorization" => noted.lock().unwrap().push(value.to_owned()),
            _ => {}
        }
    }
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
    };
    let login = serde_json::to_vec(&login).unwrap();
    let sealed = key.seal(&account, &login).unwrap();
    let stored = store.put_or_cas_secret(account, None, &sealed, 1);
    stored.unwrap().stored().unwrap();
    env
}

fn run(env: &Env, args: &[&str]) {
    let out = env
        .cmd()
        .args(args)
        .env("TEST_PASSPHRASE", "correct horse battery")
        .output();
    let out = out.unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!said.contains("warning"), "{args:?}: {said}");
}

/// A machine whose daemon has used the old URL gets the new one, with its login, by `get`.
fn the_new_login_goes_to_the_new_url(get: impl FnOnce(&Env, &Env)) {
    let (old, new) = (Server::new(), Server::new());
    let (from, to) = (home(&new.url, "new"), home(&old.url, "old"));
    run(&to, &["up"]);
    let call = ["mcp", "call", "web.look"];
    run(&to, &call);
    let seen = old.seen();
    assert!(seen.contains(&"Bearer old".to_owned()), "{seen:?}");

    get(&from, &to);
    run(&to, &call);
    assert_eq!(old.seen(), [""; 0], "sent to the old URL");
    let seen = new.seen();
    assert!(
        !seen.is_empty() && seen.iter().all(|s| s == "Bearer new"),
        "{seen:?}"
    );
}

#[test]
fn a_running_daemon_uses_a_restored_url() {
    the_new_login_goes_to_the_new_url(|from, to| {
        let archive = from.tmp.join("out.latch").display().to_string();
        let pass = ["--passphrase-env", "TEST_PASSPHRASE"];
        let mut out = from.cmd();
        out.args(["backup", &archive, "--move-oauth"]).args(pass);
        let out = out.env("TEST_PASSPHRASE", "correct horse battery").output();
        let out = out.unwrap();
        assert!(out.status.success(), "{out:?}");
        run(to, &["restore", &archive, pass[0], pass[1]]);
    });
}

#[test]
fn a_running_daemon_uses_a_received_url() {
    the_new_login_goes_to_the_new_url(|from, to| {
        let mut send = from
            .cmd()
            .args(["send", "--move-oauth", "--bind", "127.0.0.1:0"])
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
        run(to, &["receive", &target.unwrap()]);
        assert!(send.wait().unwrap().success());
    });
}
