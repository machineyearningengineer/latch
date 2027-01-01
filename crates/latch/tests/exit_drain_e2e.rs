#![allow(clippy::unwrap_used)]
//! Real-binary checks of what `latch mcp serve` finishes before it exits, once its agent has
//! cancelled a call and left.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch::custody::OAuthTokenSet;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::now_unix_ms;
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

/// An OAuth provider and MCP server in one. The server refuses `tools/call` with the first
/// access token; the provider takes a second and a half to rotate it. `seen` has the calls
/// and the refreshes, as each arrives.
fn spawn_provider(seen: Arc<Mutex<Vec<&'static str>>>) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut head, mut len) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let (status, body) = if head.starts_with("POST /token") {
                    seen.lock().unwrap().push("refresh");
                    std::thread::sleep(Duration::from_millis(1500));
                    let tokens = json!({"access_token": "access-1", "refresh_token": "refresh-1",
                        "expires_in": 3600});
                    ("200 OK", tokens.to_string())
                } else {
                    answer(&serde_json::from_slice(&body).unwrap(), &head, &seen)
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    port
}

fn answer(msg: &Value, head: &str, seen: &Mutex<Vec<&'static str>>) -> (&'static str, String) {
    let result = match msg["method"].as_str() {
        Some("initialize") => json!({"protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}}, "serverInfo": {"name": "web", "version": "1"}}),
        Some("tools/list") => json!({"tools": [{"name": "send", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": true}}]}),
        Some("tools/call") => {
            seen.lock().unwrap().push("call");
            if head.contains("access-0") {
                return ("401 Unauthorized", String::new());
            }
            json!({"content": [{"type": "text", "text": "sent"}]})
        }
        _ => return ("202 Accepted", String::new()),
    };
    let reply = json!({"jsonrpc": "2.0", "id": msg["id"], "result": result});
    ("200 OK", reply.to_string())
}

fn wait_for(mut what: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while !what() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    what()
}

/// Logs the route in with an access token that is still fresh, and says how to read back the
/// refresh token stored for it.
fn log_in(env: &Env, origin: &str) -> impl Fn() -> String + use<> {
    let key = load_or_create_master_key(&env.state, Some(&env.key)).unwrap();
    let mut store = Store::open(&env.state.join("state.db")).unwrap();
    let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id: owner,
            route_key: "web",
            kind: "oauth2",
            destination_origin: origin,
            issuer: Some(origin),
            token_origin: Some(origin),
            config_json: "{}",
            now_ms: now_unix_ms(),
        })
        .unwrap()
        .id;
    let tokens = OAuthTokenSet {
        access_token: "access-0".to_owned(),
        refresh_token: Some("refresh-0".to_owned()),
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
    let sealed = key
        .seal(&account, &serde_json::to_vec(&tokens).unwrap())
        .unwrap();
    store
        .put_or_cas_secret(account, None, &sealed, now_unix_ms())
        .unwrap()
        .stored()
        .unwrap();
    let db = env.state.join("state.db");
    move || stored_refresh_token(&key, &db, account)
}

fn stored_refresh_token(key: &MasterKey, db: &std::path::Path, account: [u8; 16]) -> String {
    let row = Store::open(db).unwrap().get_secret(account).unwrap();
    let raw = key.unseal(&account, &row.unwrap().ciphertext).unwrap();
    let tokens: OAuthTokenSet = serde_json::from_slice(raw.as_slice()).unwrap();
    tokens.refresh_token.unwrap()
}

/// The agent cancels its call while the provider rotates the refresh token, and leaves at once.
/// Without the daemon the refresh runs in `mcp serve` itself, which stores the new token before
/// it exits: the old one no longer works, so losing it would log the route out.
#[test]
fn a_refresh_under_way_is_stored_before_mcp_serve_exits() {
    let env = Env::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let port = spawn_provider(Arc::clone(&seen));
    let origin = format!("http://127.0.0.1:{port}");
    std::fs::create_dir_all(&env.state).unwrap();
    std::fs::write(
        env.state.join(latch_kernel::brand::CONFIG_FILE),
        format!("[routes.web]\nkind = \"oauth2\"\nurl = \"{origin}/mcp\"\n"),
    )
    .unwrap();
    let refresh_token = log_in(&env, &origin);

    let mut serve = Serve::spawn(&env, "");
    let listed = serve.modern("tools/list", json!({})).to_string();
    assert!(listed.contains("send_web"), "{listed}");
    let call = json!({"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {
        "name": "web__send", "arguments": {},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(serve.stdin, "{call}").unwrap();
    assert!(wait_for(|| *seen.lock().unwrap() == ["call", "refresh"]));
    let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": 101}});
    writeln!(serve.stdin, "{cancel}").unwrap();
    let Serve {
        mut child, stdin, ..
    } = serve;
    drop(stdin);
    assert_eq!(refresh_token(), "refresh-0", "the provider answered early");
    assert!(child.wait().unwrap().success());
    assert_eq!(refresh_token(), "refresh-1", "the rotated token was lost");
}

fn signal(name: &str, pid: &str) {
    let sent = std::process::Command::new("kill")
        .args([name, pid])
        .status();
    assert!(sent.unwrap().success());
}

/// The agent cancels a running call while the daemon is not reading, and leaves at once.
/// `mcp serve` still writes that cancel once the daemon reads again, and the daemon stops the
/// call.
#[test]
fn a_cancel_queued_for_the_daemon_is_written_before_mcp_serve_exits() {
    let env = Env::new();
    env.write_gated_tool("ungated_operations.write_thing = [\"list\"]\n");
    let calls = env.upstream_calls();
    let received = calls.with_extension("received");
    let mut serve = Serve::spawn(&env, "");
    let mut call = |id: u64, input: Value| {
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
            "name": "mock__write_thing", "arguments": {"operation": "list", "input": input},
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}}}});
        writeln!(serve.stdin, "{msg}").unwrap();
    };
    call(1, json!({"sleep": 6}));
    assert!(wait_for(|| received.exists()));

    let daemon = std::fs::read_to_string(env.state.join("daemon.lock")).unwrap();
    signal("-STOP", daemon.trim());
    // Longer than the socket holds, so the cancels wait behind it.
    call(2, json!({"pad": "x".repeat(2 << 20)}));
    std::thread::sleep(Duration::from_millis(500));
    for id in [1, 2] {
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": id}});
        writeln!(serve.stdin, "{cancel}").unwrap();
    }
    let Serve {
        mut child, stdin, ..
    } = serve;
    drop(stdin);
    std::thread::sleep(Duration::from_millis(500));
    signal("-CONT", daemon.trim());
    // A cancelled call is audited as unknown. One whose cancel was lost runs to its end.
    let store = Store::open(&env.state.join("state.db")).unwrap();
    let mut outcomes = Vec::new();
    assert!(wait_for(|| {
        outcomes = store.list_recent_events(5).unwrap();
        !outcomes.is_empty()
    }));
    assert!(child.wait().unwrap().success());
    let statuses: Vec<_> = outcomes.iter().map(|e| e.status).collect();
    assert_eq!(statuses, [504], "the cancel was lost as mcp serve exited");
}
