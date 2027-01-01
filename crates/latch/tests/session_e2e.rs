#![allow(clippy::unwrap_used)]
//! Real-binary checks of agent session principals (PLAN L3, SEAM C0): each `latch mcp serve`
//! session runs under its own lease, delegated to a key only it holds, that survives a daemon
//! restart and is revoked on its own.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch::pipe::mcp::session::{SessionKey, encode_presenter};
use latch::store::Store;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

/// Starts `latch mcp serve` under a shell (its agent host), recording its PID in `name`.
fn serve(env: &Env, name: &str) -> (Serve, std::path::PathBuf) {
    let pid = env.tmp.join(name);
    // Fd 3 keeps the agent's stdin for the background job, which `sh` would give /dev/null.
    let script = format!(
        r#"exec 3<&0; "$BIN" mcp serve <&3 3<&- & echo $! > "{}"; wait"#,
        pid.display()
    );
    (Serve::spawn_as(env, &script, ""), pid)
}

/// Sends a gated `tools/call` without waiting for its reply.
fn send_call(serve: &mut Serve, id: u64, x: i64) {
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": {"x": x},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(serve.stdin, "{msg}").unwrap();
}

fn reply(serve: &Serve) -> Value {
    serve.rx.recv_timeout(Duration::from_secs(20)).unwrap()
}

/// Stops the `latch mcp serve` this test started, by its PID, then its shell.
fn stop((mut serve, pid): (Serve, std::path::PathBuf)) {
    let pid = std::fs::read_to_string(pid).unwrap();
    let killed = std::process::Command::new("kill")
        .arg(pid.trim())
        .status()
        .unwrap();
    assert!(killed.success());
    let _ = serve.child.wait();
}

fn store(env: &Env) -> Store {
    Store::open(&env.state.join("state.db")).unwrap()
}

/// The session lease a gate's call ran under: the root of the call's own lease, checked to be
/// a session lease (root, then the link delegated to the session key, then the call).
fn session_of(env: &Env, gate: &latch::store::m2::GateRow) -> [u8; 16] {
    let store = store(env);
    let call = store.get_lease(gate.lease_id).unwrap().unwrap();
    let link = store.get_lease(call.parent_id.unwrap()).unwrap().unwrap();
    assert_eq!(link.parent_id, Some(call.root_lease_id));
    let root = store.get_lease(call.root_lease_id).unwrap().unwrap();
    assert_eq!(root.parent_id, None);
    root.id
}

fn uuid(id: [u8; 16]) -> String {
    uuid::Uuid::from_bytes(id).to_string()
}

fn sessions_own_their_leases(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool("");
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let (mut one, mut two) = (serve(&env, "one.pid"), serve(&env, "two.pid"));
    send_call(&mut one.0, 1, 1);
    let first = env.wait_pending(1).remove(0);
    send_call(&mut two.0, 1, 2);
    send_call(&mut one.0, 2, 3);
    let gates = env.wait_pending(3);
    let session_one = session_of(&env, &first);
    let mut seen = gates
        .iter()
        .map(|g| session_of(&env, g))
        .collect::<Vec<_>>();
    seen.sort_unstable();
    // Two calls in one session share its lease; the other session has its own.
    let ones = seen.iter().filter(|s| **s == session_one).count();
    assert_eq!(ones, 2, "daemon={daemon}");
    assert_eq!(seen.len(), 3);
    let session_two = *seen.iter().find(|s| **s != session_one).unwrap();
    // Each call has its own lease (and gate) under the session's.
    let calls = gates
        .iter()
        .map(|g| g.lease_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(calls.len(), 3);

    // Revoking one session stops its next call before any gate; the other runs on.
    let revoke = env.run(&["revoke", &uuid(session_one)]);
    assert!(
        revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    send_call(&mut one.0, 3, 4);
    let refused = reply(&one.0);
    assert_eq!(refused["id"], 3, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("session lease no longer valid"),
        "{refused}"
    );
    send_call(&mut two.0, 2, 5);
    let gates = env.wait_pending(4);
    assert_eq!(
        gates
            .iter()
            .filter(|g| session_of(&env, g) == session_two)
            .count(),
        2
    );
    assert_eq!(env.upstream_count(), 0);
    stop(one);
    stop(two);
}

#[test]
fn sessions_own_their_leases_without_the_daemon() {
    sessions_own_their_leases(false);
}

#[test]
fn sessions_own_their_leases_through_the_daemon() {
    sessions_own_their_leases(true);
}

/// A session reconnects after a daemon restart and keeps its lease; an approval still runs the
/// call once.
#[test]
fn a_session_keeps_its_lease_across_a_daemon_restart() {
    let env = Env::new();
    env.write_gated_tool("");
    let mut one = serve(&env, "one.pid");
    send_call(&mut one.0, 1, 1);
    let gate = env.wait_pending(1).remove(0);
    let session = session_of(&env, &gate);
    let approve = env.run(&["approve", &uuid(gate.id), "--yes"]);
    assert!(
        approve.status.success(),
        "{}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let done = reply(&one.0);
    assert!(done["result"].is_object(), "{done}");
    assert_eq!(env.upstream_count(), 1);

    env.restart();
    send_call(&mut one.0, 2, 2);
    let gate = env.wait_pending(1).remove(0);
    assert_eq!(session_of(&env, &gate), session);
    let deny = env.run(&["approve", &uuid(gate.id), "--deny"]);
    assert!(deny.status.success());
    assert!(reply(&one.0).get("error").is_some());
    assert_eq!(env.upstream_count(), 1);
    stop(one);
}

/// Speaks the session handshake on the daemon's data socket.
struct Raw {
    read: BufReader<UnixStream>,
    write: UnixStream,
}

impl Raw {
    fn connect(env: &Env) -> Self {
        let write = UnixStream::connect(env.state.join("data.sock")).unwrap();
        write
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        Self {
            read: BufReader::new(write.try_clone().unwrap()),
            write,
        }
    }

    fn send(&mut self, msg: &Value) {
        writeln!(self.write, "{msg}").unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.read.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    /// Opens a session presenting `presenter`, signing the challenge with `signer`.
    fn open(
        env: &Env,
        presenter: &SessionKey,
        signer: &SessionKey,
        lease: Option<&str>,
    ) -> (Self, Value) {
        Self::open_for(env, presenter, signer, lease, None)
    }

    /// Like [`Self::open`], naming an agent.
    fn open_for(
        env: &Env,
        presenter: &SessionKey,
        signer: &SessionKey,
        lease: Option<&str>,
        agent: Option<&str>,
    ) -> (Self, Value) {
        let mut raw = Self::connect(env);
        let mut open =
            json!({"op": "open_session", "presenter": encode_presenter(&presenter.public())});
        if let Some(lease) = lease {
            open["lease"] = json!(lease);
        }
        if let Some(agent) = agent {
            open["agent"] = json!(agent);
        }
        raw.send(&open);
        let challenge = raw.recv();
        assert_eq!(challenge["status"], "session_challenge", "{challenge}");
        let nonce = URL_SAFE_NO_PAD
            .decode(challenge["nonce"].as_str().unwrap())
            .unwrap();
        let signature = signer.prove(&nonce.try_into().unwrap(), lease);
        raw.send(&json!({ "signature": signature }));
        let opened = raw.recv();
        (raw, opened)
    }
}

/// Only the key a lease was delegated to can open a session with it, and only by signing this
/// connection's challenge; a revoked lease opens nothing.
#[test]
fn only_the_sessions_key_can_present_its_lease() {
    let env = Env::new();
    env.write_gated_tool("");
    let (a, b) = (
        SessionKey::generate().unwrap(),
        SessionKey::generate().unwrap(),
    );
    let (_, opened) = Raw::open(&env, &a, &a, None);
    assert_eq!(opened["status"], "session_opened", "{opened}");
    let lease = opened["lease"].as_str().unwrap().to_owned();
    let lease_id = opened["lease_id"].as_str().unwrap().to_owned();

    // Another key presenting the lease, with a valid proof of its own key.
    let (_, stolen) = Raw::open(&env, &b, &b, Some(&lease));
    assert_eq!(stolen["code"], "session_refused", "{stolen}");
    // The right key named, the proof signed by another.
    let (_, forged) = Raw::open(&env, &a, &b, Some(&lease));
    assert_eq!(forged["code"], "session_refused", "{forged}");

    // The holder takes the lease back and makes requests on the session.
    let (mut raw, again) = Raw::open(&env, &a, &a, Some(&lease));
    assert_eq!(again["lease_id"], lease_id.as_str(), "{again}");
    raw.send(&json!({"id": 7, "request": {"op": "ping"}}));
    let pong = raw.recv();
    assert_eq!(pong["id"], 7, "{pong}");
    assert_eq!(pong["response"]["status"], "pong");

    assert!(env.run(&["revoke", &lease_id]).status.success());
    let (_, revoked) = Raw::open(&env, &a, &a, Some(&lease));
    assert_eq!(revoked["code"], "session_refused", "{revoked}");
}

const UNGATED: &str =
    "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 99 }\n";

/// Sends an ungated `tools/call`, as a client that takes tasks when `tasks`.
fn send_list(serve: &mut Serve, id: u64, sleep: f64, tasks: bool) {
    let caps = if tasks {
        json!({"extensions": {"io.modelcontextprotocol/tasks": {}}})
    } else {
        json!({})
    };
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "mock__write_thing", "arguments": {"operation": "list", "input": {"sleep": sleep}},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": caps}}});
    writeln!(serve.stdin, "{msg}").unwrap();
}

/// This session's lease, found through a gate one of its calls opens.
fn session_lease(env: &Env, serve: &mut Serve, id: u64) -> [u8; 16] {
    let before = env.pending_gates().len();
    send_call(serve, id, 1);
    let gates = env.wait_pending(before + 1);
    session_of(env, gates.last().unwrap())
}

fn assert_revoked(reply: &Value) {
    assert!(
        reply["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("session lease no longer valid")),
        "{reply}"
    );
}

/// A client that takes tasks makes its calls through the daemon's task path; revoking its
/// session stops those too, even an ungated one that would finish at once.
#[test]
fn a_revoked_session_runs_no_task_call() {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    let mut one = serve(&env, "one.pid");
    send_list(&mut one.0, 1, 0.0, true);
    let first = reply(&one.0);
    assert!(first["result"].is_object(), "{first}");
    assert_eq!(env.upstream_count(), 1);
    let session = session_lease(&env, &mut one.0, 2);
    assert!(env.run(&["revoke", &uuid(session)]).status.success());
    send_list(&mut one.0, 3, 0.0, true);
    let refused = loop {
        let next = reply(&one.0);
        if next["id"] == 3 {
            break next;
        }
    };
    assert_revoked(&refused);
    assert_eq!(env.upstream_count(), 1);
    stop(one);
}

/// A call that passed its checks and then waited for the upstream process sends nothing once
/// its session is revoked meanwhile.
fn a_call_waiting_to_be_written_sees_the_revoke(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut one = serve(&env, "one.pid");
    let session = session_lease(&env, &mut one.0, 1);
    // The first call holds the keep-alive process; the second waits for it.
    send_list(&mut one.0, 2, 2.0, false);
    std::thread::sleep(Duration::from_millis(500));
    send_list(&mut one.0, 3, 0.0, false);
    std::thread::sleep(Duration::from_millis(500));
    assert!(env.run(&["revoke", &uuid(session)]).status.success());
    let mut replies = [reply(&one.0), reply(&one.0)];
    replies.sort_by_key(|r| r["id"].as_u64());
    assert!(replies[0]["result"].is_object(), "{}", replies[0]);
    assert_revoked(&replies[1]);
    assert_eq!(env.upstream_count(), 1, "daemon={daemon}");
    // Both calls are audited under leases of their own beneath the session's: the one that
    // ran, and the refused one as a 403.
    let store = store(&env);
    let events = store.list_recent_events(10).unwrap();
    let statuses = events
        .iter()
        .map(|ev| {
            let call = store.get_lease(ev.lease_id).unwrap().unwrap();
            assert_eq!(call.root_lease_id, session);
            ev.status
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(statuses, [200, 403].into(), "daemon={daemon}");
    stop(one);
}

#[test]
fn a_call_waiting_to_be_written_sees_the_revoke_without_the_daemon() {
    a_call_waiting_to_be_written_sees_the_revoke(false);
}

#[test]
fn a_call_waiting_to_be_written_sees_the_revoke_through_the_daemon() {
    a_call_waiting_to_be_written_sees_the_revoke(true);
}

/// A script waits for an approval that comes only after its session was revoked: neither that
/// call is sent nor one the script makes next.
#[test]
fn a_resumed_script_sees_the_revoke() {
    let env = Env::new();
    env.write_gated_tool(UNGATED);
    let mut one = Serve::spawn_as(&env, r#""$BIN" mcp serve --compact"#, "");
    let script = r#"
        local _, gated = pcall(latch.call, "mock__write_thing", {x = 1})
        local _, next = pcall(latch.call, "mock__write_thing", {operation = "list", input = {}})
        return {tostring(gated), tostring(next)}"#;
    let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "eval", "arguments": {"script": script},
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    writeln!(one.stdin, "{msg}").unwrap();
    let gate = env.wait_pending(1).remove(0);
    let session = session_of(&env, &gate);
    assert!(env.run(&["revoke", &uuid(session)]).status.success());
    assert!(
        env.run(&["approve", &uuid(gate.id), "--yes"])
            .status
            .success()
    );
    let reply = reply(&one);
    let said = reply["result"]["structuredContent"].as_array().unwrap();
    assert_eq!(said.len(), 2, "{reply}");
    for said in said {
        let said = said.as_str().unwrap();
        assert!(said.contains("session lease no longer valid"), "{reply}");
    }
    assert_eq!(env.upstream_count(), 0);
    one.close();
}

/// A request line longer than the daemon reads ends the session; nothing of it runs.
#[test]
fn a_request_past_the_line_limit_ends_the_session() {
    let env = Env::new();
    env.write_gated_tool("");
    let key = SessionKey::generate().unwrap();
    let (mut raw, opened) = Raw::open(&env, &key, &key, None);
    assert_eq!(opened["status"], "session_opened", "{opened}");
    let huge = "x".repeat(17 * 1024 * 1024);
    let sent = writeln!(
        raw.write,
        "{{\"id\":1,\"request\":{{\"op\":\"ping\",\"pad\":\"{huge}\"}}}}"
    );
    let mut line = String::new();
    let read = raw.read.read_line(&mut line);
    assert!(sent.is_err() || matches!(read, Ok(0) | Err(_)), "{line}");
}

/// A revoke the store refuses is an error, never "not active": the session still runs.
#[test]
fn a_revoke_the_store_refuses_is_an_error() {
    let env = Env::new();
    env.write_gated_tool("");
    let mut one = serve(&env, "one.pid");
    send_call(&mut one.0, 1, 1);
    let lease = uuid(session_of(&env, &env.wait_pending(1).remove(0)));
    let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON leases
        BEGIN SELECT RAISE(ABORT, 'the disk said no'); END";
    db.execute_batch(refuse).unwrap();
    let failed = |target: &str| {
        let out = env.run(&["revoke", target]);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{target}: {out:?}");
        assert!(said.contains("the disk said no"), "{target}: {said}");
    };
    failed(&lease);
    // With no daemon, a route's name stops every local lease.
    assert!(env.run(&["up", "--stop"]).status.success());
    failed(&lease);
    failed("mock");

    db.execute_batch("DROP TRIGGER refuse").unwrap();
    let done = env.run(&["revoke", &lease]);
    let said = String::from_utf8_lossy(&done.stdout).into_owned();
    assert_eq!(said, format!("revoked lease '{lease}'\n"));
    stop(one);
}

/// A session keeps the agent it was opened for, whatever a later connection says.
#[test]
fn a_session_keeps_the_agent_it_was_opened_for() {
    let env = Env::new();
    env.write_gated_tool("");
    let key = SessionKey::generate().unwrap();
    let open =
        |lease: Option<&str>, agent: Option<&str>| Raw::open_for(&env, &key, &key, lease, agent).1;
    let named = open(None, Some("claude-code"));
    assert_eq!(named["agent"], "claude-code", "{named}");
    let lease = named["lease"].as_str();
    for asked in [Some("claude-code"), None] {
        let again = open(lease, asked);
        assert_eq!(again["agent"], "claude-code", "{asked:?}: {again}");
        assert_eq!(again["lease_id"], named["lease_id"]);
    }
    let other = open(lease, Some("codex"));
    assert_eq!(other["code"], "session_refused", "{other}");

    // One opened with no agent gains none.
    let unnamed = open(None, None);
    assert_eq!(unnamed["status"], "session_opened", "{unnamed}");
    let again = open(unnamed["lease"].as_str(), Some("codex"));
    assert_eq!(again["status"], "session_opened", "{again}");
    assert!(again.get("agent").is_none(), "{again}");

    // `serve` has nothing to warn of here.
    let served = env.run(&["mcp", "serve", "--agent", "codex"]);
    assert!(served.status.success(), "{served:?}");
    assert!(served.stderr.is_empty(), "{served:?}");

    let bad = open(None, Some("no spaces"));
    assert_eq!(bad["code"], "session_refused", "{bad}");
}

fn serve_names_its_agent(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool("");
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let start = |arguments: &str, name: &str| {
        let pid = env.tmp.join(name);
        let script = format!(
            r#"exec 3<&0; "$BIN" mcp serve {arguments} <&3 3<&- & echo $! > "{}"; wait"#,
            pid.display()
        );
        (Serve::spawn_as(&env, &script, ""), pid)
    };
    let (mut named, mut plain) = (start("--agent claude-code", "a.pid"), start("", "b.pid"));
    send_call(&mut named.0, 1, 1);
    let first = env.wait_pending(1).remove(0);
    send_call(&mut plain.0, 1, 2);
    let gates = env.wait_pending(2);
    let second = gates.iter().find(|g| g.id != first.id).unwrap();
    let agent = |gate| store(&env).session_agent(session_of(&env, gate)).unwrap();
    let (name, links) = agent(&first).unwrap();
    assert_eq!(name, "claude-code");
    let call = store(&env).get_lease(first.lease_id).unwrap().unwrap();
    assert_eq!(links.root, call.root_lease_id);
    assert_eq!(Some(links.link), call.parent_id);
    assert_eq!(agent(second), None);
    stop(named);
    stop(plain);
}

#[test]
fn serve_names_its_agent_to_the_daemon() {
    serve_names_its_agent(true);
}

#[test]
fn serve_names_its_agent_without_a_daemon() {
    serve_names_its_agent(false);
}

#[test]
fn serve_refuses_an_invalid_agent_name() {
    let env = Env::new();
    for bad in ["", ".x", "a b", &"a".repeat(65)] {
        let out = env.run(&["mcp", "serve", "--agent", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {out:?}");
    }
}
