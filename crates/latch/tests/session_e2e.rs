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
        let mut raw = Self::connect(env);
        let mut open =
            json!({"op": "open_session", "presenter": encode_presenter(&presenter.public())});
        if let Some(lease) = lease {
            open["lease"] = json!(lease);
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
