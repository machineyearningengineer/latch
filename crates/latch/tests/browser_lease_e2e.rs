#![allow(clippy::unwrap_used, clippy::panic)]
//! Real-binary check of fronted browser leases (SEAM C1, #130): a person grants an agent a
//! browser, its session's adapter gets a signed lease, and revoking the session cuts it. An
//! adapter outside latch gets one on `lease.sock`, from a grant made direct.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;

use latch::store::Store;
use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

/// Asks for a lease on its channel each time its tool is called, and answers with the reply.
const ADAPTER: &str = r#"
import json, socket, sys
chan = socket.socket(fileno=int(sys.argv[sys.argv.index("--lease-fd") + 1])).makefile("rw")
asked = 0
def lease():
    global asked
    asked += 1
    chan.write(json.dumps({"type": "lease_request", "generation": "seam/v1",
        "tool": {"name": "browser-relay", "version": "1"}, "capabilities": ["x.new", "seam.lease"],
        "request_id": "r%d" % asked, "scopes": ["act"],
        "session_key": "c9PTXRESByL3b-gtfdlPQ3ymQY65N8ivte1EF4MnndI"}) + "\n")
    chan.flush()
    return chan.readline()
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None: continue
    if msg["method"] == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "a", "version": "1"}}
    elif msg["method"] == "tools/list":
        res = {"tools": [{"name": "lease", "inputSchema": {"type": "object"}}]}
    else:
        res = {"content": [{"type": "text", "text": lease()}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
"#;

fn ask(serve: &mut Serve) -> Value {
    let call = json!({"name": "browser__lease", "arguments": {}});
    let reply = serve.modern("tools/call", call);
    let text = reply["result"]["content"][0]["text"].as_str();
    serde_json::from_str(text.unwrap_or_else(|| panic!("{reply}"))).unwrap()
}

fn a_grant_gets_a_lease_until_its_session_is_revoked(daemon: bool) {
    let env = Env::new();
    let server = env.tmp.join("adapter.py");
    std::fs::write(&server, ADAPTER).unwrap();
    std::fs::create_dir_all(&env.state).unwrap();
    let config = format!(
        "[routes.browser]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\n\
         lifecycle = \"keep-alive\"\nargs = [\"{}\"]\nlease_channel = true\n",
        server.display()
    );
    std::fs::write(env.state.join(brand::CONFIG_FILE), config).unwrap();
    assert!(env.run(&["up"]).status.success());
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let start =
        |agent: &str| Serve::spawn_as(&env, &format!(r#""$BIN" mcp serve --agent {agent}"#), "");
    let (mut codex, mut other) = (start("codex"), start("other"));
    let refused = |id: &str, why: &str| json!({"type": "refused", "request_id": id, "reason": why});
    assert_eq!(ask(&mut codex), refused("r1", "not_granted"));

    let grant = env.run(&["browser", "grant", "codex", "--identity", "work"]);
    assert!(grant.status.success(), "{grant:?}");
    let lease = ask(&mut codex);
    assert_eq!(lease["type"], "lease", "daemon={daemon}: {lease}");
    assert_eq!(lease["request_id"], "r2");
    assert_eq!(lease["capabilities"], json!(["seam.lease"]));
    assert_eq!(lease["lease"]["payload_type"], "session_lease");
    assert_eq!(ask(&mut other), refused("r1", "not_granted"));

    let store = Store::open(&env.state.join("state.db")).unwrap();
    let id = lease["lease_id"].as_str().unwrap();
    let stored = store.browser_lease(id).unwrap().unwrap();
    assert_eq!((&*stored.agent, stored.revoked_at_ms), ("codex", None));
    let session = uuid::Uuid::from_bytes(stored.session.unwrap().root).to_string();
    // Revoked, the session's calls no longer reach its adapter.
    let revoke = env.run(&["revoke", &session]);
    assert!(revoke.status.success(), "{revoke:?}");
    let log = store.browser_revocations_after(0).unwrap();
    assert_eq!(log.len(), 1, "daemon={daemon}: {log:?}");
    assert_eq!((&*log[0].kind, &*log[0].target), ("lease", id));
    codex.close();
    other.close();
}

#[test]
fn a_grant_gets_a_lease_until_its_session_is_revoked_through_the_daemon() {
    a_grant_gets_a_lease_until_its_session_is_revoked(true);
}

#[test]
fn a_grant_gets_a_lease_until_its_session_is_revoked_without_the_daemon() {
    a_grant_gets_a_lease_until_its_session_is_revoked(false);
}

/// What `lease.sock` answers an adapter that names `agent`, until it hangs up.
fn ask_directly(env: &Env, agent: Option<&str>) -> Vec<Value> {
    let mut request = json!({"type": "lease_request", "generation": "seam/v1",
        "tool": {"name": "browser-relay", "version": "1"}, "capabilities": ["seam.lease"],
        "request_id": "d", "scopes": ["act"],
        "session_key": "c9PTXRESByL3b-gtfdlPQ3ymQY65N8ivte1EF4MnndI"});
    if let Some(agent) = agent {
        request["agent"] = json!(agent);
    }
    let mut socket = UnixStream::connect(env.state.join("lease.sock")).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    socket.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut heard = String::new();
    socket.read_to_string(&mut heard).unwrap();
    heard
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// One request, one reply, then latch hangs up. Only an agent with a live direct grant gets a
/// lease, and every other hears the same.
#[test]
fn an_adapter_outside_latch_gets_a_lease_from_a_direct_grant_only() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    let socket = env.state.join("lease.sock");
    let mode = socket.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    for (agent, extra) in [("codex", Some("--direct")), ("fronted", None)] {
        let mut grant = vec!["browser", "grant", agent, "--identity", "work"];
        grant.extend(extra);
        assert!(env.run(&grant).status.success());
    }
    let refused = [json!({"type": "refused", "request_id": "d", "reason": "not_granted"})];
    for agent in [None, Some("fronted"), Some("nobody")] {
        assert_eq!(ask_directly(&env, agent), refused, "{agent:?}");
    }
    let [lease] = &ask_directly(&env, Some("codex"))[..] else {
        panic!("not one reply");
    };
    assert_eq!(lease["type"], "lease", "{lease}");
    let store = Store::open(&env.state.join("state.db")).unwrap();
    let id = lease["lease_id"].as_str().unwrap();
    let stored = store.browser_lease(id).unwrap().unwrap();
    assert_eq!((&*stored.agent, stored.session), ("codex", None));

    let revoke = env.run(&["browser", "revoke", "agent", "codex"]);
    assert!(revoke.status.success(), "{revoke:?}");
    let cut = store.browser_lease(id).unwrap().unwrap();
    assert!(cut.revoked_at_ms.is_some());
    assert_eq!(ask_directly(&env, Some("codex")), refused);

    assert!(env.run(&["up", "--stop"]).status.success());
    assert!(!socket.exists());
}
