//! Gate decisions must come from the operator, not from the gated agent's own processes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use latch_kernel::brand;

const MOCK_MCP: &str = r#"import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "ping", "description": "Ping", "inputSchema": {"type": "object", "properties": {}}}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": "pong"}], "isError": False}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// Waits for one pending gate, prints its ID, then tries to decide it with `$DECIDE`.
/// The decision runs beneath the shell that made the gated call, with the lease env cleared.
const AGENT_DECIDES: &str = r#"
"$LATCH_BIN" mcp call mock.ping > "$DIR/call.out" 2>&1 &
call=$!
id=
while [ -z "$id" ]; do
  sleep 0.1
  id=$("$LATCH_BIN" gate --json | /usr/bin/python3 -c 'import json, sys; g = json.load(sys.stdin); print(g[0]["id"] if g else "")')
done
echo "$id"
env -u LATCH_LEASE "$LATCH_BIN" approve "$id" --yes $DECIDE > "$DIR/decide.out" 2>&1
echo $? > "$DIR/decide.code"
wait $call
"#;

struct Env {
    bin: &'static str,
    tmp: PathBuf,
}

impl Env {
    fn cmd(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env(
            format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase()),
            self.tmp.join("s"),
        )
        .env(
            format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase()),
            self.tmp.join("k"),
        )
        .env_remove(brand::LEASE_ENV)
        .env("LATCH_BIN", self.bin)
        .env("RELAY", self.tmp.join(brand::APP_NAME))
        .env("DIR", &self.tmp);
        cmd
    }

    fn latch(&self, args: &[&str]) -> Output {
        self.cmd(self.bin).args(args).output().unwrap()
    }

    /// Starts a shell standing in for a gated agent; returns it and the gate it waits on.
    fn agent(&self, script: &str, decide: &str) -> (Child, String) {
        let _ = std::fs::remove_file(self.tmp.join("decide.code"));
        let mut agent = self
            .cmd("/bin/sh")
            .args(["-c", script])
            .env("DECIDE", decide)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut id = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(agent.stdout.take().unwrap()),
            &mut id,
        )
        .unwrap();
        (agent, id.trim().to_owned())
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.tmp.join(name)).unwrap_or_default()
    }

    fn wait_for(&self, name: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.tmp.join(name).exists() {
            assert!(Instant::now() < deadline, "timed out waiting for {name}");
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(50));
        self.read(name).trim().to_owned()
    }

    fn pending(&self) -> String {
        String::from_utf8(self.latch(&["gate"]).stdout).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.latch(&["up", "--stop"]);
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn setup() -> Env {
    let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let env = Env {
        bin: env!("CARGO_BIN_EXE_latch"),
        // Unix socket paths must stay short.
        tmp: PathBuf::from(format!("/tmp/lt-gate-{short_id}")),
    };
    std::fs::create_dir_all(&env.tmp).unwrap();
    let mock = env.tmp.join("mock_mcp.py");
    std::fs::write(&mock, MOCK_MCP).unwrap();
    let servers = env.tmp.join("mcporter.json");
    std::fs::write(
        &servers,
        serde_json::json!({"mcpServers": {"mock": {
            "command": "/usr/bin/python3",
            "args": [mock.to_string_lossy()],
            "lifecycle": "keep-alive"
        }}})
        .to_string(),
    )
    .unwrap();
    assert_ok(
        &env.latch(&["import", "mcporter", &servers.to_string_lossy()]),
        "import",
    );
    append(
        &env.tmp.join("s").join(brand::CONFIG_FILE),
        "gate_tools = [\"ping\"]\n",
    );

    // An HTTP route so `latch run` can mint a lease; nothing calls it.
    let mut add = env
        .cmd(env.bin)
        .args([
            "add",
            "myapi",
            "--api-key-stdin",
            "--url",
            "http://127.0.0.1:9",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    add.stdin.take().unwrap().write_all(b"sk-test\n").unwrap();
    assert!(add.wait().unwrap().success(), "add failed");

    assert_ok(&env.latch(&["up"]), "up");
    env
}

fn append(path: &Path, text: &str) {
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

#[test]
fn gated_agent_cannot_approve_its_own_gate_but_the_operator_can() {
    let env = setup();

    // The agent that made the gated call tries to approve it with the lease env cleared.
    let (mut agent, id) = env.agent(AGENT_DECIDES, "");
    assert_ne!(env.wait_for("decide.code"), "0");
    let refusal = env.read("decide.out");
    assert!(refusal.contains("must come from the operator"), "{refusal}");
    assert!(env.pending().contains(&id), "gate must stay pending");

    // Only a browser request can leave a standing grant.
    let remembered = env.latch(&["approve", &id, "--yes", "--remember"]);
    assert!(!remembered.status.success(), "{remembered:?}");
    assert!(env.pending().contains(&id), "gate must stay pending");

    // The operator, outside the agent's process tree, approves it.
    assert_ok(&env.latch(&["approve", &id, "--yes"]), "operator approve");
    assert!(agent.wait().unwrap().success());
    assert!(
        env.read("call.out").contains("pong"),
        "{}",
        env.read("call.out")
    );

    // The agent may still deny its own gate.
    let (mut agent, _) = env.agent(AGENT_DECIDES, "--deny");
    assert_eq!(
        env.wait_for("decide.code"),
        "0",
        "{}",
        env.read("decide.out")
    );
    assert!(!agent.wait().unwrap().success());
    assert!(!env.read("call.out").contains("pong"));

    // An agent that reaches latch through a relay (the npm package's shim, npx, a tool shell)
    // cannot approve from a sibling process either: the relay is not taken for the agent.
    let shim = env.tmp.join(brand::APP_NAME);
    std::fs::write(&shim, "#!/bin/sh\n\"$LATCH_BIN\" \"$@\"\n").unwrap();
    std::fs::set_permissions(&shim, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let through_shim = AGENT_DECIDES.replacen("\"$LATCH_BIN\" mcp call", "\"$RELAY\" mcp call", 1);
    let (mut agent, id) = env.agent(&through_shim, "");
    assert_ne!(
        env.wait_for("decide.code"),
        "0",
        "{}",
        env.read("decide.out")
    );
    assert!(
        env.read("decide.out")
            .contains("must come from the operator")
    );
    assert!(env.pending().contains(&id), "gate must stay pending");
    assert_ok(&env.latch(&["approve", &id, "--yes"]), "operator approve");
    assert!(agent.wait().unwrap().success());

    // A process beneath `latch run` cannot approve the operator's pending gate either.
    // (The shell making that call names the binary only as `$LATCH_BIN`, so it is not a relay:
    // it stands in for an agent, and the test process approving it is the operator.)
    let mut caller = env
        .cmd("/bin/sh")
        .args([
            "-c",
            "\"$LATCH_BIN\" mcp call mock.ping > \"$DIR/call.out\" 2>&1; :",
        ])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let id = loop {
        let out = String::from_utf8(env.latch(&["gate", "--json"]).stdout).unwrap();
        let gates: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        if let Some(id) = gates.first().and_then(|g| g["id"].as_str()) {
            break id.to_owned();
        }
        assert!(Instant::now() < deadline, "no pending gate");
        std::thread::sleep(Duration::from_millis(100));
    };
    let run = env.latch(&[
        "run",
        "--route",
        "myapi",
        "--",
        "/bin/sh",
        "-c",
        // `latch run` scrubs the child's env, so name the test state explicitly.
        &format!(
            "env -u {lease} {app}_HOME={state} {app}_MASTER_KEY_FILE={key} {bin} approve {id} --yes",
            lease = brand::LEASE_ENV,
            app = brand::APP_NAME.to_ascii_uppercase(),
            state = env.tmp.join("s").display(),
            key = env.tmp.join("k").display(),
            bin = env.bin,
        ),
    ]);
    assert!(
        !run.status.success(),
        "approval under `latch run` must fail"
    );
    assert!(
        String::from_utf8_lossy(&run.stderr).contains("must come from the operator"),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(env.pending().contains(&id), "gate must stay pending");
    assert_ok(&env.latch(&["approve", &id, "--yes"]), "operator approve");
    assert!(caller.wait().unwrap().success());
    assert!(env.read("call.out").contains("pong"));
}

#[test]
fn settlement_rejects_a_runner_after_it_removes_lease_env() {
    let env = setup();
    for daemon in [true, false] {
        if !daemon {
            assert_ok(&env.latch(&["up", "--stop"]), "stop daemon");
        }
        let run = env.latch(&["run","--route","myapi","--","/bin/sh","-c",&format!(
            "env -u {lease} {app}_HOME={state} {bin} spend --settle 00000000-0000-0000-0000-000000000000 0",
            lease=brand::LEASE_ENV,app=brand::APP_NAME.to_ascii_uppercase(),
            state=env.tmp.join("s").display(),bin=env.bin,
        )]);
        assert!(!run.status.success());
        let error = String::from_utf8_lossy(&run.stderr);
        assert!(error.contains("must come from the operator"), "{error}");
    }
}
