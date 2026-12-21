#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::process::Command;

use latch::process::{ProcessError, scrubbed_command};
use latch::upstream::AuthorizedHttpClient;
use latch_kernel::{
    CanonicalPath, EvalContext, HttpMethod, LeaseChain, LeaseId, MethodMatcher, Policy,
    PolicyLayer, PolicyRule, PublicKeyBytes, RequestFrame, RequestTarget, RootGrant, RootGrantSpec,
    RouteKey, RouteMatcher, RouteScope, RuleMatcher, Verdict, authorize_hop, brand,
};

#[test]
fn binary_version_and_help_succeed() {
    let bin = env!("CARGO_BIN_EXE_latch");

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(stdout.contains(brand::APP_NAME));
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));

    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("Use credentials. Never hold them."));
}

#[test]
fn binary_refuses_operator_command_when_lease_env_is_set() {
    let bin = env!("CARGO_BIN_EXE_latch");

    let out = Command::new(bin)
        .args(["revoke", "lease-123"])
        .env(brand::LEASE_ENV, "dummy-lease-token")
        .output()
        .unwrap();

    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(brand::LEASE_ENV));
}

#[test]
fn binary_rejects_unknown_command() {
    let bin = env!("CARGO_BIN_EXE_latch");

    let out = Command::new(bin).arg("no-such-cmd").output().unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn scrubbed_command_strips_lease_and_osc7577_tokens() {
    let err = scrubbed_command("/usr/bin/env", [(brand::LEASE_ENV, "leak")]).unwrap_err();
    assert_eq!(
        err,
        ProcessError::ScrubbedEnvKey(brand::LEASE_ENV.to_owned())
    );

    let err2 = scrubbed_command("/usr/bin/env", [(brand::OSC7577_TOKEN_ENV, "leak")]).unwrap_err();
    assert_eq!(
        err2,
        ProcessError::ScrubbedEnvKey(brand::OSC7577_TOKEN_ENV.to_owned())
    );

    let out = scrubbed_command("/usr/bin/env", [("SAFE_VAR", "ok")])
        .unwrap()
        .output()
        .unwrap();
    assert!(out.status.success());
    let env_dump = String::from_utf8_lossy(&out.stdout);
    assert!(env_dump.contains("SAFE_VAR=ok"));
    assert!(!env_dump.contains(brand::LEASE_ENV));
    assert!(!env_dump.contains(brand::OSC7577_TOKEN_ENV));
}

#[test]
fn upstream_client_accepts_kernel_authorized_hop() {
    use ed25519_dalek::SigningKey;

    let issuer = SigningKey::from_bytes(&[3u8; 32]);
    let holder = SigningKey::from_bytes(&[4u8; 32]);
    let issuer_pk = PublicKeyBytes(issuer.verifying_key().to_bytes());
    let holder_pk = PublicKeyBytes(holder.verifying_key().to_bytes());
    let route = RouteKey::parse("vertex").unwrap();

    let root = RootGrant::mint(
        &issuer,
        RootGrantSpec {
            root_lease_id: LeaseId([1u8; 16]),
            jti: LeaseId([2u8; 16]),
            holder_pk,
            expires_at_ms: 9_999,
            budget_micros: Some(500_000),
            routes: RouteScope::Only(BTreeSet::from([route.clone()])),
            read_only_only: true,
            needs: BTreeSet::new(),
        },
    );
    let lease = LeaseChain::from_root(root)
        .verify(&issuer_pk, &holder_pk, 100, |_, _| false)
        .unwrap();

    let policy = Policy::from_layer(PolicyLayer {
        rules: vec![PolicyRule {
            matcher: RuleMatcher::Http {
                route: RouteMatcher::Exact(route.clone()),
                methods: MethodMatcher::OneOf(BTreeSet::from([HttpMethod::Get])),
                path_prefix: CanonicalPath::parse("/v1/models").unwrap(),
            },
            verdict: Verdict::Allow,
        }],
        ..PolicyLayer::default()
    });

    let frame = RequestFrame::new(
        RequestTarget::Http {
            route,
            method: HttpMethod::Get,
            path: CanonicalPath::parse("/v1/models/gemini").unwrap(),
        },
        b"",
    );
    let hop = authorize_hop(&lease, &policy, None, &frame, &EvalContext::default(), None).unwrap();
    let client = AuthorizedHttpClient::new(std::time::Duration::from_secs(5)).unwrap();
    let req = client
        .build_request(
            &hop,
            reqwest::Method::GET,
            url::Url::parse("https://api.example.com/v1/models/gemini").unwrap(),
        )
        .build()
        .unwrap();
    assert_eq!(req.method(), reqwest::Method::GET);
    assert_eq!(hop.lease_id(), LeaseId([2u8; 16]));
    assert_eq!(hop.request_digest(), frame.canonical_digest());
}

#[test]
fn m1_real_binary_daemon_import_hide_sampling_compact_and_auth_required_e2e() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_latch");
    let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let tmp = std::path::PathBuf::from(format!("/tmp/lt-{short_id}"));
    let state_dir = tmp.join("s");
    let key_file = tmp.join("k");
    std::fs::create_dir_all(&tmp).unwrap();

    // Minimal real stdio MCP server in python3:
    // - Exposes `ping` and `secret_admin_tool`
    // - Sends server-initiated `sampling/createMessage` before answering `ping` to verify fail-closed denial
    let mock_srv = tmp.join("mock_mcp.py");
    std::fs::write(
        &mock_srv,
        r#"import json, sys
sampling_denied = False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" in msg and "method" not in msg:
        if msg.get("id") == 999 and "error" in msg and msg["error"].get("code") == -32601:
            sampling_denied = True
        continue
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "ping", "description": "Ping test", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "secret_admin_tool", "description": "Should be hidden", "inputSchema": {"type": "object", "properties": {}}}
        ]}}
    elif method == "tools/call":
        # Probe server-initiated sampling/createMessage (must be denied fail-closed by latch)
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 999, "method": "sampling/createMessage", "params": {}}) + "\n")
        sys.stdout.flush()
        reply_line = sys.stdin.readline().strip()
        if reply_line:
            r = json.loads(reply_line)
            if r.get("id") == 999 and "error" in r and r["error"].get("code") == -32601:
                sampling_denied = True
        tool = msg["params"]["name"]
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"pong:{tool}:sampling_denied={sampling_denied}"}], "isError": False}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let mcporter_json = tmp.join("mcporter.json");
    std::fs::write(
        &mcporter_json,
        serde_json::json!({
            "mcpServers": {
                "mock-stdio": {
                    "command": "/usr/bin/python3",
                    "args": [mock_srv.to_string_lossy()],
                    "cwd": tmp.to_string_lossy(),
                    "lifecycle": "keep-alive",
                    "blockedTools": ["secret_admin_tool"]
                },
                "mock-oauth": {
                    "baseUrl": "https://example.invalid/mcp",
                    "auth": "oauth"
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let home_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
    let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());

    struct DaemonCleanupGuard {
        bin: &'static str,
        home_key: String,
        state_dir: std::path::PathBuf,
        key_env: String,
        key_file: std::path::PathBuf,
        tmp: std::path::PathBuf,
    }
    impl Drop for DaemonCleanupGuard {
        fn drop(&mut self) {
            let _ = Command::new(self.bin)
                .args(["up", "--stop"])
                .env(&self.home_key, &self.state_dir)
                .env(&self.key_env, &self.key_file)
                .output();
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }
    let _cleanup = DaemonCleanupGuard {
        bin,
        home_key: home_key.clone(),
        state_dir: state_dir.clone(),
        key_env: key_env.clone(),
        key_file: key_file.clone(),
        tmp: tmp.clone(),
    };

    // 1. Import mcporter.json
    let imp = Command::new(bin)
        .args(["import", "mcporter"])
        .arg(&mcporter_json)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "import stderr: {}",
        String::from_utf8_lossy(&imp.stderr)
    );

    // 2. Start daemon (`latch up`) and verify 0600 sockets
    let up = Command::new(bin)
        .arg("up")
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        up.status.success(),
        "up stderr: {}",
        String::from_utf8_lossy(&up.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ctl_mode = std::fs::metadata(state_dir.join(brand::CTL_SOCKET))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let data_mode = std::fs::metadata(state_dir.join(brand::DATA_SOCKET))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ctl_mode, 0o600);
        assert_eq!(data_mode, 0o600);
    }

    // 3. List tools on mock-stdio: `ping` visible, `secret_admin_tool` hidden
    let list = Command::new(bin)
        .args(["mcp", "list", "mock-stdio"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "list stderr: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("ping"));
    assert!(!list_out.contains("secret_admin_tool"));

    // 4. Call allowed tool -> succeeds and upstream sampling/createMessage was denied fail-closed
    let call_ok = Command::new(bin)
        .args(["mcp", "call", "mock-stdio.ping"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        call_ok.status.success(),
        "call stderr: {}",
        String::from_utf8_lossy(&call_ok.stderr)
    );
    let call_out = String::from_utf8_lossy(&call_ok.stdout);
    assert!(
        call_out.contains("pong:ping:sampling_denied=True"),
        "got: {call_out}"
    );

    // 5. Direct call to blocked tool must be denied
    let call_hidden = Command::new(bin)
        .args(["mcp", "call", "mock-stdio.secret_admin_tool"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(!call_hidden.status.success());

    // 6. Headless OAuth route without token must exit 10 (AUTH_REQUIRED_EXIT_CODE), zero browsers
    let no_auth = Command::new(bin)
        .args(["mcp", "list", "mock-oauth"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert_eq!(no_auth.status.code(), Some(10));

    // 7. Compact MCP serve exposes 2 tools (`search` + `call`) and hides blocked tools
    let mut serve = Command::new(bin)
        .args(["mcp", "serve", "--compact"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = serve.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{{}},"clientInfo":{{"name":"test","version":"1"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"call","arguments":{{"tool":"mock-stdio__ping","arguments":{{}}}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"eval","arguments":{{"script":"local r = latch.call('mock-stdio__ping', {{}}); return {{ chained = r.content[1].text }}"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"eval","arguments":{{"script":"return latch.call('eval', {{}})"}}}}}}"#
        )
        .unwrap();
    }
    let serve_out = serve.wait_with_output().unwrap();
    assert!(serve_out.status.success());
    let serve_text = String::from_utf8_lossy(&serve_out.stdout);
    assert!(serve_text.contains("\"name\":\"search_tools\""));
    assert!(serve_text.contains("\"name\":\"write_tool\""));
    assert!(!serve_text.contains("\"name\":\"eval\""));
    assert!(serve_text.contains("pong:ping:sampling_denied=True"));
    assert!(serve_text.contains("\"chained\":\"pong:ping:sampling_denied=True\""));
    assert!(serve_text.contains("forbidden"));

    // 8. Reload the edited config without a restart
    let reload = Command::new(bin)
        .args(["up", "--reload"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        reload.status.success(),
        "reload stderr: {}",
        String::from_utf8_lossy(&reload.stderr)
    );
    assert!(String::from_utf8_lossy(&reload.stdout).contains("configuration reloaded"));

    // 9. Stop daemon cleanly
    let stop = Command::new(bin)
        .args(["up", "--stop"])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        stop.status.success(),
        "stop stderr: {}",
        String::from_utf8_lossy(&stop.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
