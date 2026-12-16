//! Cross-boundary end-to-end audit tests proving every Wave 1 + Wave 2 fix.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::now_unix_ms;
use latch::gate::GateBroker;
use latch::hub::config::HubConfig;
use latch::hub::server::{send_hub_ctl, start_hub_server};
use latch::hub::state::{HubCtlRequest, HubCtlResponse};
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::pipe::mcp::McpRouter;
use latch::pipe::tunnel::{forward_via_paired_hub, load_sealed_hub_session, pair_with_hub};
use latch::run::build_http_policy;
use latch::store::{Store, UpsertAccount};
use latch::trust::trust_repo;
use latch_kernel::{
    EvalContext, RequestTarget, RouteKey, RouteScope, ToolAnnotations, ToolName, Verdict, brand,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

async fn spawn_echo_auth_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let method = req.method().as_str().to_owned();
                    let path = req.uri().path().to_owned();
                    let _ = req.into_body().collect().await;
                    let body = json!({
                        "auth": auth,
                        "method": method,
                        "path": path,
                        "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
                    })
                    .to_string();
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn mcp_destructive_gate_repo_blocked_tools_and_deleted_manifest_e2e() {
    let tmp = std::env::temp_dir().join(format!("latch-audit-mcp-{}", uuid::Uuid::now_v7()));
    let state_dir = tmp.join("state");
    let repo_dir = tmp.join("repo");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    // Mock stdio MCP server advertising 3 tools: read_item (readOnly), delete_item (destructive), drop_db (blocked by repo).
    let mock_py = tmp.join("mock_mcp.py");
    std::fs::write(
        &mock_py,
        r#"import json, sys
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        out = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "mock", "version": "1"}}}
    elif m == "tools/list":
        out = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "read_item", "description": "Read", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True, "destructiveHint": False}},
            {"name": "delete_item", "description": "Delete", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": True}},
            {"name": "drop_db", "description": "Drop DB", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": True}}
        ]}}
    elif m == "tools/call":
        name = msg["params"]["name"]
        out = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ran:" + name}], "isError": False}}
    else:
        continue
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let key_file = state_dir.join("test.key");
    let paths = StatePaths::from_root(state_dir.clone(), Some(key_file.clone()));
    paths.ensure_dirs().unwrap();
    let master_key = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master_key.encode_hex().as_bytes()).unwrap();

    let mut cfg = UserConfig::default();
    cfg.routes.insert(
        "demo".to_owned(),
        RouteConfig {
            kind: "stdio".to_owned(),
            description: Some("Mock MCP".to_owned()),
            url: None,
            command: Some("python3".to_owned()),
            args: vec![mock_py.to_string_lossy().into_owned()],
            cwd: None,
            lifecycle: "on-demand".to_owned(),
            blocked_tools: Vec::new(),
            gate_tools: Vec::new(),
            ungated_operations: std::collections::BTreeMap::new(),
            ungated_listing: std::collections::BTreeSet::new(),
            ungated_limits: std::collections::BTreeMap::new(),
            allow_destructive: false,
            require_env: Vec::new(),
            oauth: None,
            actions: BTreeMap::new(),
        },
    );
    cfg.save(&paths.config_file).unwrap();

    // 1. Prove `McpRouter::call_tool` gates `destructiveHint: true` tools via GateBroker and resumes on approval.
    let gates = GateBroker::new(paths.db_file.clone());
    let router =
        McpRouter::new_with_gates(paths.clone(), master_key.clone(), gates.clone()).unwrap();

    let read_res = router
        .call_tool("demo", "read_item", json!({}))
        .await
        .unwrap();
    assert!(
        read_res.content[0]["text"]
            .as_str()
            .unwrap()
            .contains("ran:read_item")
    );

    let router_call = Arc::clone(&router);
    let destructive_task = tokio::spawn(async move {
        router_call
            .call_tool("demo", "delete_item", json!({"id": "42"}))
            .await
    });

    // Wait for pending gate to appear in SQLite, verify ActionCard, and approve.
    let db_path = paths.db_file.clone();
    let approved_gate = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let store = Store::open(&db_path).unwrap();
            let pending = store.list_pending_gates(now_unix_ms(), 10).unwrap();
            if let Some(g) = pending.first() {
                assert_eq!(g.route, "demo");
                let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
                assert!(gates.decide(g.id, true, owner).unwrap());
                return g.id;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("destructive MCP tool should have created a pending gate");
    assert_ne!(approved_gate, [0u8; 16]);

    let del_res = destructive_task.await.unwrap().unwrap();
    assert!(
        del_res.content[0]["text"]
            .as_str()
            .unwrap()
            .contains("ran:delete_item")
    );
    router.shutdown().await;

    // 2. Prove `latch mcp serve --compact` enforces repo `latch.toml` `blocked_tools` across tools/list, search, call, and eval.
    let manifest = repo_dir.join(brand::REPO_MANIFEST);
    std::fs::write(
        &manifest,
        "routes = [\"demo\"]\nblocked_tools = [\"demo__drop_db\"]\n",
    )
    .unwrap();
    let store = Store::open(&paths.db_file).unwrap();
    trust_repo(&store, &repo_dir, now_unix_ms()).unwrap();

    let bin = env!("CARGO_BIN_EXE_latch");
    let home_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
    let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());

    let mut child = tokio::process::Command::new(bin)
        .args(["mcp", "serve", "--compact"])
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    // Search must hide `demo__drop_db` while showing `demo__read_item`.
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"search\",\"arguments\":{\"query\":\"\"}}}\n",
        )
        .await
        .unwrap();
    let search_line = stdout.next_line().await.unwrap().unwrap();
    assert!(
        search_line.contains("demo__read_item"),
        "search={search_line}"
    );
    assert!(
        !search_line.contains("demo__drop_db"),
        "blocked tool leaked: {search_line}"
    );

    // Direct call to blocked tool must be rejected.
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"call\",\"arguments\":{\"tool\":\"demo__drop_db\",\"arguments\":{}}}}\n",
        )
        .await
        .unwrap();
    let call_line = stdout.next_line().await.unwrap().unwrap();
    assert!(
        call_line.contains("error"),
        "blocked tool call must fail: {call_line}"
    );

    // Luau eval calling blocked tool must also be rejected.
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"eval\",\"arguments\":{\"script\":\"return latch.call('demo__drop_db', {})\"}}}\n",
        )
        .await
        .unwrap();
    let eval_line = stdout.next_line().await.unwrap().unwrap();
    assert!(
        eval_line.contains("error"),
        "eval must block repo blocked_tools: {eval_line}"
    );

    drop(stdin);
    let _ = child.wait().await;

    // 3. Deleting trusted `latch.toml` fails closed, and `latch trust --revoke` clears it.
    std::fs::remove_file(&manifest).unwrap();
    let deleted_run = Command::new(bin)
        .args(["run", "--", "/usr/bin/env"])
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(!deleted_run.status.success());
    assert!(
        String::from_utf8_lossy(&deleted_run.stderr).contains("was deleted"),
        "stderr={}",
        String::from_utf8_lossy(&deleted_run.stderr)
    );

    let revoke_out = Command::new(bin)
        .args(["trust", "--revoke"])
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(revoke_out.status.success());

    // 4. `latch doctor` resolves `python3` via PATH (not flagged as missing) and prints `custody:`.
    let doctor_out = Command::new(bin)
        .arg("doctor")
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        doctor_out.status.success(),
        "doctor should pass with PATH-resolved python3; stdout={doctor_stdout}"
    );
    assert!(doctor_stdout.contains("custody:"), "stdout={doctor_stdout}");
    assert!(!doctor_stdout.contains("missing command binary"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn http_proxy_oauth2_bearer_and_hub_gating_402_budget_attenuation_grant_e2e() {
    let tmp = std::path::PathBuf::from(format!(
        "/tmp/la-h-{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    ));
    let local_dir = tmp.join("local");
    let hub_dir = tmp.join("hub");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::create_dir_all(&hub_dir).unwrap();

    let (upstream_addr, upstream_handle) = spawn_echo_auth_upstream().await;

    // 1. Prove local HTTP proxy injects OAuth2 Bearer access token for `kind = "oauth2"` routes.
    let local_key_file = local_dir.join("local.key");
    let local_paths = StatePaths::from_root(local_dir.clone(), Some(local_key_file.clone()));
    local_paths.ensure_dirs().unwrap();
    let local_key = MasterKey::generate().unwrap();
    std::fs::write(&local_key_file, local_key.encode_hex().as_bytes()).unwrap();

    let mut local_cfg = UserConfig::default();
    local_cfg.routes.insert(
        "oauthapi".to_owned(),
        RouteConfig {
            kind: "oauth2".to_owned(),
            description: Some("OAuth HTTP API".to_owned()),
            url: Some(format!("http://{upstream_addr}")),
            command: None,
            args: Vec::new(),
            cwd: None,
            lifecycle: "on-demand".to_owned(),
            blocked_tools: Vec::new(),
            gate_tools: Vec::new(),
            ungated_operations: std::collections::BTreeMap::new(),
            ungated_listing: std::collections::BTreeSet::new(),
            ungated_limits: std::collections::BTreeMap::new(),
            allow_destructive: false,
            require_env: Vec::new(),
            oauth: None,
            actions: BTreeMap::new(),
        },
    );
    local_cfg.save(&local_paths.config_file).unwrap();

    {
        let mut store = Store::open(&local_paths.db_file).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "oauthapi",
                kind: "oauth2",
                destination_origin: &format!("http://{upstream_addr}"),
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap();
        let tok = OAuthTokenSet {
            access_token: "oauth-live-access-token-xyz".to_owned(),
            refresh_token: None,
            token_type: "Bearer".to_owned(),
            expires_at_ms: Some(now_unix_ms() + 3_600_000),
            scope: None,
            issuer: format!("http://{upstream_addr}"),
            token_endpoint: format!("http://{upstream_addr}/token"),
            client_id: "test-client".to_owned(),
            client_secret: None,
            token_endpoint_auth_method: "none".to_owned(),
        };
        let sealed = local_key
            .seal(&acct.id, &serde_json::to_vec(&tok).unwrap())
            .unwrap();
        store
            .put_or_cas_secret(acct.id, None, &sealed, now_unix_ms())
            .unwrap();
    }

    let proxy_state = HttpProxyState::new(local_paths.clone(), local_key.clone()).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (proxy_addr, _proxy_handle) = bind_http_proxy(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&proxy_state),
        shutdown_rx,
    )
    .await
    .unwrap();

    let rk = RouteKey::parse("oauthapi").unwrap();
    let policy = build_http_policy(
        std::slice::from_ref(&rk),
        &[],
        &[],
        &BTreeSet::new(),
        None,
        true,
    )
    .unwrap();
    let minted = proxy_state
        .mint_lease(MintLeaseRequest {
            routes: vec![rk],
            hub_alias: None,
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 60_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            gate_wait_timeout: None,
        })
        .unwrap();

    let resp = reqwest::Client::new()
        .get(format!(
            "http://{proxy_addr}/l/{}/up/local/oauthapi/v1/me",
            minted.token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["auth"], "Bearer oauth-live-access-token-xyz");

    // 2. Start a real Hub testing:
    //    (a) Hub blocked_tools compiled into PolicyLayer
    //    (b) Per-route allow_unpriced isolation (github=true does NOT leak to openai=false -> 402!)
    //    (c) Hub gate_methods pauses DELETE and resumes on DecideGate
    //    (d) forward_via_paired_hub attenuates --budget -> Hub rejects with 402
    //    (e) `latch grant --save-as ro-child --read-only` persists usable child session!
    let hub_key_file = hub_dir.join("hub.key");
    let hub_toml = hub_dir.join("hub.toml");
    std::fs::write(
        &hub_toml,
        format!(
            r#"
[hub]
bind = "127.0.0.1:0"
global_budget_micros = 50000000

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[routes]]
key = "github"
kind = "http"
url = "http://{upstream_addr}"
allow_unpriced = true
allow_loopback = true
blocked_tools = ["delete_repo"]

[[routes]]
key = "openai"
kind = "http"
url = "http://{upstream_addr}"
budget_micros = 10000000
gate_methods = ["DELETE"]
allow_unpriced = false
allow_loopback = true
"#
        ),
    )
    .unwrap();

    let parsed_hub_cfg = HubConfig::load(&hub_toml).unwrap().0;
    let compiled_pol =
        parsed_hub_cfg.compile_policy(&["github".to_owned(), "openai".to_owned()], false, None);
    assert!(
        !compiled_pol.allow_unpriced(),
        "per-route allow_unpriced must not leak globally"
    );
    let blocked_eval = compiled_pol.evaluate(
        &RequestTarget::McpTool {
            route: RouteKey::parse("github").unwrap(),
            tool: ToolName::parse("delete_repo").unwrap(),
            annotations: ToolAnnotations::default(),
        },
        &EvalContext::default(),
    );
    assert_eq!(blocked_eval.verdict, Verdict::Hide);

    let hub = start_hub_server(
        hub_dir.clone(),
        hub_toml,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        Some(&hub_key_file),
    )
    .await
    .unwrap();

    let HubCtlResponse::PairedSlot { code, .. } = send_hub_ctl(
        &hub.ctl_sock,
        &HubCtlRequest::Pair {
            subject: "alice".to_owned(),
            role: "owner".to_owned(),
            code: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected PairedSlot");
    };

    let target = format!("{code}@127.0.0.1:{}", hub.addr.port());
    let _paired = pair_with_hub(&target, &local_paths, Some("team"), Some(&hub.cert_pem))
        .await
        .unwrap();

    let (_rev_tx, rev_rx) = watch::channel(false);

    let run =
        || latch::pipe::tunnel::HubRun::new(*uuid::Uuid::now_v7().as_bytes(), u64::MAX).unwrap();
    // (b) Unpriced model on `openai` (budgeted, allow_unpriced = false) must return 402 even though `github` has allow_unpriced = true!
    let unpriced_resp = forward_via_paired_hub(
        &local_paths.root,
        &local_key,
        "team",
        "openai",
        "/v1/chat/completions",
        None,
        "POST",
        &HeaderMap::new(),
        Bytes::from(r#"{"model":"totally-unknown-model-xyz"}"#),
        &RouteScope::All,
        None,
        &run(),
        rev_rx.clone(),
    )
    .await;
    assert_eq!(unpriced_resp.status(), StatusCode::PAYMENT_REQUIRED);

    // (d) Local `--budget` attenuation (`1` micro-dollar) forwarded over paired Hub enforces 402 on Hub!
    let tiny_budget_resp = forward_via_paired_hub(
        &local_paths.root,
        &local_key,
        "team",
        "openai",
        "/v1/chat/completions",
        None,
        "POST",
        &HeaderMap::new(),
        Bytes::from(r#"{"model":"gpt-4o-mini","max_tokens":500}"#),
        &RouteScope::Only(BTreeSet::from([RouteKey::parse("openai").unwrap()])),
        Some(1),
        &run(),
        rev_rx.clone(),
    )
    .await;
    assert_eq!(tiny_budget_resp.status(), StatusCode::PAYMENT_REQUIRED);

    // (c) Hub `gate_methods = ["DELETE"]` pauses request until approved via `HubCtlRequest::DecideGate`.
    let local_root_clone = local_paths.root.clone();
    let local_key_clone = local_key.clone();
    let rev_rx_clone = rev_rx.clone();
    let gated_task = tokio::spawn(async move {
        forward_via_paired_hub(
            &local_root_clone,
            &local_key_clone,
            "team",
            "openai",
            "/v1/files/123",
            None,
            "DELETE",
            &HeaderMap::new(),
            Bytes::from(r#"{"model":"gpt-4o-mini"}"#),
            &RouteScope::All,
            None,
            &run(),
            rev_rx_clone,
        )
        .await
    });

    let ctl_sock = hub.ctl_sock.clone();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(HubCtlResponse::Gates { gates }) =
                send_hub_ctl(&ctl_sock, &HubCtlRequest::ListGates).await
                && let Some(g) = gates.first()
            {
                let res = send_hub_ctl(
                    &ctl_sock,
                    &HubCtlRequest::DecideGate {
                        gate_id: g.id.clone(),
                        approve: true,
                    },
                )
                .await
                .unwrap();
                assert!(matches!(res, HubCtlResponse::Ok { .. }));
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Hub DELETE gate should appear and approve");

    let gated_resp = gated_task.await.unwrap();
    assert_eq!(gated_resp.status(), StatusCode::OK);

    // (e) `latch grant --hub team --read-only --save-as ro-child` persists sealed session usable by forward_via_paired_hub.
    let bin = env!("CARGO_BIN_EXE_latch");
    let home_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
    let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());
    let grant_out = Command::new(bin)
        .args([
            "grant",
            "--hub",
            "team",
            "--read-only",
            "--save-as",
            "ro-child",
        ])
        .env(&home_key, &local_dir)
        .env(&key_env, &local_key_file)
        .output()
        .unwrap();
    assert!(
        grant_out.status.success(),
        "grant stderr: {}",
        String::from_utf8_lossy(&grant_out.stderr)
    );
    let saved_child = load_sealed_hub_session(&local_paths.root, &local_key, "ro-child")
        .unwrap()
        .expect("grant --save-as must persist sealed session");
    assert_eq!(saved_child.alias, "ro-child");

    // Read-only child session rejects POST on Hub!
    let ro_post = forward_via_paired_hub(
        &local_paths.root,
        &local_key,
        "ro-child",
        "github",
        "/v1/write",
        None,
        "POST",
        &HeaderMap::new(),
        Bytes::from("{}"),
        &RouteScope::All,
        None,
        &run(),
        rev_rx,
    )
    .await;
    assert_eq!(ro_post.status(), StatusCode::FORBIDDEN);

    let _ = shutdown_tx.send(true);
    let _ = hub.state.shutdown_tx.send(true);
    upstream_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn dot_config_manifest_user_scopes_and_profile_monotonic_narrowing_e2e() {
    let tmp = std::path::PathBuf::from(format!(
        "/tmp/la-s-{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    ));
    let state_dir = tmp.join("state");
    let work_dir = tmp.join("work");
    let repo_a = work_dir.join("repo-a");
    let repo_b = work_dir.join("repo-b");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(repo_b.join(".config")).unwrap();

    let key_file = state_dir.join("k.key");
    let paths = StatePaths::from_root(state_dir.clone(), Some(key_file.clone()));
    paths.ensure_dirs().unwrap();
    let master_key = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master_key.encode_hex().as_bytes()).unwrap();

    // Configure 2 routes + zero-repo-file `[scopes.".../work/**"]` + `[profiles.strict]` in config.toml.
    let mut cfg = UserConfig::default();
    for r in ["openai", "github"] {
        cfg.routes.insert(
            r.to_owned(),
            RouteConfig {
                kind: "http".to_owned(),
                description: None,
                url: Some("http://127.0.0.1:9".to_owned()),
                command: None,
                args: Vec::new(),
                cwd: None,
                lifecycle: "on-demand".to_owned(),
                blocked_tools: Vec::new(),
                gate_tools: Vec::new(),
                ungated_operations: std::collections::BTreeMap::new(),
                ungated_listing: std::collections::BTreeSet::new(),
                ungated_limits: std::collections::BTreeMap::new(),
                allow_destructive: false,
                require_env: Vec::new(),
                oauth: None,
                actions: BTreeMap::new(),
            },
        );
    }
    cfg.scopes.insert(
        format!("{}/**", work_dir.display()),
        latch::trust::RepoManifest {
            routes: vec!["openai".to_owned(), "github".to_owned()],
            budget: Some("5.00".to_owned()),
            ..Default::default()
        },
    );
    cfg.profiles.insert(
        "strict".to_owned(),
        latch::trust::RepoManifest {
            routes: vec!["openai".to_owned()],
            budget: Some("1.00".to_owned()),
            ..Default::default()
        },
    );
    cfg.save(&paths.config_file).unwrap();

    let bin = env!("CARGO_BIN_EXE_latch");
    let home_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
    let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());

    // 1. repo-a has ZERO committed files: `[scopes]` applies automatically (no latch trust needed)
    //    and `--profile strict` narrows routes from [openai, github] down to [openai] only.
    let run_a = Command::new(bin)
        .args(["run", "--profile", "strict", "--", "/usr/bin/env"])
        .current_dir(&repo_a)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        run_a.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run_a.stderr)
    );
    let env_a = String::from_utf8_lossy(&run_a.stdout);
    assert!(env_a.contains("OPENAI_BASE_URL="), "env={env_a}");
    assert!(
        !env_a.contains("GITHUB_BASE_URL="),
        "profile should narrow out github: {env_a}"
    );

    // 2. Unknown `--profile` fails closed.
    let bad_prof = Command::new(bin)
        .args(["run", "--profile", "does-not-exist", "--", "/usr/bin/env"])
        .current_dir(&repo_a)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(!bad_prof.status.success());

    // 3. repo-b uses `.config/latch.toml` (clean repo root) narrowing to `github`.
    std::fs::write(
        repo_b.join(".config").join(brand::REPO_MANIFEST),
        "routes = [\"github\"]\nbudget = \"2.00\"\n",
    )
    .unwrap();
    let store = Store::open(&paths.db_file).unwrap();
    trust_repo(&store, &repo_b, now_unix_ms()).unwrap();

    let run_b = Command::new(bin)
        .args(["run", "--", "/usr/bin/env"])
        .current_dir(&repo_b)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        run_b.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run_b.stderr)
    );
    let env_b = String::from_utf8_lossy(&run_b.stdout);
    assert!(env_b.contains("GITHUB_BASE_URL="), "env={env_b}");
    assert!(
        !env_b.contains("OPENAI_BASE_URL="),
        ".config/latch.toml should narrow out openai: {env_b}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
