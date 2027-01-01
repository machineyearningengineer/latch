//! `stdio` MCP spawning: `on-demand` tool-list caching.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::pipe::mcp::McpRouter;
use serde_json::json;

/// `on-demand` stdio servers launch only for `tools/call`: tool lists come from a persistent
/// cache (survives router/daemon restarts) that a changed launch spec invalidates.
#[tokio::test]
async fn on_demand_stdio_tool_list_is_cached_across_restarts() {
    let tmp = std::env::temp_dir().join(format!("latch-stdio-cache-{}", uuid::Uuid::now_v7()));
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let spawn_log = tmp.join("spawns.log");
    let mock_py = tmp.join("mock_mcp.py");
    std::fs::write(
        &mock_py,
        r#"import json, sys
open(sys.argv[1], "a").write("spawn\n")
for raw in sys.stdin:
    if not raw.strip():
        continue
    msg = json.loads(raw)
    mid, m = msg.get("id"), msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "mock", "version": "1"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "ping", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": "pong"}], "isError": False}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let key_file = state_dir.join("test.key");
    let paths = StatePaths::from_root(state_dir.clone(), Some(key_file.clone()));
    paths.ensure_dirs().unwrap();
    let master_key = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master_key.encode_hex().as_bytes()).unwrap();

    let write_cfg = |extra_args: &[&str]| {
        let mut args = vec![
            mock_py.to_string_lossy().into_owned(),
            spawn_log.to_string_lossy().into_owned(),
        ];
        args.extend(extra_args.iter().map(|s| (*s).to_owned()));
        let mut cfg = UserConfig::default();
        cfg.routes.insert(
            "demo".to_owned(),
            RouteConfig {
                kind: "stdio".to_owned(),
                description: None,
                url: None,
                command: Some("python3".to_owned()),
                mcp: None,
                args,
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
                silence_secs: None,
                lease_channel: false,
                argument_rules: Vec::new(),
            },
        );
        cfg.save(&paths.config_file).unwrap();
    };
    let spawns = || {
        std::fs::read_to_string(&spawn_log)
            .unwrap_or_default()
            .lines()
            .count()
    };

    write_cfg(&[]);
    let router = McpRouter::new(paths.clone(), master_key.clone()).unwrap();
    assert_eq!(router.list_tools("demo").await.unwrap()[0].tool, "ping");
    router.list_tools("demo").await.unwrap();
    router.search_tools("", None).await.unwrap();
    assert_eq!(
        spawns(),
        1,
        "listing must launch the server once, then hit the cache"
    );

    let restarted = McpRouter::new(paths.clone(), master_key.clone()).unwrap();
    restarted.list_tools("demo").await.unwrap();
    assert_eq!(spawns(), 1, "cache must survive a router/daemon restart");

    let res = restarted
        .call_tool("demo", "ping", json!({}))
        .await
        .unwrap();
    assert_eq!(res.content[0]["text"], "pong");
    assert_eq!(spawns(), 2, "tools/call launches exactly one process");

    write_cfg(&["--changed"]);
    let reconfigured = McpRouter::new(paths.clone(), master_key.clone()).unwrap();
    reconfigured.list_tools("demo").await.unwrap();
    assert_eq!(
        spawns(),
        3,
        "a changed launch spec must invalidate the cache"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
