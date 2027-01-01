#![allow(clippy::unwrap_used)]
use super::*;

#[tokio::test]
async fn concurrent_discovery_coalesces_and_cache_outlives_idle_process() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let paths = StatePaths::from_root(root.clone(), None);
    paths.ensure_dirs().unwrap();
    let trace = root.join("trace");
    let script = root.join("mcp.py");
    std::fs::write(&script, include_str!("../../../tests/fixtures/mcp.py")).unwrap();
    std::fs::write(
        &paths.config_file,
        format!(
            r#"[routes.demo]
kind="stdio"
command="python3"
args=["{}","demo","{}"]
lifecycle="idle"
"#,
            script.display(),
            trace.display()
        ),
    )
    .unwrap();
    let router = McpRouter::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
    let (a, b) = tokio::join!(router.list_tools("demo"), router.list_tools("demo"));
    assert_eq!(a.unwrap()[0].tool, "ping");
    assert_eq!(b.unwrap()[0].tool, "ping");
    assert_eq!(router.active_keepalive_count().await, 1);
    router.stdio_pool.evict_idle(Duration::from_secs(300)).await;
    assert_eq!(router.active_keepalive_count().await, 1);
    router.stdio_pool.evict_idle(Duration::ZERO).await;
    router.list_tools("demo").await.unwrap();
    assert_eq!(router.active_keepalive_count().await, 0);
    let listing = "demo initialize\ndemo tools/list\n";
    assert_eq!(std::fs::read_to_string(&trace).unwrap(), listing);
    router.refresh_catalog("demo").await;
    router.list_tools("demo").await.unwrap();
    router.reload_config().await.unwrap();
    assert_eq!(router.active_keepalive_count().await, 1);
    let config = std::fs::read_to_string(&paths.config_file).unwrap();
    std::fs::write(&paths.config_file, config.replace("idle", "keep-alive")).unwrap();
    router.reload_config().await.unwrap();
    assert_eq!(router.active_keepalive_count().await, 0);
    router.list_tools("demo").await.unwrap();
    assert_eq!(std::fs::read_to_string(trace).unwrap(), listing.repeat(3));
    router.stdio_pool.evict_idle(Duration::ZERO).await;
    assert_eq!(router.active_keepalive_count().await, 1);
    // Dropping an in-flight gated MCP call (e.g. fail-fast batch) must
    // withdraw its unique prompt. A later approval must fail.
    std::fs::write(
        &paths.config_file,
        format!("{config}gate_tools=[\"ping\"]\n"),
    )
    .unwrap();
    router.reload_config().await.unwrap();
    let store = Store::open(&paths.db_file).unwrap();
    let gate = {
        let call = router.call_tool("demo", "ping", json!({}));
        tokio::pin!(call);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    result = &mut call => panic!("unexpected early result: {result:?}"),
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {
                        if let Some(gate) = store.list_pending_gates(now_unix_ms(), 1).unwrap().pop() {
                            break gate;
                        }
                    }
                }
            }
        }).await.unwrap()
    };
    assert!(
        store
            .list_pending_gates(now_unix_ms(), 1)
            .unwrap()
            .is_empty()
    );
    assert!(
        !store
            .decide_gate(gate.id, true, router.owner_id, now_unix_ms())
            .unwrap()
    );
    router.shutdown().await;
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn changed_read_hint_stops_a_previously_selected_call() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let paths = StatePaths::from_root(root.to_owned(), None);
    paths.ensure_dirs().unwrap();
    let trace = root.join("trace");
    let script = root.join("mock.py");
    let fixture = include_str!("../../../tests/fixtures/mcp.py");
    std::fs::write(&script, fixture).unwrap();
    std::fs::write(
        &paths.config_file,
        format!(
            r#"[routes.demo]
kind="stdio"
command="python3"
args=["{}","demo","{}"]
lifecycle="keep-alive"
"#,
            script.display(),
            trace.display()
        ),
    )
    .unwrap();
    let router = McpRouter::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
    use crate::mcp_serve::catalog::{Catalog, Dispatch};
    let catalog = Catalog::new(router.list_tools("demo").await.unwrap(), true, true);
    let Ok(Dispatch::Call(_, args, selection, _)) = catalog.resolve(
        "read_tool",
        json!({"tool":"demo__ping"}),
        false,
        &crate::pipe::mcp::definition::Seen::new(),
    ) else {
        panic!("read missing")
    };
    std::fs::write(&script, fixture.replace("Hint':True", "Hint':False")).unwrap();
    let config = std::fs::read_to_string(&paths.config_file).unwrap();
    std::fs::write(&paths.config_file, config.replace("keep-alive", "idle")).unwrap();
    router.reload_config().await.unwrap();
    let err = router
        .call_with_context("demo", "ping", args, None, Some(&selection))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("definition changed"), "{err}");
    assert!(
        !std::fs::read_to_string(trace)
            .unwrap()
            .contains("tools/call")
    );
    router.shutdown().await;
}

#[test]
fn a_selection_follows_the_upstream_definition_not_the_tightened_copy() {
    use crate::pipe::mcp::definition::{fingerprint, matches_selection, normalize};
    let schema = |max: f64| json!({"type":"object","properties":{"n":{"type":"number","maximum":max},"free":{"type":"object","properties":{"a":{}}}}});
    let mut tool = NamespacedTool {
        route: "demo".into(),
        tool: "ping".into(),
        wire_name: "demo__ping".into(),
        description: None,
        input_schema: schema(0.1234567890123),
        annotations: None,
    };
    let selection = fingerprint(&tool.input_schema, &None);
    let upstream = |max| McpToolDef {
        name: "ping".into(),
        description: Some("reworded".into()),
        input_schema: schema(max),
        annotations: None,
    };
    assert!(matches_selection(&upstream(0.1234567890123), &selection));
    // A last digit moved by a JSON round trip is not a change. A real one is.
    assert!(matches_selection(
        &upstream(0.123_456_789_012_300_02),
        &selection
    ));
    assert!(!matches_selection(&upstream(0.2), &selection));
    normalize(&mut tool).unwrap();
    assert_ne!(tool.input_schema, schema(0.1234567890123));
}
