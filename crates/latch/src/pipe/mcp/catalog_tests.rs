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
