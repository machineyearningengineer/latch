//! A pooled stdio child's exchanges when calls are dropped halfway.

use std::time::Duration;

use super::*;

/// A child that answers each request in order; it answers a request whose `size` argument is
/// set with a reply that long, which it writes before reading anything more.
const SEQUENTIAL: &str = r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None:
        continue
    if msg["method"] == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
    else:
        size = ((msg.get("params") or {}).get("arguments") or {}).get("size", 0)
        res = {"content": [{"type": "text", "text": "x" * size}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
    sys.stdout.flush()
"#;

async fn sequential_child() -> (StdioProcess, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("latch-stdio-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("seq.py");
    std::fs::write(&script, SEQUENTIAL).unwrap();
    let cfg: RouteConfig = serde_json::from_value(json!({
        "kind": "stdio",
        "command": "python3",
        "args": [script.display().to_string()],
        "silence_secs": 20,
    }))
    .unwrap();
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let proc = StdioProcess::spawn_and_init("seq", &cfg, ring)
        .await
        .unwrap();
    (proc, dir)
}

/// A call dropped while the child writes its long reply leaves the child blocked on a full
/// stdout. The next call's long request is still written, because its reply is read meanwhile:
/// neither side waits on the other.
#[tokio::test]
async fn a_long_reply_left_unread_never_blocks_the_next_call() {
    let (mut proc, dir) = sequential_child().await;
    let big = 4 << 20;
    let args = json!({"name": "t", "arguments": {"size": big}});
    let (id, line) = proc.frame("tools/call", Some(args)).unwrap();
    // The first call is dropped as soon as it was sent, its long reply unread.
    proc.stdin.write(line, None).await.unwrap();
    let _ = id;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let padding = "y".repeat(big);
    let args = json!({"name": "t", "arguments": {"pad": padding}});
    let (id, line) = proc.frame("tools/call", Some(args)).unwrap();
    let reply = tokio::time::timeout(
        Duration::from_secs(15),
        proc.exchange(id, line, "tools/call", None),
    )
    .await
    .expect("the call and the unread reply blocked each other")
    .unwrap();
    assert!(reply["content"].is_array(), "{reply}");
    let _ = proc.child.kill().await;
    let _ = std::fs::remove_dir_all(dir);
}
