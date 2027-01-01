#![allow(clippy::unwrap_used, clippy::panic)]
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncBufReadExt as _;

use super::super::*;
use super::*;

const ADAPTER: &str = include_str!("../../../../tests/fixtures/lease_adapter.py");

async fn heard(cfg: &RouteConfig) -> (StdioProcess, Value) {
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let running = revoke::Running::default();
    let start =
        StdioProcess::spawn_and_init("adapter", cfg, Asker::nobody(), (true, &running), ring);
    let mut proc = tokio::time::timeout(Duration::from_secs(15), start)
        .await
        .unwrap()
        .unwrap();
    let params = Some(json!({"name": "t", "arguments": {}}));
    let reply = proc.rpc("tools/call", params).await.unwrap();
    let text = reply["content"][0]["text"].as_str().unwrap();
    let heard = serde_json::from_str(text).unwrap();
    (proc, heard)
}

/// A route with a lease channel gets it on fd 3, named in its arguments only. Another server,
/// started while that one runs, gets neither.
#[tokio::test]
async fn only_the_adapter_is_given_the_channel() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("adapter.py");
    std::fs::write(&script, ADAPTER).unwrap();
    let cfg = |lease_channel: bool| -> RouteConfig {
        serde_json::from_value(json!({"kind": "stdio", "command": "python3",
            "args": [script.display().to_string()], "silence_secs": 15,
            "lease_channel": lease_channel}))
        .unwrap()
    };
    let (_adapter, fronted) = heard(&cfg(true)).await;
    let refused = |id: &str| json!({"type": "refused", "request_id": id, "reason": "not_granted"});
    let mismatch =
        json!({"type": "error", "tag": "meaning.version_mismatch", "supported": ["seam/v1"]});
    assert_eq!(
        fronted,
        json!([
            "socket",
            "--lease-fd",
            "3",
            refused("a"),
            refused("b"),
            mismatch,
            "",
            false
        ])
    );
    let (_other, plain) = heard(&cfg(false)).await;
    assert_eq!(plain, json!(["closed", false]));
}

/// The channel closes with its process's hold: nobody answers it afterwards.
#[tokio::test]
async fn the_channel_closes_when_its_process_is_let_go() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let channel = LeaseChannel(tokio::spawn(answer(ours, Arc::new(Asker::nobody()))));
    let mut lines = BufReader::new(theirs).lines();
    drop(channel);
    let end = tokio::time::timeout(Duration::from_secs(5), lines.next_line()).await;
    assert!(end.unwrap().unwrap().is_none());
}
