#![allow(clippy::unwrap_used, clippy::panic)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use latch_seam::validate::Target;

use super::super::*;
use super::*;
use crate::custody::crypto::MasterKey;
use crate::provider::ProviderKey;

impl Asker {
    /// A caller outside any agent session, which is refused before the store is read.
    pub(in crate::pipe::mcp::stdio) fn nobody() -> Self {
        let key = ProviderKey::from_master(&MasterKey::generate().unwrap());
        Self(Arc::new(LeaseIssuer::new("/dev/null".into(), key)), None)
    }
}

fn contract(line: &[u8]) -> Result<Value, String> {
    latch_seam::decode::decode_value(Target::LeaseRequest, line).map_err(|tag| tag.to_string())
}

/// Every `LeaseRequest` fixture gets the reply the contract states, as `latch-seam` reads it.
#[test]
fn every_lease_request_fixture_gets_its_reply() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seam/v1/fixtures");
    let nobody = Asker::nobody();
    let mut seen = (0, 0);
    for entry in ["accept", "reject"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)).unwrap())
    {
        let path = entry.unwrap().path();
        let case: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        if case["message"] != "LeaseRequest" {
            continue;
        }
        let Some(input) = case["input"].as_str() else {
            panic!("{}: no input", path.display());
        };
        let (reply, open) = reply(decode(input.as_bytes()), &nobody, 0);
        let text = reply.to_string();
        let checked = latch_seam::decode::decode_value(Target::LeaseReply, text.as_bytes());
        assert!(checked.is_ok(), "{}: {text}", path.display());
        if case["expect"]["accept"] == true {
            assert_eq!(reply["reason"], "not_granted", "{}", path.display());
            assert!(open);
            seen.0 += 1;
        } else {
            assert_eq!(reply["tag"], case["expect"]["error"], "{}", path.display());
            assert!(!open);
            seen.1 += 1;
        }
    }
    assert!(seen.0 >= 10 && seen.1 >= 5, "{seen:?}");
}

/// Requests changed one member at a time: latch and the contract accept the same ones.
#[test]
fn latch_reads_a_request_exactly_as_the_contract_does() {
    let key = "c9PTXRESByL3b-gtfdlPQ3ymQY65N8ivte1EF4MnndI";
    let good = json!({"type": "lease_request", "generation": "seam/v1",
        "tool": {"name": "browser-relay", "version": "0.4.0"},
        "capabilities": ["seam.core", "seam.lease"], "request_id": "lr-1",
        "session_key": key, "agent": "codex", "identities": ["work"], "scopes": ["act"]});
    let long = |n: usize| "a".repeat(n);
    let many = |n: usize| (0..n).map(|i| format!("c{i}")).collect::<Vec<_>>();
    let values = [
        json!(null),
        json!(1),
        json!(""),
        json!("a"),
        json!("A"),
        json!("a b"),
        json!("é"),
        json!("-a"),
        json!("a.b"),
        json!("a_b"),
        json!("a+b"),
        json!("9a"),
        json!(".a"),
        json!(long(32)),
        json!(long(33)),
        json!(long(63)),
        json!(long(64)),
        json!(long(65)),
        json!("seam/v0"),
        json!("seam/v12"),
        json!("seam/v12345"),
        json!("seam/v01"),
        json!(key),
        json!(format!("{}J", &key[..42])),
        json!(format!("{key}=")),
        json!([]),
        json!(["a"]),
        json!(["a", "a"]),
        json!(["act", "observe"]),
        json!(["ACT"]),
        json!(["act", "act"]),
        json!([1]),
        json!(many(64)),
        json!(many(65)),
        json!({}),
        json!(["browser-relay", "0.4.0"]),
        json!({"name": "a", "version": "1"}),
        json!({"name": "a", "version": "1", "x": 1}),
        json!({"name": "a"}),
    ];
    let mut accepted = 0;
    let mut check = |line: String| {
        let (ours, theirs) = (decode(line.as_bytes()), contract(line.as_bytes()));
        assert_eq!(ours.is_ok(), theirs.is_ok(), "{line}: {ours:?} {theirs:?}");
        accepted += usize::from(ours.is_ok());
    };
    check(good.to_string());
    for member in good.as_object().unwrap().keys() {
        let mut without = good.clone();
        without.as_object_mut().unwrap().remove(member);
        check(without.to_string());
        for value in &values {
            let mut changed = good.clone();
            changed[member] = value.clone();
            check(changed.to_string());
        }
    }
    let text = good.to_string();
    for line in [
        text.replacen('{', "{\"agent\":\"x\",", 1),
        text.replacen("{\"name\"", "{\"name\":\"x\",\"name\"", 1),
        text.replacen('{', "{\"grant\":\"x\",", 1),
        text.replacen("codex", "\\ud800", 1),
        text.replacen("codex", "\\u0063odex", 1),
        format!("\u{feff}{text}"),
        format!("{text}{text}"),
        format!(" {text}\t\n"),
        text[..text.len() - 1].to_owned(),
        "[]".to_owned(),
        String::new(),
        format!("{text}{}", " ".repeat(MAX_LINE)),
    ] {
        check(line);
    }
    assert!(accepted > 30, "{accepted}");
}

const ADAPTER: &str = include_str!("../../../../tests/fixtures/lease_adapter.py");

async fn heard(cfg: &RouteConfig) -> (StdioProcess, Value) {
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let start = StdioProcess::spawn_and_init("adapter", cfg, Asker::nobody(), ring);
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
