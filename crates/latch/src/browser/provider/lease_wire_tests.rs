#![allow(clippy::unwrap_used, clippy::panic)]
use std::path::Path;

use latch_seam::validate::Target;

use super::*;
use crate::browser::provider::ProviderKey;
use crate::custody::crypto::MasterKey;

impl Asker {
    /// A caller outside any agent session, which is refused before the store is read.
    pub(crate) fn nobody() -> Self {
        let key = ProviderKey::from_master(&MasterKey::generate().unwrap());
        Self::Fronted(Arc::new(LeaseIssuer::new("/dev/null".into(), key)), None)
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
