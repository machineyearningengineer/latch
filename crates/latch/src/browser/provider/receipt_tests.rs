#![allow(clippy::unwrap_used)]
//! latch and `latch-seam` accept the same receipts.

use std::collections::BTreeSet;
use std::path::Path;

use latch_seam::decode::decode_value;
use latch_seam::validate::Target;

use super::*;

const SECTIONS: [&str; 2] = ["accept", "reject"];

/// Every `receipt` and `receipt_answer` of the contract's fixtures.
fn fixtures() -> Vec<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seam/v1/fixtures");
    let mut found = Vec::new();
    for dir in SECTIONS {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let case: Value =
                serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
            let input = case["input"].as_str().unwrap_or_default();
            if case["message"] == "HostToProvider"
                && let Ok(input) = serde_json::from_str::<Value>(input)
                && ["receipt", "receipt_answer"].contains(&input["type"].as_str().unwrap_or(""))
            {
                found.push(input);
            }
        }
    }
    found
}

/// Whether both accept the form of `frame`.
fn agree(frame: &Value) -> bool {
    let line = frame.to_string().into_bytes();
    let tag = if frame["type"] == "receipt" {
        decode(&line, frame, false).err()
    } else {
        Some(unasked(&line, frame))
    };
    let ours = tag != Some(INVALID);
    let theirs = decode_value(Target::HostToProvider, &line).is_ok();
    assert_eq!(ours, theirs, "{frame}");
    ours
}

/// `base` without each member in turn, and with each of `values` in its place.
fn changes(base: &Value, values: &[Value]) -> Vec<Value> {
    let names = ["x", "approval_id", "evidence", "caller", "reason"].map(str::to_owned);
    let members: BTreeSet<_> = base
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .chain(names)
        .collect();
    let mut out = Vec::new();
    for member in members
        .iter()
        .filter(|m| *m != "type" || base["seq"].is_u64())
    {
        let mut without = base.clone();
        without.as_object_mut().unwrap().remove(member);
        out.push(without);
        for value in values {
            let mut changed = base.clone();
            changed[member] = value.clone();
            out.push(changed);
        }
    }
    out
}

#[test]
fn latch_reads_receipts_exactly_as_the_contract_does() {
    let all = fixtures();
    let good: Vec<_> = all.iter().filter(|f| agree(f)).collect();
    let kinds: BTreeSet<_> = good.iter().map(|f| f["type"].as_str()).collect();
    assert!(good.len() >= 5 && kinds.len() == 2, "{}", good.len());

    let long = |n: usize| "a".repeat(n);
    let ids = |n: usize| json!((0..n).map(|n| n.to_string()).collect::<Vec<_>>());
    let mut values = vec![
        json!(null),
        json!(-1),
        json!(0),
        json!(1.5),
        json!(MAX_INT),
        json!(MAX_INT + 1),
        json!(""),
        json!("a b"),
        json!("é"),
        json!(long(64)),
        json!(long(65)),
        json!([]),
        json!(["a", "a"]),
        json!([""]),
        json!(["done"]),
        ids(256),
        ids(257),
        json!({}),
        json!({"type": "pending"}),
        json!({"org.job-harness/acp-session": "a:b"}),
        json!({"org.job-harness/acp-session": ":"}),
        json!({"adapter": "a.b", "amount": "1", "currency": "USD"}),
        json!({"adapter": "a.b", "amount": "01", "currency": "USD"}),
        json!(["a.b", "1", "USD"]),
    ];
    for reason in REASONS.iter().chain(&["other"]) {
        values.push(json!(reason));
        for outcome in ["done", "refused", "unknown"] {
            values.push(json!({"type": outcome}));
            values.push(json!({"type": outcome, "reason": reason}));
            values.push(json!({"type": outcome, "reason": reason, "x": 1}));
        }
    }
    let mut accepted = 0;
    for base in good {
        for changed in changes(base, &values) {
            accepted += usize::from(agree(&changed));
        }
        let receipt = if base["type"] == "receipt" {
            &base["receipt"]
        } else {
            &base["receipts"][0]
        };
        if !receipt.is_object() {
            continue;
        }
        for changed in changes(receipt, &values) {
            let mut frame = base.clone();
            if base["type"] == "receipt" {
                frame["receipt"] = changed;
            } else {
                frame["receipts"][0] = changed;
            }
            accepted += usize::from(agree(&frame));
        }
    }
    assert!(accepted > 200, "{accepted}");

    let receipt = json!({"operation_id": "op", "epoch": 1, "seq": 1, "outcome": {"type": "done"}, "at_ms": 1});
    for (n, fits) in [(MAX_LIST, true), (MAX_LIST + 1, false)] {
        let answer = json!({"type": "receipt_answer", "query_id": "q", "pending": [],
            "missing": [], "receipts": vec![receipt.clone(); n]});
        assert_eq!(agree(&answer), fits);
    }
}
