#![allow(clippy::unwrap_used)]
//! Real-binary checks that `latch mcp serve` forwards only the allowlisted caller metadata
//! (`seam/v1` `CallerMeta`) to the upstream, with and without the daemon.

use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

const ACP: &str = "org.job-harness/acp-session";

/// The `_meta` the mock upstream received with each `tools/call`, in order.
fn forwarded(env: &Env) -> Vec<Value> {
    std::fs::read_to_string(env.upstream_calls())
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line.trim_start_matches("called ")).unwrap())
        .collect()
}

fn call(serve: &mut Serve, meta: &Value) -> Value {
    let mut meta = meta.clone();
    meta["io.modelcontextprotocol/protocolVersion"] = json!("2026-07-28");
    meta["io.modelcontextprotocol/clientCapabilities"] = json!({});
    let params = json!({"name": "mock__write_thing", "arguments": {"operation": "list"},
        "_meta": meta});
    serve.modern("tools/call", params)
}

fn caller_meta_reaches_the_upstream(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(
        "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 9 }\n",
    );
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let mut serve = Serve::spawn(&env, "");
    let tag = "0b7c9a52-5d41-4a8e-9f1e-3c2d7e8f9a10";
    let sent = [
        // The allowlisted key passes; Job Harness's other keys and anything else are dropped.
        json!({ACP: tag, "org.job-harness/acp-seq": "7", "x.example/secret": "s3cr3t"}),
        // An invalid tag is dropped, not forwarded.
        json!({ACP: "has space"}),
        json!({ACP: "a".repeat(129)}),
        json!({}),
    ];
    for meta in &sent {
        let reply = call(&mut serve, meta);
        assert_eq!(reply["result"]["resultType"], "complete", "{reply}");
    }
    assert_eq!(
        forwarded(&env),
        vec![json!({ACP: tag}), Value::Null, Value::Null, Value::Null],
        "daemon={daemon}"
    );
    serve.close();
}

#[test]
fn caller_meta_reaches_the_upstream_without_the_daemon() {
    caller_meta_reaches_the_upstream(false);
}

#[test]
fn caller_meta_reaches_the_upstream_through_the_daemon() {
    caller_meta_reaches_the_upstream(true);
}
