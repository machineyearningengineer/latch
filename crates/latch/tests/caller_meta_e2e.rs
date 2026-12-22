#![allow(clippy::unwrap_used)]
//! Real-binary checks that `latch mcp serve` forwards only the allowlisted caller metadata
//! (`seam/v1` `CallerMeta`) to the upstream, with and without the daemon.

use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

const ACP: &str = "org.job-harness/acp-session";

/// The caller's `_meta` the mock upstream received with each `tools/call`, in order: what it
/// got less latch's own `progressToken`, which every call carries (`Null` when nothing else).
fn forwarded(env: &Env) -> Vec<Value> {
    std::fs::read_to_string(env.upstream_calls())
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let mut meta: Value = serde_json::from_str(line.trim_start_matches("called ")).unwrap();
            let token = meta.as_object_mut().unwrap().remove("progressToken");
            assert!(token.is_some_and(|t| t.is_u64()), "{line}");
            if meta.as_object().unwrap().is_empty() {
                Value::Null
            } else {
                meta
            }
        })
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

const TAG: &str = "0b7c9a52-5d41-4a8e-9f1e-3c2d7e8f9a10";

fn up_ungated() -> Env {
    let env = Env::new();
    env.write_gated_tool(
        "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 9 }\n",
    );
    env
}

/// Each `latch.call` in a compact `eval` carries the caller's tag.
#[test]
fn a_compact_eval_forwards_the_callers_tag() {
    for daemon in [true, false] {
        let env = up_ungated();
        if !daemon {
            assert!(env.run(&["up", "--stop"]).status.success());
        }
        let mut serve = Serve::spawn_as(&env, r#""$BIN" mcp serve --compact"#, "");
        let script = r#"return latch.call("mock__write_thing", {operation = "list"})"#;
        let params = json!({"name": "eval", "arguments": {"script": script}, "_meta": {
            ACP: TAG, "org.job-harness/acp-seq": "7",
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}});
        let reply = serve.modern("tools/call", params);
        assert!(reply["result"].is_object(), "{reply}");
        assert_eq!(forwarded(&env), vec![json!({ACP: TAG})], "daemon={daemon}");
        serve.close();
    }
}

/// `ACP_SESSION_TAG` in the agent host's environment wins over a call's `_meta`, and is
/// checked the same way.
#[test]
fn the_session_tag_from_the_environment_wins_and_is_checked() {
    let env = up_ungated();
    let mut serve = Serve::spawn_as(&env, r#"ACP_SESSION_TAG=env-tag "$BIN" mcp serve"#, "");
    call(&mut serve, &json!({ACP: TAG}));
    serve.close();
    let mut serve = Serve::spawn_as(&env, r#"ACP_SESSION_TAG='bad tag' "$BIN" mcp serve"#, "");
    call(&mut serve, &json!({ACP: TAG}));
    serve.close();
    assert_eq!(forwarded(&env), vec![json!({ACP: "env-tag"}), Value::Null]);
}
