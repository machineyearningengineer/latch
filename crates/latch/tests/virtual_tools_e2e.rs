//! PLAN L9: a profile that exposes read tools and one narrowed write tool, and nothing else.
#![allow(clippy::unwrap_used)]

#[path = "support/serve_env.rs"]
mod serve_env;

use latch_kernel::brand;
use serde_json::{Value, json};
use serve_env::{Env, Serve};

/// Writes each call it receives to the file it is given, as the tool's name and arguments.
const GITHUB: &str = r#"import json, sys
def tool(name, reads, **fields):
    return {"name": name, "description": "Upstream " + name, "annotations": {"readOnlyHint": reads},
        "inputSchema": {"type": "object", "properties": {k: {"type": v} for k, v in fields.items()}, "required": list(fields)}}
tools = [tool("list_alerts", True, repo="string"), tool("get_file", True, repo="string"),
    tool("create_pull_request", False, repo="string", base="string", title="string", draft="boolean"),
    tool("merge_pull_request", False, repo="string", number="integer")]
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None:
        continue
    if msg["method"] == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "g", "version": "1"}}
    elif msg["method"] == "tools/list":
        res = {"tools": tools}
    else:
        call = [msg["params"]["name"], msg["params"]["arguments"]]
        open(sys.argv[1], "a").write(json.dumps(call) + "\n")
        res = {"content": [{"type": "text", "text": "done"}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
"#;

const PROFILE: &str = r#"
[[routes.github.argument_rules]]
name = "base-main"
tool = "create_pull_request"
argument = "base"
allow = ["main"]

[profiles.cve-patching]
routes = ["github"]
read_only_tools = true

[[profiles.cve-patching.virtual_tools]]
name = "open_pr"
route = "github"
tool = "create_pull_request"
description = "Open a draft pull request with the patch."
fixed = { repo = "acme/app", draft = true }
"#;

fn github(route: &str) -> Env {
    let env = Env::new();
    std::fs::create_dir_all(&env.state).unwrap();
    let server = env.tmp.join("github.py");
    std::fs::write(&server, GITHUB).unwrap();
    let config = format!(
        "[routes.github]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [{server:?}, {:?}]\n{route}{PROFILE}",
        env.upstream_calls()
    );
    std::fs::write(env.state.join(brand::CONFIG_FILE), config).unwrap();
    env
}

fn up(env: &Env) {
    let up = env.run(&["up"]);
    assert!(up.status.success(), "{up:?}");
}

fn sent(env: &Env) -> Vec<Value> {
    let calls = std::fs::read_to_string(env.upstream_calls()).unwrap_or_default();
    let calls = calls.lines().map(|l| serde_json::from_str(l).unwrap());
    calls.collect()
}

/// A client without tasks, so a gated call waits.
fn call(serve: &mut Serve, name: &str, arguments: Value) -> String {
    let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}});
    let params = json!({"name": name, "arguments": arguments, "_meta": meta});
    serve.modern("tools/call", params).to_string()
}

fn cve_patching(daemon: bool) {
    let env = github("");
    if daemon {
        up(&env);
    }
    let serve = r#""$BIN" mcp serve --profile cve-patching"#;
    let mut direct = Serve::spawn_as(&env, serve, "");
    let listed = direct.modern("tools/list", json!({}))["result"]["tools"].clone();
    let names = listed.as_array().unwrap().iter().map(|t| &t["name"]);
    assert_eq!(
        names.collect::<Vec<_>>(),
        ["list_alerts_github", "get_file_github", "open_pr_github"]
    );
    let fields = &listed[2]["inputSchema"]["properties"];
    assert_eq!(
        fields,
        &json!({"base": {"type": "string"}, "title": {"type": "string"}})
    );

    // Allowed: a read, and the narrowed write with its fixed arguments added.
    let read = call(&mut direct, "get_file_github", json!({"repo": "acme/app"}));
    assert!(read.contains("done"), "{read}");
    let patch = json!({"base": "main", "title": "Bump openssl"});
    let opened = call(&mut direct, "open_pr_github", patch.clone());
    assert!(opened.contains("done"), "{opened}");
    let pr = json!({"base": "main", "title": "Bump openssl", "repo": "acme/app", "draft": true});
    let allowed = [
        json!(["get_file", {"repo": "acme/app"}]),
        json!(["create_pull_request", pr]),
    ];
    assert_eq!(sent(&env), allowed);

    // Refused: a forbidden value, a fixed argument, and every name of a tool left out.
    let release = json!({"base": "release", "title": "x"});
    let refused = call(&mut direct, "open_pr_github", release);
    assert!(refused.contains("refused by rule 'base-main'"), "{refused}");
    let fixed = json!({"base": "main", "title": "x", "repo": "acme/other"});
    let refused = call(&mut direct, "open_pr_github", fixed);
    assert!(refused.contains("arguments.repo is fixed"), "{refused}");
    let merge = json!({"repo": "acme/app", "number": 1});
    for name in [
        "merge_pull_request_github",
        "github__merge_pull_request",
        "merge_pull_request",
        "create_pull_request_github",
        "github__create_pull_request",
    ] {
        let refused = call(&mut direct, name, merge.clone());
        assert!(refused.contains("Unknown tool"), "{name}: {refused}");
    }
    direct.close();

    let mut compact = Serve::spawn_as(&env, &format!("{serve} --compact"), "");
    let target = json!({"tool": "github__merge_pull_request", "arguments": merge});
    for caller in ["read_tool", "write_tool", "run_destructive_tool", "call"] {
        let refused = call(&mut compact, caller, target.clone());
        assert!(refused.contains("Unknown tool"), "{caller}: {refused}");
    }
    let script =
        r#"return latch.call("github__merge_pull_request", {repo = "acme/app", number = 1})"#;
    let refused = call(&mut compact, "eval", json!({"script": script}));
    assert!(refused.contains("Unknown tool"), "{refused}");
    let found = call(
        &mut compact,
        "search_tools",
        json!({"query": "pull request"}),
    );
    assert!(found.contains("github__open_pr"), "{found}");
    assert!(!found.contains("pull_request"), "{found}");
    compact.close();
    assert_eq!(sent(&env), allowed, "daemon={daemon}");

    // The audit log has both names, for the call that ran and the one its rule refused.
    let log = env.run(&["log", "github"]);
    let log = String::from_utf8(log.stdout).unwrap();
    for status in ["200", "403"] {
        let line = |l: &&str| l.contains(&format!("status={status}")) && l.contains("open_pr");
        let line = log.lines().find(line).unwrap_or_else(|| panic!("{log}"));
        assert!(
            line.ends_with("\ttool=create_pull_request\tlisted_as=open_pr"),
            "{line}"
        );
    }
    assert!(log.contains("\ttool=get_file\n"), "{log}");
}

#[test]
fn a_cve_patching_profile_reads_and_opens_pull_requests_only() {
    cve_patching(true);
}

#[test]
fn a_cve_patching_profile_holds_without_the_daemon() {
    cve_patching(false);
}

/// A profile leaves a tool out of what its session sees. A route's `blocked_tools` denies it in
/// the kernel, whoever asks.
#[test]
fn leaving_a_tool_out_of_a_profile_is_not_blocking_it() {
    let args = r#"{"repo": "acme/app", "number": 1}"#;
    let merge = ["mcp", "call", "github.merge_pull_request", "--args", args];
    let env = github("");
    up(&env);
    let out = env.run(&merge);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(sent(&env).len(), 1);

    let env = github("blocked_tools = [\"merge_pull_request\"]\n");
    up(&env);
    let out = env.run(&merge);
    assert!(!out.status.success(), "{out:?}");
    assert!(sent(&env).is_empty());
}

/// A block or a gate on the upstream tool holds for the virtual one, and the approval card
/// shows what will really run.
#[test]
fn a_virtual_tool_keeps_its_upstream_tools_block_and_gate() {
    let serve = r#""$BIN" mcp serve --profile cve-patching"#;
    let patch = json!({"base": "main", "title": "x"});
    let env = github("blocked_tools = [\"create_pull_request\"]\n");
    up(&env);
    let mut blocked = Serve::spawn_as(&env, serve, "");
    let refused = call(&mut blocked, "open_pr_github", patch.clone());
    assert!(refused.contains("Unknown tool"), "{refused}");
    blocked.close();
    assert!(sent(&env).is_empty());

    let env = github("gate_tools = [\"create_pull_request\"]\n");
    up(&env);
    let mut gated = Serve::spawn_as(&env, serve, "");
    let task = gated.modern(
        "tools/call",
        json!({"name": "open_pr_github", "arguments": patch}),
    );
    assert_eq!(task["result"]["status"], "working", "{task}");
    let card = &env.wait_pending(1)[0].display_summary;
    for shown in ["create_pull_request", "acme/app"] {
        assert!(card.contains(shown), "{card}");
    }
    assert!(sent(&env).is_empty());
    gated.close();
}

/// `latch run` passes HTTP on, where a list of tools means nothing.
#[test]
fn latch_run_refuses_a_profile_that_limits_tools() {
    let env = github("");
    let out = env.run(&["run", "--profile", "cve-patching", "--", "true"]);
    assert!(!out.status.success());
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(why.contains("limits MCP tools"), "{why}");
}

#[test]
fn only_a_profile_may_choose_its_tools() {
    let env = github("");
    let config = env.state.join(brand::CONFIG_FILE);
    let text = std::fs::read_to_string(&config).unwrap();
    let scoped = text.replace("profiles.cve-patching", "scopes.\"/tmp\"");
    std::fs::write(&config, scoped).unwrap();
    let out = env.run(&["mcp", "list"]);
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && why.contains("belong in a [profiles"),
        "{why}"
    );
    let repo = latch::trust::RepoManifest::parse_strict("read_only_tools = true");
    assert!(repo.unwrap_err().to_string().contains("belong in a"));
}
