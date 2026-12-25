//! Execute the exact stdio command given to Nanocode with two local fixtures.
#![allow(clippy::unwrap_used)]
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
use uuid::Uuid;

#[test]
fn compact_client_only_starts_selected_server_and_reuses_catalog() {
    let dir = std::env::temp_dir().join(Uuid::now_v7().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let trace = dir.join("trace");
    let script = dir.join("fixture.py");
    std::fs::write(&script, include_str!("fixtures/mcp.py")).unwrap();
    let config = ["alpha", "beta"]
        .map(|name| {
            format!(
                r#"
[routes.{name}]
kind="stdio"
command="python3"
args=["{}","{name}","{}"]
lifecycle="keep-alive"
"#,
                script.display(),
                trace.display()
            )
        })
        .join("");
    std::fs::write(dir.join("config.toml"), config).unwrap();
    let client = || {
        let mut process = Command::new(env!("CARGO_BIN_EXE_latch"));
        process
            .current_dir(&dir)
            .env("LATCH_HOME", &dir)
            .env("LATCH_MASTER_KEY_FILE", dir.join("master.key"));
        process
    };
    let output = client()
        .args(["mcp", "nanocode", "--servers", "alpha"])
        .args(["--agent", "nanocode"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let cfg: Value = serde_json::from_slice(&output.stdout).unwrap();
    let server = &cfg["mcpServers"]["latch"];
    assert_eq!(server["type"], "stdio");
    assert_eq!(server["command"], "latch");
    assert!(server.get("env").is_none());
    let args = server["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap());
    assert_eq!(
        args.clone().skip(5).collect::<Vec<_>>(),
        ["--agent", "nanocode"]
    );
    let mut proc = client()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = proc.stdin.as_mut().unwrap();
    for (id, (name, arguments)) in [
        ("search", json!({"query":"ping"})),
        ("eval", json!({"script":"return latch.search('ping')"})),
        (
            "eval",
            json!({"script":"return latch.search('ping','beta')"}),
        ),
        (
            "eval",
            json!({"script":"return latch.parallel({{tool='alpha__ping'}})[1].content[1].text"}),
        ),
        (
            "eval",
            json!({"script":"return latch.parallel({{tool='beta__ping'}})"}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        writeln!(input,"{}",json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})).unwrap();
    }
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    // Serve answers concurrently, so replies are matched by id, not by order.
    let mut replies: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    replies.sort_by_key(|reply| reply["id"].as_u64());
    assert_eq!(replies.len(), 5, "{text}");
    let legacy: Value =
        serde_json::from_str(replies[0]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(legacy[0]["wire_name"], "alpha__ping");
    assert_eq!(legacy[0]["input_schema"]["type"], "object");
    assert!(replies[1].to_string().contains("alpha__ping"));
    assert!(!replies[2].to_string().contains("beta__ping"));
    assert_eq!(replies[3]["result"]["structuredContent"], "pong", "{text}");
    assert!(replies[4].to_string().contains("not enabled"));
    assert_eq!(
        std::fs::read_to_string(trace).unwrap(),
        "alpha initialize\nalpha tools/list\nalpha tools/call\n"
    );
    std::fs::remove_dir_all(dir).unwrap();
}
