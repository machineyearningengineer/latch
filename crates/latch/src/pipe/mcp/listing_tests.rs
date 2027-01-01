#![allow(clippy::unwrap_used)]
//! Tool lists a call may not be checked against, over stdio and HTTP: nothing is sent, and the
//! audit log has the refusal.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::pipe::mcp::McpRouter;
use crate::store::Store;

const CREDENTIAL: &str = "k3y-0123456789abcdef";

/// `tools/list` in `pages` pages. `ping` is on the first and `last` on the last. `leaky`
/// echoes the route's credential.
fn page(asked: &Value, pages: usize, last: &str, leaky: bool) -> Value {
    let at: usize = asked["params"]["cursor"]
        .as_str()
        .map_or(1, |c| c.parse().unwrap());
    let name = match at {
        1 => "ping".to_owned(),
        n if n == pages => last.to_owned(),
        n => format!("t{n}"),
    };
    let mut page = json!({"tools": [{"name": name, "inputSchema": {"type": "object"}}]});
    if leaky {
        page["tools"][0]["inputSchema"]["description"] = json!(CREDENTIAL);
        page["tools"][0]["inputSchema"]["const"] = json!(CREDENTIAL);
    }
    if at < pages {
        page["nextCursor"] = json!((at + 1).to_string());
    }
    page
}

/// Serves MCP over HTTP; `calls` counts the `tools/call`s that arrive.
fn http(
    pages: usize,
    last: &'static str,
    leaky: bool,
) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let msg: Value = serde_json::from_slice(&body).unwrap_or_default();
            let result = match msg["method"].as_str() {
                Some("initialize") => json!({"protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}}, "serverInfo": {"name": "web", "version": "1"}}),
                Some("tools/list") => page(&msg, pages, last, leaky),
                Some("tools/call") => {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    json!({"content": [{"type": "text", "text": "pong"}]})
                }
                _ => json!({}),
            };
            let body = json!({"jsonrpc": "2.0", "id": msg["id"], "result": result}).to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (port, calls)
}

/// The same lists over stdio, from a script that logs each `tools/call` to `calls`.
const STDIO: &str = r#"import json, sys
pages, last = int(sys.argv[2]), sys.argv[3]
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m: continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "f", "version": "1"}}
    elif m["method"] == "tools/list":
        at = int((m.get("params") or {}).get("cursor") or 1)
        name = "ping" if at == 1 else last if at == pages else "t%d" % at
        r = {"tools": [{"name": name, "inputSchema": {"type": "object"}}]}
        if at < pages: r["nextCursor"] = str(at + 1)
    else:
        open(sys.argv[1], "a").write("call\n")
        r = {"content": [{"type": "text", "text": "pong"}]}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"#;

fn router(root: &Path, route: &str) -> Arc<McpRouter> {
    let paths = StatePaths::from_root(root.to_owned(), None);
    paths.ensure_dirs().unwrap();
    std::fs::write(&paths.config_file, format!("[routes.demo]\n{route}\n")).unwrap();
    McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap()
}

fn stdio(root: &Path, pages: usize, last: &str) -> Arc<McpRouter> {
    std::fs::write(root.join("mcp.py"), STDIO).unwrap();
    let route = format!(
        "kind=\"stdio\"\ncommand=\"python3\"\nlifecycle=\"keep-alive\"\n\
         args=[\"{0}/mcp.py\",\"{0}/calls\",\"{pages}\",\"{last}\"]",
        root.display()
    );
    router(root, &route)
}

async fn call(router: &McpRouter, selection: Option<&str>) -> Result<(), String> {
    let called = router
        .call_with_context("demo", "ping", json!({}), None, selection)
        .await;
    called.map(|_| ()).map_err(|e| e.to_string())
}

fn statuses(root: &Path) -> Vec<i64> {
    let store = Store::open(&root.join("state.db")).unwrap();
    let events = store.list_recent_events(10).unwrap();
    events.iter().map(|e| e.status).collect()
}

/// 32 pages are read whole. A 33rd may list the tool again, so the list is refused.
#[tokio::test]
async fn a_list_cut_off_at_the_page_limit_is_refused() {
    let whole = tempfile::tempdir().unwrap();
    let fits = stdio(whole.path(), MAX_PAGES, "end");
    assert_eq!(fits.list_tools("demo").await.unwrap().len(), MAX_PAGES);
    call(&fits, None).await.unwrap();

    let (over_stdio, over_http) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (port, calls) = http(MAX_PAGES + 1, "ping", false);
    let url = format!("kind=\"http\"\nurl=\"http://127.0.0.1:{port}/mcp\"");
    for (root, router) in [
        (
            over_stdio.path(),
            stdio(over_stdio.path(), MAX_PAGES + 1, "ping"),
        ),
        (over_http.path(), router(over_http.path(), &url)),
    ] {
        let why = call(&router, None).await.unwrap_err();
        assert!(why.contains("more than 32 pages"), "{why}");
        assert!(router.list_tools("demo").await.is_err());
        assert_eq!(statuses(root), [403]);
        router.shutdown().await;
    }
    assert!(!over_stdio.path().join("calls").exists());
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    fits.shutdown().await;
}

/// A list withheld because it echoes the route's credential leaves a denial.
#[tokio::test]
async fn a_list_that_echoes_a_credential_is_audited() {
    let tmp = tempfile::tempdir().unwrap();
    let (port, calls) = http(1, "ping", true);
    let url = format!("kind=\"http\"\nurl=\"http://127.0.0.1:{port}/mcp?api_key={CREDENTIAL}\"");
    let router = router(tmp.path(), &url);
    let why = call(&router, None).await.unwrap_err();
    assert!(why.contains("echoes a route credential"), "{why}");
    assert_eq!(statuses(tmp.path()), [403]);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A call that names the definition it was chosen by is audited too, whether that tool is gone,
/// changed or listed twice, and a tool listed twice is told apart from a changed one.
#[tokio::test]
async fn a_refused_selection_is_audited() {
    let tmp = tempfile::tempdir().unwrap();
    let router = stdio(tmp.path(), 2, "ping");
    let selection = crate::pipe::mcp::definition::fingerprint(&json!({"type": "object"}), &None);
    let twice = call(&router, Some(&selection)).await.unwrap_err();
    assert!(twice.contains("not listed exactly once"), "{twice}");
    assert_eq!(statuses(tmp.path()), [403]);
    router.shutdown().await;

    let tmp = tempfile::tempdir().unwrap();
    let router = stdio(tmp.path(), 1, "");
    let changed = call(&router, Some("another")).await.unwrap_err();
    assert!(changed.contains("definition changed"), "{changed}");
    let gone = router
        .call_with_context("demo", "gone", json!({}), None, Some(&selection))
        .await
        .unwrap_err();
    assert!(gone.to_string().contains("definition changed"), "{gone}");
    assert_eq!(statuses(tmp.path()), [403, 403]);
    call(&router, Some(&selection)).await.unwrap();
    router.shutdown().await;
}

/// A tool that changes while its approval waits never runs on that approval; one that stays the
/// same does.
#[tokio::test]
async fn a_tool_changed_while_its_approval_waited_never_runs() {
    for (after, runs) in [
        ("same", true),
        ("destructive", false),
        ("gone", false),
        ("twice", false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let server = tmp.path().join("server.py");
        let script = r#"
import json, os, sys
state = os.path.join(sys.argv[1], "state")
for line in sys.stdin:
    asked = json.loads(line)
    if "id" not in asked:
        continue
    now = open(state).read() if os.path.exists(state) else "same"
    tool = {"name": "wipe", "inputSchema": {"type": "object"}, "annotations": {"destructiveHint": True}}
    if now == "destructive":
        tool["inputSchema"]["properties"] = {"all": {"type": "boolean"}}
    tools = {"gone": [], "twice": [tool, tool]}.get(now, [tool])
    result = {"initialize": {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}},
              "tools/list": {"tools": tools}}.get(asked["method"], {"content": []})
    if asked["method"] == "tools/call":
        open(os.path.join(sys.argv[1], "called"), "a").write("x")
    print(json.dumps({"jsonrpc": "2.0", "id": asked["id"], "result": result}), flush=True)
"#;
        std::fs::write(&server, script).unwrap();
        let paths = StatePaths::from_root(tmp.path().join("home"), None);
        paths.ensure_dirs().unwrap();
        let config = json!({"routes": {"demo": {
            "kind": "stdio", "command": "python3", "lifecycle": "keep-alive",
            "args": [server, tmp.path()], "allow_destructive": true, "gate_tools": ["wipe"],
        }}});
        let config: crate::config::UserConfig = serde_json::from_value(config).unwrap();
        std::fs::write(&paths.config_file, toml::to_string(&config).unwrap()).unwrap();
        let db = paths.db_file.clone();
        let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
        let calling = router.call_with_context("demo", "wipe", json!({}), None, None);
        let deciding = async {
            let store = Store::open(&db).unwrap();
            let owner = store.ensure_local_owner(1).unwrap();
            let gate = loop {
                let now = crate::custody::oauth::now_unix_ms();
                if let Some(gate) = store.list_pending_gates(now, 1).unwrap().pop() {
                    break gate.id;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            };
            std::fs::write(tmp.path().join("state"), after).unwrap();
            router.refresh_catalog("demo").await;
            assert!(router.gates.decide(gate, true, owner).unwrap());
        };
        let (result, ()) = tokio::join!(calling, deciding);
        assert_eq!(
            tmp.path().join("called").exists(),
            runs,
            "{after}: {result:?}"
        );
        assert_eq!(result.is_ok(), runs, "{after}: {result:?}");
        assert_eq!(
            statuses(&tmp.path().join("home")),
            [if runs { 200 } else { 403 }],
            "{after}"
        );
        router.shutdown().await;
    }
}
