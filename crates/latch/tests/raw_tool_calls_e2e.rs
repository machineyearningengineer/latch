//! A tool rule holds for a raw `tools/call` sent through the laptop's proxy or a Hub, as it
//! does for one made through `latch mcp`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use http::Method;
use latch::pipe::http_proxy::ProxyBody;
use serde_json::json;

#[path = "support/paired.rs"]
mod paired;
#[path = "support/raw_mcp.rs"]
mod raw_mcp;
#[path = "support/raw_proxies.rs"]
mod raw_proxies;

use paired::Paired;
use raw_mcp::{Laptop, Server, call};
use raw_proxies::{Proxy, both, gates_opened, toml_route};

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_tool_is_never_called() {
    for (server, proxy) in both("/mcp", json!({"blocked_tools": ["hidden"]})).await {
        let (status, body) = proxy.post(&call("hidden", &json!({}))).await;
        assert_eq!(status, 403, "{body}");
        // One the server does not list is not known to be harmless.
        let (status, body) = proxy.post(&call("unheard_of", &json!({}))).await;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("not listed exactly once"), "{body}");
        assert!(server.seen().is_empty(), "{:?}", server.seen());

        // What is sent on is what was judged, and nothing is asked of anyone.
        let odd =
            r#" {"params":{"name":"lo\u006fk"}, "method":"tools\/call","id":7,"jsonrpc":"2.0"}"#;
        let (status, body) = proxy.post(odd).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("ran"), "{body}");
        let seen = server.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].body, call("look", &json!({})));
        assert_eq!(gates_opened(&proxy.db()), 0);
    }
}

/// It never waits for one, and it is not sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_that_needs_an_approval_is_refused() {
    for (server, proxy) in both("/mcp", json!({"gate_tools": ["send"]})).await {
        // `wipe` says it is destructive, which is enough.
        for (tool, setting) in [("send", "gate_tools"), ("wipe", "allow_destructive = true")] {
            let (status, answer) = proxy.post(&call(tool, &json!({}))).await;
            assert_eq!(status, 403, "{answer}");
            assert!(answer.contains("needs an approval"), "{answer}");
            let help = match &proxy {
                Proxy::Laptop(_) => "latch mcp",
                Proxy::Hub(_) => setting,
            };
            assert!(answer.contains(help), "{answer}");
            // The rule alone says so for `send`, so its server is not asked.
            assert_eq!(server.all().is_empty(), tool == "send");
        }
        assert!(server.seen().is_empty());
        assert_eq!(gates_opened(&proxy.db()), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_argument_rule_holds() {
    let rules = json!({"argument_rules": [
        {"name": "env", "tool": "send", "argument": "env", "allow": ["test"]}]});
    for (server, proxy) in both("/mcp", rules).await {
        for arguments in [json!({"env": "prod"}), json!({}), json!({"env": ["test"]})] {
            let (status, body) = proxy.post(&call("send", &arguments)).await;
            assert_eq!(status, 403, "{arguments}: {body}");
        }
        assert!(server.seen().is_empty());
        let (status, body) = proxy.post(&call("send", &json!({"env": "test"}))).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(server.seen().len(), 1);
    }
}

/// An operation that needs no approval has the cap `latch mcp` gives it.
#[tokio::test(flavor = "multi_thread")]
async fn an_ungated_operation_goes_through_up_to_its_cap() {
    let rules = json!({"gate_tools": ["send"], "ungated_operations": {"send": ["list"]},
        "ungated_limits": {"send": {"per_day": 1}}});
    for (server, proxy) in both("/mcp", rules).await {
        let body = call("send", &json!({"operation": "list"}));
        let (status, answer) = proxy.post(&body).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(proxy.post(&body).await.0, 403);
        assert_eq!(server.seen().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_cannot_be_hidden() {
    let hidden = call("hidden", &json!({}));
    let hidden = hidden.as_str();
    let twice = hidden.replace(r#""name":"hidden""#, r#""name":"look","name":"hidden""#);
    let utf16: Vec<u8> = hidden.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let gzip = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2];
    let post = Method::POST;
    let none: &[(&'static str, &str)] = &[];
    for (server, proxy) in both("/mcp", json!({"blocked_tools": ["hidden"]})).await {
        let bodies: [(&str, Vec<u8>); 7] = [
            ("batch", format!("[{hidden}]").into()),
            ("a second message", format!("{{}}\n{hidden}").into()),
            ("a key twice", twice.clone().into()),
            (
                "another case",
                hidden.replace("\"method\"", "\"Method\"").into(),
            ),
            ("bad utf-8", [&b"\xff"[..], hidden.as_bytes()].concat()),
            ("utf-16", utf16.clone()),
            ("no call, but no one reading", br#"{"a":1,"a":2}"#.to_vec()),
        ];
        for (what, body) in bodies {
            let (status, answer) = proxy.send(post.clone(), "/", none, body).await;
            assert_eq!(status, 400, "{what}: {answer}");
        }
        for (what, headers, body) in [
            ("gzip", ("content-encoding", "gzip"), &gzip[..]),
            ("encoding", ("content-encoding", "br"), hidden.as_bytes()),
            ("text", ("content-type", "text/plain"), hidden.as_bytes()),
            ("no type", ("content-type", ""), hidden.as_bytes()),
            (
                "charset",
                ("content-type", "application/json; charset=utf-7"),
                hidden.as_bytes(),
            ),
            ("method header", ("mcp-method", "tools/call"), b"{}"),
            ("name header", ("mcp-name", "look"), hidden.as_bytes()),
        ] {
            let (status, answer) = proxy.send(post.clone(), "/", &[headers], body).await;
            assert!(
                matches!(status, 400 | 403 | 405),
                "{what}: {status} {answer}"
            );
        }
        // By any method or path, and in a query, which some servers read.
        for (method, path) in [
            (Method::GET, "/"),
            (Method::PUT, "/"),
            (Method::DELETE, "/other"),
            (Method::POST, "/?a=1"),
            (Method::POST, "/v2/messages"),
        ] {
            let (status, answer) = proxy.send(method.clone(), path, none, hidden).await;
            assert!(
                matches!(status, 400 | 403 | 405),
                "{method} {path}: {status} {answer}"
            );
        }
        let query = "/?method=tools%2Fcall&name=hidden";
        let (status, answer) = proxy.send(Method::GET, query, none, "").await;
        assert_eq!(status, 400, "{answer}");
        assert!(server.seen().is_empty(), "{:?}", server.seen());
    }
}

/// A session goes on as before around the calls: its messages, its stream and its end.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_no_call_reaches_an_mcp_server() {
    for (server, proxy) in both("/mcp", json!({"gate_tools": ["send"]})).await {
        let ping = r#"{"jsonrpc":"2.0", "id":1, "method":"ping"}"#;
        let session = [("mcp-session-id", "s1"), ("last-event-id", "4")];
        for (method, body) in [
            (Method::POST, ping),
            (Method::GET, ""),
            (Method::DELETE, ""),
        ] {
            let (status, answer) = proxy.send(method, "/", &session, body).await;
            assert_eq!((status, &*answer), (200, "plain"));
        }
        let seen = server.seen();
        let sent: Vec<_> = seen.iter().map(|s| (&*s.method, &*s.body)).collect();
        assert_eq!(sent, [("POST", ping), ("GET", ""), ("DELETE", "")]);
        let (status, answer) = proxy
            .post(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await;
        assert_eq!(status, 200);
        assert!(answer.contains("wipe"), "{answer}");
    }
}

/// A plain API gets every body as it was sent, also one that no MCP server would take.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_api_is_as_it_was() {
    for (server, proxy) in both("/api", json!({})).await {
        let sent = [
            ("application/json", r#"{"a":1, "a":2}"#),
            ("application/json", "[1,2]"),
            ("application/json", "{\"a\":1}\n{\"a\":2}\n"),
            ("application/json", r#"{"method":"tools/list","id":1e400}"#),
            (
                "application/json",
                r#"{"input":"how do I send tools/call?"}"#,
            ),
            ("application/x-ndjson", "not json"),
            ("text/plain", r#"say "method":"tools/call""#),
            ("application/octet-stream", "\u{1}\u{2}"),
            ("", ""),
        ];
        for (kind, body) in sent {
            let headers = [("content-type", kind), ("content-encoding", "x-odd")];
            let (status, answer) = proxy.send(Method::POST, "/v1/x?q=1", &headers, body).await;
            assert_eq!((status, &*answer), (200, "plain"), "{body}");
        }
        let got: Vec<_> = server.seen().into_iter().map(|s| s.body).collect();
        assert_eq!(got, sent.map(|(_, body)| body));
        assert_eq!(server.seen()[0].path, "/api/v1/x?q=1");
    }
}

/// An answer still comes as it is written, not when it ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_answer_still_streams() {
    use http_body_util::BodyExt as _;
    let [_, (_server, Proxy::Hub(team))] = both("/api", json!({})).await else {
        panic!("no hub");
    };
    let body = ProxyBody::full(r#"{"stream":true}"#);
    let request = team.signed(&team.lease, "POST", "/v1/up/mcp/stream", body);
    let mut client = team.dial().await;
    let mut answer = paired::within(20, client.send_request(request))
        .await
        .unwrap();
    let first = paired::within(20, answer.body_mut().frame()).await;
    assert_eq!(first.unwrap().unwrap().into_data().unwrap(), "first");
}

/// Even where nothing says that the route is an MCP server, a call is known by its body.
#[tokio::test(flavor = "multi_thread")]
async fn a_destructive_tool_is_held_back_on_a_route_without_rules() {
    for (server, proxy) in both("/api", json!({})).await {
        assert_eq!(proxy.post(&call("wipe", &json!({}))).await.0, 403);
        let batch = format!("[{}]", call("wipe", &json!({})));
        assert_eq!(proxy.post(&batch).await.0, 400);
        assert!(server.seen().is_empty());
    }
    for (server, proxy) in both("/api", json!({"allow_destructive": true})).await {
        assert_eq!(proxy.post(&call("wipe", &json!({}))).await.0, 200);
        assert_eq!(server.seen().len(), 1);
    }
}

/// `latch run --block` names a tool, and it is the lease that holds it back. It does too on the
/// way to a Hub that has no such rule, and the Hub's own rules hold after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_and_the_hub_behind_it_both_hold() {
    for blocked in ["look", "mcp__look"] {
        let (server, blocked) = (Server::start().await, [blocked.to_owned()]);
        let laptop = Laptop::start(&server, "/api", json!({}), &blocked).await;
        let (status, body) = laptop.post(&call("look", &json!({}))).await;
        assert_eq!(status, 403, "{blocked:?}: {body}");
        assert_eq!(laptop.post(&call("send", &json!({}))).await.0, 200);
        assert_eq!(server.seen().len(), 1);
    }
    let blocked = ["look".to_owned()];

    let [_, (server, Proxy::Hub(team))] = both("/mcp", json!({"blocked_tools": ["hidden"]})).await
    else {
        panic!("no hub");
    };
    let (paths, key) = team.on_disk();
    let laptop = Laptop::over(paths, key, "team", &blocked).await;
    for tool in ["look", "hidden"] {
        let body = call(tool, &json!({}));
        // A lenient server runs it without `jsonrpc` too.
        for body in [body.clone(), body.replace(r#""jsonrpc":"2.0","#, "")] {
            let (status, answer) = laptop.post(&body).await;
            assert_eq!(status, 403, "{body}: {answer}");
        }
    }
    assert!(server.seen().is_empty());
    let (status, body) = laptop.post(&call("send", &json!({}))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(server.seen().len(), 1);
}

/// A route from before the Hub knew of tool rules, or pushed by an older laptop.
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_that_may_lack_rules_sends_no_calls() {
    let server = Server::start().await;
    let route = json!({"key": "mcp", "kind": "http", "url": format!("http://{}/mcp", server.addr),
        "allow_unpriced": true, "allow_loopback": true, "blocked_tools": ["hidden"]});
    let team = Box::new(Paired::start(&toml_route(&route)).await);
    let state_dir = team.hub.state.state_dir.clone();
    let proxy = Proxy::Hub(team);
    let (status, body) = proxy.post(&call("look", &json!({}))).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("Push 'mcp' again"), "{body}");
    assert!(server.seen().is_empty());
    // Everything else goes on.
    assert_eq!(proxy.send(Method::GET, "/", &[], "").await.0, 200);

    let status = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["hub", "status", "--state-dir"])
        .arg(&state_dir)
        .env("LATCH_HOME", &state_dir)
        .output()
        .await
        .unwrap();
    let status = String::from_utf8(status.stdout).unwrap();
    assert!(status.contains("tool_calls_refused=api,mcp "), "{status}");
}
