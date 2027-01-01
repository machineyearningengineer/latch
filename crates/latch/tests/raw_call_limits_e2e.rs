//! What a proxy may ask of an upstream before it judges a raw tool call, and what is not taken for a call.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use http::Method;
use latch::config::{StatePaths, UserConfig};
use latch::custody::oauth::now_unix_ms;
use serde_json::{Value, json};

#[path = "support/paired.rs"]
mod paired;
#[path = "support/raw_mcp.rs"]
mod raw_mcp;
#[path = "support/raw_proxies.rs"]
mod raw_proxies;

use paired::{Paired, within};
use raw_mcp::{Laptop, Listing, Server, call};
use raw_proxies::{Proxy, both, toml_route};

const JSON: (&str, &str) = ("content-type", "application/json");

/// Whatever its path is called, and whatever rules a plain API has on its requests.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_or_a_rule_on_requests_makes_no_mcp_server() {
    let log = r#"{"at":1,"method":"tools/call","params":{"name":"hidden"}}"#;
    let list = format!("[{log},{log}]");
    let lines = format!("{log}\n{log}\n");
    let record = r#"{"at":1,"jsonrpc":"2.0","method":"tools/call","duration_ms":87,"status":200}"#;
    let line = format!("{record}\n");
    let sent: [(&str, &[u8]); 9] = [
        (
            "multipart/form-data; boundary=x",
            b"--x\r\n\r\na\r\n--x--\r\n",
        ),
        ("application/x-www-form-urlencoded", b"a=1&b=2"),
        ("application/octet-stream", b"\x1f\x8b\x00\xff"),
        ("application/json", br#"{"a":1,"a":2}"#),
        ("application/json", log.as_bytes()),
        ("application/json", list.as_bytes()),
        ("application/x-ndjson", lines.as_bytes()),
        ("application/json", record.as_bytes()),
        ("application/x-ndjson", line.as_bytes()),
    ];
    let rules = json!({"require_env": ["PATH"], "argument_rules": [
        {"name": "region", "path": "/v1", "argument": "region", "allow": ["eu"]}]});
    for (path, rules) in [
        ("/api", json!({})),
        ("/api", rules),
        ("/mcp", json!({"mcp": false})),
    ] {
        for (server, proxy) in both(path, rules.clone()).await {
            for (kind, body) in sent {
                for to in ["/bucket/mcp", "/repos/me/mcp"] {
                    let kind = [("content-type", kind)];
                    let (status, answer) = proxy.send(Method::POST, to, &kind, body).await;
                    assert_eq!(status, 200, "{path} {rules} {kind:?}: {answer}");
                }
            }
            assert_eq!(server.all().len(), 2 * sent.len());
        }
    }
}

/// Nothing says that the route has tools, but a call to one is a call, with `jsonrpc` or without.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_waits_for_the_variable_its_route_needs() {
    let body = call("look", &json!({}));
    let bare = body.replace(r#""jsonrpc":"2.0","#, "");
    assert_ne!(body, bare);
    for (server, proxy) in both("/api", json!({"require_env": ["LATCH_TEST_UNSET"]})).await {
        for body in [&body, &bare] {
            let (status, answer) = proxy.post(body).await;
            assert_eq!(status, 403, "{answer}");
            assert!(answer.contains("need is not satisfied"), "{answer}");
        }
        assert!(server.all().is_empty());
        for body in [r#"{"model":"m"}"#, r#"{"at":1,"method":"tools/call"}"#] {
            assert_eq!(proxy.post(body).await.0, 200);
        }
        assert_eq!(server.all().len(), 2);
    }
    for (server, proxy) in both("/api", json!({"require_env": ["PATH"]})).await {
        assert_eq!(proxy.post(&bare).await.0, 200);
        assert_eq!(server.all().pop().unwrap().body, bare);
    }
}

/// The operator says so, or has a rule that is for tools alone, whatever else was said.
#[tokio::test(flavor = "multi_thread")]
async fn a_route_with_tools_is_read_closely() {
    for rules in [
        json!({"mcp": true}),
        json!({"mcp": false, "gate_tools": ["send"]}),
    ] {
        for (server, proxy) in both("/api", rules).await {
            for (headers, body) in [
                ([JSON, ("content-encoding", "gzip")], &b"\x1f\x8b\x08"[..]),
                ([JSON, JSON], b"{}"),
                ([JSON, ("x-a", "b")], br#"{"a":1,"a":2}"#),
            ] {
                let (status, answer) = proxy.send(Method::POST, "/", &headers, body).await;
                assert_eq!(status, 400, "{answer}");
            }
            assert!(server.all().is_empty());
        }
    }
}

/// On a Hub that was just updated, and may lack the rules of every route it has.
#[tokio::test(flavor = "multi_thread")]
async fn an_updated_hub_sends_plain_requests_as_they_came() {
    let log = r#"{"at":1,"method":"tools/call","params":{"name":"hidden"}}"#;
    let lines = format!("{log}\n{log}\n");
    let json = ("content-type", "application/json");
    let text = ("content-type", "text/plain");
    let bytes = ("content-type", "application/octet-stream");
    let (gzip, none) = (("content-encoding", "gzip"), ("x-a", "b"));
    let zip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xab\xae\x05\x00";
    let (get, post) = (Method::GET, Method::POST);
    type Sent<'a> = (Method, &'a str, [(&'static str, &'a str); 2], &'a [u8]);
    let sent: [Sent; 24] = [
        (get.clone(), "/", [text, none], b""),
        (get.clone(), "/search?q=tools/call", [text, none], b""),
        (
            get.clone(),
            "/search?q=tools%2Fcall&method=x",
            [text, none],
            b"",
        ),
        (Method::DELETE, "/items/1", [text, none], b""),
        (Method::PUT, "/bucket/mcp", [bytes, none], b"\x00\x01\xff"),
        (Method::PATCH, "/items/1", [json, none], br#"{"a":1}"#),
        (
            post.clone(),
            "/",
            [json, none],
            br#"{"model":"m","input":"tools/call"}"#,
        ),
        (post.clone(), "/", [json, none], br#"{"a":1, "a":2}"#),
        (post.clone(), "/", [json, none], b"[1,2]"),
        (post.clone(), "/", [json, none], b"\xef\xbb\xbf{\"a\":1}"),
        (post.clone(), "/", [json, none], br#"{"a":NaN}"#),
        (post.clone(), "/", [json, none], br#"{"a":1"#),
        (post.clone(), "/", [json, none], log.as_bytes()),
        (post.clone(), "/", [json, gzip], zip),
        (post.clone(), "/", [bytes, gzip], zip),
        (post.clone(), "/", [bytes, none], zip),
        (
            post.clone(),
            "/",
            [("content-type", "application/x-ndjson"), none],
            lines.as_bytes(),
        ),
        (
            post.clone(),
            "/",
            [("content-type", "application/x-www-form-urlencoded"), none],
            b"a=1&b=2",
        ),
        (
            post.clone(),
            "/",
            [("content-type", "multipart/form-data; boundary=x"), none],
            b"--x\r\n\r\n{\r\n--x--",
        ),
        (post.clone(), "/", [text, none], b"[INFO] tools/call"),
        (post.clone(), "/", [text, none], b"{{ name }}"),
        (
            post.clone(),
            "/",
            [("content-type", ""), none],
            b"[INFO] started",
        ),
        (
            post.clone(),
            "/",
            [("content-type", ""), none],
            b"{{ name }}",
        ),
        (
            post.clone(),
            "/",
            [text, none],
            br#"Send {"method":"tools/call"} to it."#,
        ),
    ];
    for (path, more) in [("/api", json!({})), ("/mcp", json!({"mcp": false}))] {
        let server = Server::start().await;
        let mut route = json!({"key": "mcp", "url": format!("http://{}{path}", server.addr),
            "allow_unpriced": true, "allow_loopback": true});
        route
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let proxy = Proxy::Hub(Box::new(Paired::start(&toml_route(&route)).await));
        for (method, to, headers, body) in &sent {
            let (status, answer) = proxy.send(method.clone(), to, headers, *body).await;
            assert_eq!(status, 200, "{method} {to} {headers:?}: {answer}");
            let got = server.all().pop().unwrap();
            let want = format!("{}{to}", path);
            assert_eq!((got.method, got.path), (method.to_string(), want));
            assert_eq!(got.raw, *body, "{method} {to} {headers:?}");
        }
        assert_eq!(server.all().len(), sent.len());
        let (status, answer) = proxy.post(&call("look", &json!({}))).await;
        assert_eq!(status, 403, "{answer}");
        assert!(
            answer.contains("Push 'mcp' again") && answer.contains("tool_rules_complete = true"),
            "{answer}"
        );
        assert_eq!(server.all().len(), sent.len());
    }
}

/// A provider of the operator's own with the same host says nothing of the route's rules.
#[tokio::test(flavor = "multi_thread")]
async fn a_preset_does_not_make_rules_complete() {
    let server = Server::start().await;
    let route = json!({"key": "mcp", "url": format!("http://{}/api", server.addr),
        "allow_unpriced": true, "allow_loopback": true});
    let team = Paired::start(&toml_route(&route)).await;
    let presets = team.hub.state.state_dir.join("presets");
    std::fs::create_dir_all(&presets).unwrap();
    let preset = include_str!("../presets/gemini.toml")
        .replace("name = \"gemini\"", "name = \"mcp\"")
        .replace(
            "https://generativelanguage.googleapis.com",
            "http://127.0.0.1:9/v1",
        );
    std::fs::write(presets.join("mcp.toml"), preset).unwrap();
    let team = team.killed(|toml| toml).await;
    assert!(team.hub.state.presets.provider("mcp").is_some());
    let proxy = Proxy::Hub(Box::new(team));
    let (status, answer) = proxy.post(&call("send", &json!({}))).await;
    assert_eq!(status, 403, "{answer}");
    assert!(answer.contains("may not have every tool rule"), "{answer}");
    assert!(server.all().is_empty());
}

/// A request that may not go there asks nothing there first.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_is_refused_lists_no_tools() {
    let server = Server::start().await;
    let team = Paired::start("").await;
    let (paths, key) = team.on_disk();
    let mut config = UserConfig::default();
    let route = json!({"kind": "http", "url": format!("http://{}/mcp", server.addr)});
    let route = serde_json::from_value(route).unwrap();
    config.routes.insert("mcp".to_owned(), route);
    config.save(&paths.config_file).unwrap();
    // The lease is for the Hub, and the request names this laptop's own route.
    let mut laptop = Laptop::over(paths, key, "team", &[]).await;
    laptop.hub = "local".to_owned();
    let (status, answer) = laptop.post(&call("look", &json!({}))).await;
    assert_eq!(status, 403, "{answer}");
    assert!(server.all().is_empty(), "{:?}", server.all());

    // One that waits for an approval as a request, or is no POST.
    let server = Server::start().await;
    let route = json!({"key": "mcp", "kind": "http", "url": format!("http://{}/mcp", server.addr),
        "allow_unpriced": true, "allow_loopback": true, "tool_rules_complete": true,
        "gate_methods": ["POST"]});
    let gated = Proxy::Hub(Box::new(Paired::start(&toml_route(&route)).await));
    let (status, answer) = gated.post(&call("look", &json!({}))).await;
    assert_eq!(status, 403, "{answer}");
    assert!(answer.contains("gate_methods"), "{answer}");
    for method in [Method::GET, Method::PUT] {
        let body = call("look", &json!({}));
        assert_eq!(gated.send(method, "/", &[], body).await.0, 405);
    }
    assert!(server.all().is_empty(), "{:?}", server.all());

    // And one that an HTTP rule refuses.
    let rules = json!({"argument_rules": [
        {"name": "region", "path": "/", "argument": "region", "allow": ["eu"]}]});
    for (server, proxy) in both("/mcp", rules).await {
        let body = call("look", &json!({}));
        let (status, answer) = proxy.send(Method::POST, "/?region=us", &[], body).await;
        assert_eq!(status, 403, "{answer}");
        assert!(server.all().is_empty(), "{:?}", server.all());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_ends_a_listing() {
    for (server, proxy) in both("/mcp", json!({})).await {
        *server.listing.lock().unwrap() = Listing::Never;
        let revoked = async {
            while !server.all().iter().any(|s| s.body.contains("tools/list")) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            match &proxy {
                Proxy::Laptop(laptop) => {
                    let lease = laptop.lease.lease_id;
                    assert!(laptop.state.revoke_lease(lease).await.unwrap());
                }
                Proxy::Hub(team) => {
                    let state = &team.hub.state;
                    state.broadcast_revocations(&[team.lease.id], now_unix_ms());
                }
            }
            Instant::now()
        };
        let body = call("look", &json!({}));
        let ((status, answer), at) =
            within(20, async { tokio::join!(proxy.post(&body), revoked) }).await;
        assert!(at.elapsed() < Duration::from_secs(5));
        assert_eq!(status, 403, "{answer}");
        assert!(answer.contains("lease revoked"), "{answer}");
    }
}

fn listings(server: &Server) -> usize {
    let all = server.all();
    all.iter().filter(|s| s.body.contains("tools/list")).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_is_read_once_and_from_the_right_answer() {
    for (server, proxy) in both("/mcp", json!({})).await {
        *server.listing.lock().unwrap() = Listing::Wrong;
        let look = call("look", &json!({}));
        let (status, answer) = proxy.post(&look).await;
        assert_eq!(status, 502, "{answer}");

        *server.listing.lock().unwrap() = Listing::Slow;
        let before = listings(&server);
        let sent = std::iter::repeat_with(|| proxy.post(&look)).take(6);
        for (status, answer) in futures_util::future::join_all(sent).await {
            assert_eq!(status, 200, "{answer}");
        }
        assert_eq!(listings(&server), before + 1);
    }
}

/// A query may name another server, so its tools are listed too, up to a limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_changing_query_cannot_list_without_end() {
    for (server, proxy) in both("/mcp", json!({})).await {
        let mut refused = 0;
        for n in 0..24 {
            let (path, body) = (format!("/?n={n}"), call("look", &json!({})));
            match proxy.send(Method::POST, &path, &[], body).await {
                (200, _) => {}
                (429, answer) => {
                    assert!(answer.contains("too many addresses"), "{answer}");
                    refused += 1;
                }
                (status, answer) => panic!("{status} {answer}"),
            }
        }
        assert_eq!((listings(&server), refused), (16, 8));
        let same = proxy.send(Method::POST, "/?n=3", &[], call("look", &json!({})));
        assert_eq!(same.await.0, 200);
    }
}

/// It would mint a lease, and let through what its rules now hold back.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_run_does_not_trust_a_daemon_from_before() {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    // Unix socket paths must stay short, and a Mac's temp folder is long.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let paths = StatePaths::from_root(dir.path().join("s"), None);
    paths.ensure_dirs().unwrap();
    let mut config = UserConfig::default();
    let route = json!({"kind": "http", "url": "https://api.example", "mcp": true});
    let route = serde_json::from_value(route).unwrap();
    config.routes.insert("mcp".to_owned(), route);
    config.save(&paths.config_file).unwrap();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    for sock in [&paths.data_sock, &paths.ctl_sock] {
        let listener = tokio::net::UnixListener::bind(sock).unwrap();
        let asked = asked.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let mut sock = BufReader::new(sock);
                let mut line = String::new();
                sock.read_line(&mut line).await.unwrap();
                let op = serde_json::from_str::<Value>(&line).unwrap_or_default()["op"].clone();
                let reply = match op.as_str() {
                    Some("ping") => json!({"status": "pong", "pid": 1, "active_keepalive": 0,
                        "version": "0.4.0"}),
                    // As 0.4.0 answers.
                    Some("mint_lease") => json!({"status": "lease_minted", "lease_id": "ab",
                        "token": "lt_old", "http_addr": "127.0.0.1:1"}),
                    _ => json!({"status": "ok", "message": "done"}),
                };
                asked.lock().unwrap().push(op);
                let _ = sock.write_all(format!("{reply}\n").as_bytes()).await;
            }
        });
    }
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["run", "--", "/usr/bin/env"])
        .env("LATCH_HOME", &paths.root)
        .env("LATCH_MASTER_KEY_FILE", dir.path().join("k"))
        .output()
        .await
        .unwrap();
    let (env, err) = (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    );
    assert!(out.status.success(), "{err}");
    assert!(env.contains("MCP_BASE_URL=http://127.0.0.1:"), "{env}");
    assert!(
        !env.contains("127.0.0.1:1/") && !env.contains("lt_old"),
        "{env}"
    );
    assert!(err.contains("latch up --restart"), "{err}");
    assert!(asked.lock().unwrap().contains(&json!("revoke")));
}
