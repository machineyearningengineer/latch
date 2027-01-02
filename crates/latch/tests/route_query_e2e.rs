//! A route whose URL has a query of its own, such as `https://mcp.example.com/mcp?login`, is asked
//! at the same address through the laptop's proxy and the Hub as through `latch mcp`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use http::Method;
use serde_json::json;

#[path = "support/paired.rs"]
mod paired;
#[path = "support/raw_mcp.rs"]
mod raw_mcp;
#[path = "support/raw_proxies.rs"]
mod raw_proxies;

use raw_mcp::{Server, call};
use raw_proxies::both;

fn asked_at(server: &Server) -> BTreeSet<String> {
    server.all().into_iter().map(|seen| seen.path).collect()
}

/// The address `latch mcp` asks a route at, for a route at `path`.
async fn latch_mcp_asks_at(path: &str) -> BTreeSet<String> {
    let server = Server::start().await;
    let dir = tempfile::tempdir().unwrap();
    let url = format!("http://{}{path}", server.addr);
    let config = format!("[routes.mcp]\nkind = \"http\"\nurl = \"{url}\"\n");
    std::fs::write(dir.path().join("config.toml"), config).unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["mcp", "call", "mcp.look"])
        .env("LATCH_HOME", dir.path())
        .env("LATCH_MASTER_KEY_FILE", dir.path().join("key"))
        .env("LATCH_NO_OPEN", "1")
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    asked_at(&server)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_goes_where_latch_mcp_sends_it() {
    for path in ["/mcp?login", "/mcp/?login=1&b=c%20d"] {
        let want = latch_mcp_asks_at(path).await;
        assert_eq!(want, BTreeSet::from([path.to_owned()]));
        for (server, proxy) in both(path, json!({})).await {
            let (status, answer) = proxy.post(&call("look", &json!({}))).await;
            assert_eq!(status, 200, "{answer}");
            // The list of tools was read there too.
            assert_eq!(asked_at(&server), want);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_has_its_own_path_and_query_besides_the_routes() {
    for (server, proxy) in both("/api?login=1", json!({})).await {
        for (asked, sent) in [
            ("/items", "/api/items?login=1"),
            ("/items?a=b%2Fc&d", "/api/items?login=1&a=b%2Fc&d"),
            ("/?a=b", "/api?login=1&a=b"),
        ] {
            let (status, answer) = proxy.send(Method::GET, asked, &[], "").await;
            assert_eq!((status, &*answer), (200, "plain"), "{asked}");
            assert_eq!(server.all().last().unwrap().path, sent);
        }
    }
}

/// A server could take either. The route's own may be a limit, such as `read_only=true`.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_cannot_set_a_parameter_that_the_routes_url_sets() {
    for (server, proxy) in both("/api?read_only=true", json!({})).await {
        for query in [
            "read_only=false",
            "a=b&Read%5Fonly=false",
            "read_only[]=false",
            "a=b;read_only=false",
        ] {
            let asked = format!("/items?{query}");
            let (status, answer) = proxy.send(Method::GET, &asked, &[], "").await;
            assert_eq!(status, 400, "{query}: {answer}");
            assert!(answer.contains("sets it already"), "{answer}");
        }
        assert!(server.all().is_empty());
    }
}

/// The query may hold a key.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_does_not_show_the_routes_query() {
    for (server, proxy) in both("/api?api_key=SECRETVALUE", json!({})).await {
        server.stop().await;
        let (status, answer) = proxy.send(Method::GET, "/items", &[], "").await;
        assert_eq!(status, 502, "{answer}");
        assert!(answer.contains("upstream error"), "{answer}");
        assert!(!answer.contains("SECRETVALUE"), "{answer}");
        // A tool call reads the list of tools first.
        let (status, answer) = proxy.post(&call("look", &json!({}))).await;
        assert_ne!(status, 200, "{answer}");
        assert!(!answer.contains("SECRETVALUE"), "{answer}");
    }
}
