//! A route whose URL has a query of its own, such as `https://mcp.example.com/mcp?login`, is asked
//! at the same address through the laptop's proxy and the Hub as through `latch mcp`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use http::{Method, Response};
use latch::pipe::build_http_policy;
use latch::pipe::http_proxy::{MintLeaseRequest, MintedLease};
use latch_kernel::RouteKey;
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

/// A lease for the route on `hub`, under which a person approves each `DELETE`.
fn lease_with_gates(laptop: &Laptop, hub: Option<&str>) -> MintedLease {
    let route = RouteKey::parse("mcp").unwrap();
    let (one, gates) = (std::slice::from_ref(&route), ["DELETE /".to_owned()]);
    let policy = build_http_policy(one, &gates, &[], &BTreeSet::new(), None, true).unwrap();
    let lease = MintLeaseRequest {
        routes: vec![route],
        hub_alias: hub.map(str::to_owned),
        ephemeral_hub_session: None,
        policy,
        budget_micros: None,
        ttl_ms: 600_000,
        needs: BTreeSet::new(),
        repo_scope_id: None,
        repo_budget_micros: None,
        tool_routes: BTreeSet::new(),
        gate_wait_timeout: Some(std::time::Duration::from_secs(2)),
    };
    laptop.state.mint_lease(lease).unwrap()
}

/// Both proxies, where a person approves each `DELETE`.
async fn both_with_gates(path: &str) -> [(Server, Proxy); 2] {
    let (a, b) = (Server::start().await, Server::start().await);
    let mut laptop = Laptop::start(&a, path, json!({}), &[]).await;
    laptop.lease = lease_with_gates(&laptop, None);
    let route = json!({"key": "mcp", "kind": "http", "url": format!("http://{}{path}", b.addr),
        "allow_unpriced": true, "allow_loopback": true, "gate_methods": ["DELETE"]});
    let hub = Paired::start(&toml_route(&route)).await;
    [
        (a, Proxy::Laptop(Box::new(laptop))),
        (b, Proxy::Hub(Box::new(hub))),
    ]
}

/// The decision and status of each request in the audit log.
fn audited(proxy: &Proxy) -> Vec<(i64, i64)> {
    let db = rusqlite::Connection::open(proxy.db()).unwrap();
    let mut rows = db
        .prepare("SELECT decision, status FROM events ORDER BY id")
        .unwrap();
    let rows = rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?)));
    rows.unwrap().map(Result::unwrap).collect()
}

/// Nobody is asked to approve what is then refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_parameter_is_refused_before_any_approval_and_is_in_the_audit_log() {
    const DENY: i64 = 3;
    for (server, proxy) in both_with_gates("/api?read_only=true").await {
        for method in [Method::DELETE, Method::GET] {
            let asked = "/items?read_only=hush";
            let (status, answer) = proxy.send(method, asked, &[], "").await;
            assert_eq!(status, 400, "{answer}");
            assert!(answer.contains("'read_only'") && !answer.contains("hush"));
        }
        assert_eq!(gates_opened(&proxy.db()), 0);
        assert!(server.all().is_empty());
        for _ in 0..100 {
            if audited(&proxy).len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(audited(&proxy), [(DENY, 400), (DENY, 400)]);
        for file in std::fs::read_dir(proxy.db().parent().unwrap()).unwrap() {
            let file = file.unwrap().path();
            if file.is_file() {
                let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
                assert!(!text.contains("hush"), "{}", file.display());
            }
        }
    }
    // Any other is approved as before.
    let [(server, laptop), _] = both_with_gates("/api?read_only=true").await;
    let (status, answer) = laptop.send(Method::DELETE, "/items?a=b", &[], "").await;
    assert_eq!(status, 403, "{answer}");
    assert_eq!(gates_opened(&laptop.db()), 1);
    assert!(server.all().is_empty());
}

/// A lease for a Hub's route says nothing of this laptop's route by that name.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_for_a_hub_does_not_learn_what_the_laptops_url_sets() {
    let server = Server::start().await;
    let mut laptop = Laptop::start(&server, "/api?login=1", json!({}), &[]).await;
    laptop.lease = lease_with_gates(&laptop, Some("team"));
    for method in [Method::GET, Method::DELETE] {
        for query in ["a=2", "login=2"] {
            let asked = format!("/x?{query}");
            let (status, answer) = laptop.send(method.clone(), &asked, &[], "").await;
            assert_eq!(status, 403, "{answer}");
            assert!(answer.contains("not authorized for this hub"), "{answer}");
        }
    }
    assert_eq!(gates_opened(&laptop.state.paths.db_file), 0);
    assert!(server.all().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_names_addresses_without_the_routes_query() {
    let page = |base: &str| {
        Response::builder()
            .status(307)
            .header("location", format!("{base}/api/items/?login=1&a=b"))
            .header("content-location", "/api/items/?a=b&login=1")
            .header("refresh", "5; url=/api/items/?login=1")
            .header("link", "</api/items?login=1&page=2>; rel=\"next\"")
            .header("link", "</in?to=%2Fapi%3Flogin%3D1>; rel=\"author\"")
            .header("x-other", "login=1")
            .header("content-type", "text/html")
            .body(format!(
                "<a href=\"{base}/api/items/?login=1&amp;a=b\">here</a>"
            ))
            .unwrap()
    };
    for (server, proxy) in both("/api?login=1", json!({})).await {
        for base in ["", "https://b.example"] {
            *server.page.lock().unwrap() = Some(page(base));
            let answer = proxy.get("/items?a=b").await;
            assert_eq!(server.all().last().unwrap().path, "/api/items?login=1&a=b");
            assert_eq!(answer.status(), 307);
            let told = |name: &str| -> Vec<String> {
                let all = answer.headers().get_all(name).into_iter();
                all.map(|v| v.to_str().unwrap().to_owned()).collect()
            };
            assert_eq!(told("location"), [format!("{base}/api/items/?a=b")]);
            assert_eq!(told("content-location"), ["/api/items/?a=b"]);
            assert_eq!(told("refresh"), ["5; url=/api/items/"]);
            let links = [
                "</api/items?page=2>; rel=\"next\"",
                "</in?to=%2Fapi>; rel=\"author\"",
            ];
            assert_eq!(told("link"), links);
            assert_eq!(told("x-other"), ["login=1"]);
            // The page names the address too.
            assert_eq!(answer.body(), "");
            assert!(told("content-type").is_empty());
            let length = told("content-length");
            assert!(length.iter().all(|l| l == "0"), "{length:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_passes_unchanged_if_the_routes_url_has_no_query() {
    for (server, proxy) in both("/api", json!({})).await {
        let to = "/api/items/?login=1&to=%2Fapi%3Flogin%3D1";
        let page = Response::builder().status(302).header("location", to);
        let page = page.header("content-type", "text/html");
        *server.page.lock().unwrap() = Some(page.body("moved".to_owned()).unwrap());
        let answer = proxy.get("/items?login=1").await;
        assert_eq!(answer.status(), 302);
        assert_eq!(answer.headers()["location"], to);
        assert_eq!(answer.headers()["content-type"], "text/html");
        assert_eq!(answer.body(), "moved");
    }
}
