//! #62: a gate approval binds the query. Two gated requests that differ only
//! in their query open two gates, and approving one never sends the other.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latch::action_card::ActionCard;
use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::run::build_http_policy;
use latch::store::Store;
use latch_kernel::RouteKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

/// An upstream that records each request line and answers 200.
async fn upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.lock()
                    .unwrap()
                    .push(req.lines().next().unwrap_or_default().to_owned());
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approval_never_sends_a_request_with_another_query() {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
    let master_key = MasterKey::generate().unwrap();
    let (upstream_addr, seen) = upstream().await;
    add_api_key_route(
        &paths,
        &master_key,
        &AddApiKeySpec {
            route_key: "myapi".to_owned(),
            url: Some(format!("http://{upstream_addr}")),
            preset: None,
            header_name: Some("Authorization".to_owned()),
            header_prefix: Some("Bearer ".to_owned()),
        },
        Zeroizing::new("sk-test".to_owned()),
    )
    .unwrap();
    let state = HttpProxyState::new(paths, master_key).unwrap();
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (proxy_addr, _proxy_task) = bind_http_proxy(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&state),
        shutdown_rx,
    )
    .await
    .unwrap();
    let route_key = RouteKey::parse("myapi").unwrap();
    let policy = build_http_policy(
        std::slice::from_ref(&route_key),
        &["POST /v1/send".to_owned()],
        &[],
        &BTreeSet::new(),
        None,
        true,
    )
    .unwrap();
    let minted = state
        .mint_lease(MintLeaseRequest {
            routes: vec![route_key],
            hub_alias: None,
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 600_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            tool_routes: BTreeSet::new(),
            gate_wait_timeout: Some(Duration::from_secs(3)),
        })
        .unwrap();

    let send = |query: &'static str| {
        let url = format!(
            "http://{proxy_addr}/l/{}/up/local/myapi/v1/send?{query}",
            minted.token
        );
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(url)
                .body(r#"{"text":"hi"}"#)
                .send()
                .await
                .unwrap()
                .status()
        })
    };
    let alice = send("to=alice");
    let mallory = send("to=mallory");

    // Same route, method, path and body: before #62 both waited on one gate.
    let db = state.paths.db_file.clone();
    let mut pending = Vec::new();
    for _ in 0..100 {
        pending = Store::open(&db)
            .unwrap()
            .list_pending_gates(i64::MIN, 10)
            .unwrap();
        if pending.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(pending.len(), 2, "one gate per query");
    assert_ne!(pending[0].request_digest, pending[1].request_digest);

    // The person sees the query on the card, and approves alice's only.
    let card = |g: &latch::store::m2::GateRow| ActionCard::decode_storage(&g.display_summary);
    let approved = pending
        .iter()
        .find(|g| {
            card(g)
                .fields
                .iter()
                .any(|(k, v)| k == "Query" && v == "to=alice")
        })
        .expect("alice's card shows her query");
    state
        .gates
        .decide(approved.id, true, state.owner_id)
        .unwrap();

    assert_eq!(alice.await.unwrap(), reqwest::StatusCode::OK);
    assert_eq!(mallory.await.unwrap(), reqwest::StatusCode::FORBIDDEN);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen, vec!["POST /v1/send?to=alice HTTP/1.1".to_owned()]);
}
