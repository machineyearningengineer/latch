//! #119: a gate approval binds the user a Hub request acts for. The same
//! request for two users opens two gates, on the Hub and on the laptop, and
//! approving one never releases the other.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use latch::action_card::ActionCard;
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::hub::server::start_hub_server;
use latch::hub::state::{HubCtlRequest, HubCtlResponse, send_hub_ctl};
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::pipe::tunnel::{HubRun, forward_via_paired_hub, pair_with_hub};
use latch::run::build_http_policy;
use latch::store::Store;
use latch_kernel::{RouteKey, RouteScope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Whether a stored card tells the person the request acts for `user`.
fn is_for(summary: &str, user: &str) -> bool {
    ActionCard::decode_storage(summary)
        .fields
        .iter()
        .any(|(k, v)| k == "For" && v == user)
}

/// An upstream that answers 200 to everything.
async fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_approval_for_one_user_never_releases_another() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("hub.key");
    let master = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
    let hub_toml = dir.path().join("hub.toml");
    let url = upstream().await;
    std::fs::write(
        &hub_toml,
        format!(
            r#"
[hub]
bind = "127.0.0.1:0"

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[members]]
subject = "bob"
role = "member"
routes = ["*"]

[[members]]
subject = "carol"
role = "member"
routes = ["*"]

[[routes]]
key = "api"
kind = "http"
url = "http://{url}"
gate_methods = ["DELETE"]
allow_unpriced = true
allow_loopback = true
"#
        ),
    )
    .unwrap();
    let hub = start_hub_server(
        dir.path().join("hub"),
        hub_toml,
        Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        Some(&key_file),
    )
    .await
    .unwrap();
    let ctl = |req: HubCtlRequest| {
        let sock = hub.ctl_sock.clone();
        async move { send_hub_ctl(&sock, &req).await.unwrap() }
    };
    let HubCtlResponse::PairedSlot { code, .. } = ctl(HubCtlRequest::Pair {
        subject: "alice".to_owned(),
        role: "owner".to_owned(),
        role_from_config: false,
        code: None,
    })
    .await
    else {
        panic!("expected PairedSlot");
    };
    let laptop_key = MasterKey::generate().unwrap();
    let laptop_key_file = dir.path().join("laptop.key");
    std::fs::write(&laptop_key_file, laptop_key.encode_hex().as_bytes()).unwrap();
    let laptop = StatePaths::from_root(dir.path().join("laptop"), Some(laptop_key_file));
    pair_with_hub(
        &format!("{code}@127.0.0.1:{}", hub.addr.port()),
        &laptop,
        Some("team"),
        Some(&hub.cert_pem),
    )
    .await
    .unwrap();

    // One lease for both: a gate is found by lease and digest.
    let run = Arc::new(HubRun::new(*uuid::Uuid::now_v7().as_bytes(), u64::MAX).unwrap());
    let (_revoke, revoked) = watch::channel(false);
    let send = |user: &'static str| {
        let (root, key) = (laptop.root.clone(), laptop_key.clone());
        let (run, revoked) = (Arc::clone(&run), revoked.clone());
        tokio::spawn(async move {
            forward_via_paired_hub(
                &root,
                &key,
                "team",
                "api",
                "/v1/files/1",
                None,
                "DELETE",
                &latch_kernel::AllowedHeaders::empty(),
                Some(user),
                Bytes::new(),
                &RouteScope::All,
                None,
                &run,
                revoked,
            )
            .await
            .status()
        })
    };
    let (bob, carol) = (send("bob"), send("carol"));

    let mut gates = Vec::new();
    for _ in 0..200 {
        if let HubCtlResponse::Gates { gates: g } = ctl(HubCtlRequest::ListGates).await {
            gates = g;
        }
        if gates.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if bob.is_finished() {
        panic!("no gate opened: {}", bob.await.unwrap());
    }
    assert_eq!(gates.len(), 2, "one gate per user");
    let decide = |user: &str, approve: bool| {
        let gate = gates.iter().find(|g| is_for(&g.display_summary, user));
        ctl(HubCtlRequest::DecideGate {
            gate_id: gate.expect("the card names the user").id.clone(),
            approve,
        })
    };
    decide("bob", true).await;
    assert_eq!(bob.await.unwrap(), StatusCode::OK);
    assert!(!carol.is_finished(), "bob's approval released carol's");
    decide("carol", false).await;
    assert_eq!(carol.await.unwrap(), StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_laptop_approval_for_one_user_never_releases_another() {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
    let state = HttpProxyState::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
        .await
        .unwrap();
    let route = RouteKey::parse("api").unwrap();
    let policy = build_http_policy(
        std::slice::from_ref(&route),
        &["DELETE /v1/files/1".to_owned()],
        &[],
        &BTreeSet::new(),
        None,
        true,
    )
    .unwrap();
    // No Hub is paired as `team`, so an approved request ends in 404.
    let minted = state
        .mint_lease(MintLeaseRequest {
            routes: vec![route],
            hub_alias: Some("team".to_owned()),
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
    let send = |user: &'static str| {
        let url = format!("http://{proxy}/l/{}/up/team/api/v1/files/1", minted.token);
        tokio::spawn(async move {
            let request = reqwest::Client::new().delete(url);
            let request = request.header("x-latch-obo-user", user);
            request.send().await.unwrap().status()
        })
    };
    let (bob, carol) = (send("bob"), send("carol"));

    let mut pending = Vec::new();
    for _ in 0..100 {
        let store = Store::open(&paths.db_file).unwrap();
        pending = store.list_pending_gates(i64::MIN, 10).unwrap();
        if pending.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(pending.len(), 2, "one gate per user");
    let gate = pending.iter().find(|g| is_for(&g.display_summary, "bob"));
    let gate = gate.expect("the card names the user");
    state.gates.decide(gate.id, true, state.owner_id).unwrap();
    assert_eq!(bob.await.unwrap(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(carol.await.unwrap(), reqwest::StatusCode::FORBIDDEN);
}
