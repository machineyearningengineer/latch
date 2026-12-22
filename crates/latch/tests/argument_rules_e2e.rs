//! A Hub refuses a request whose query breaks one of the route's argument
//! rules (PLAN L9), and never sends it upstream.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::BodyExt;
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::hub::config::HubConfig;
use latch::hub::server::start_hub_server;
use latch::hub::state::{HubCtlRequest, HubCtlResponse, send_hub_ctl};
use latch::pipe::tunnel::{HubRun, forward_via_paired_hub, pair_with_hub};
use latch_kernel::RouteScope;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// An upstream that records each request line and answers 200.
async fn upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let line = head.lines().next().unwrap_or_default().to_owned();
            log.lock().unwrap().push(line);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });
    (addr, seen)
}

fn hub_toml(upstream: &str) -> String {
    format!(
        r#"
[hub]
bind = "127.0.0.1:0"

[[members]]
subject = "alice"
role = "owner"
routes = ["*"]

[[routes]]
key = "ci"
kind = "http"
url = "http://{upstream}"
gate_methods = ["DELETE"]
allow_unpriced = true
allow_loopback = true

[[routes.argument_rules]]
name = "deploy-env"
path = "/deploy"
argument = "env"
allow = ["test", "staging"]
"#
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_refuses_a_forbidden_argument_and_names_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("hub.key");
    let master = MasterKey::generate().unwrap();
    std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
    let config = dir.path().join("hub.toml");
    let (addr, seen) = upstream().await;
    std::fs::write(&config, hub_toml(&addr.to_string())).unwrap();
    let hub = start_hub_server(
        dir.path().join("hub"),
        config,
        Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        Some(&key_file),
    )
    .await
    .unwrap();
    let pair = HubCtlRequest::Pair {
        subject: "alice".to_owned(),
        role: "owner".to_owned(),
        code: None,
    };
    let HubCtlResponse::PairedSlot { code, .. } = send_hub_ctl(&hub.ctl_sock, &pair).await.unwrap()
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

    let run = Arc::new(HubRun::new(*uuid::Uuid::now_v7().as_bytes(), u64::MAX).unwrap());
    let (_revoke, revoked) = watch::channel(false);
    let send = async |method: &str, path: &str, query: Option<&str>| {
        let resp = forward_via_paired_hub(
            &laptop.root,
            &laptop_key,
            "team",
            "ci",
            path,
            query,
            method,
            &latch_kernel::AllowedHeaders::empty(),
            None,
            Bytes::new(),
            &RouteScope::All,
            None,
            &run,
            revoked.clone(),
        )
        .await;
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    };

    assert_eq!(send("POST", "/deploy", Some("env=test")).await.0, 200);
    assert_eq!(send("POST", "/status", Some("env=prod")).await.0, 200);
    for (method, path, query) in [
        ("POST", "/deploy", Some("env=prod")),
        ("POST", "/deploy/now", Some("env=prod")),
        ("POST", "/%64eploy", Some("env=prod")),
        ("POST", "/deploy", Some("env=test&env=prod")),
        ("POST", "/deploy", None),
        // Refused at once: a gate would hold this one for a person.
        ("DELETE", "/deploy", Some("env=prod")),
    ] {
        let (status, body) = send(method, path, query).await;
        assert_eq!(status, 403, "{method} {path} {query:?}: {body}");
        assert!(
            body.contains("argument 'env' is refused by rule 'deploy-env'"),
            "{body}"
        );
        assert!(!body.contains("prod"), "the value stays out: {body}");
    }
    let sent = seen.lock().unwrap().clone();
    assert_eq!(
        sent,
        [
            "POST /deploy?env=test HTTP/1.1",
            "POST /status?env=prod HTTP/1.1"
        ]
    );
}

#[test]
fn hub_toml_refuses_a_bad_rule_and_keeps_a_good_one() {
    let good = HubConfig::parse_str(&hub_toml("127.0.0.1:1")).unwrap();
    let written = toml::to_string_pretty(&good).unwrap();
    let read = HubConfig::parse_str(&written).unwrap();
    assert_eq!(read.routes[0].argument_rules, good.routes[0].argument_rules);
    assert_eq!(read.routes[0].argument_rules.len(), 1);

    let bad = hub_toml("127.0.0.1:1").replace("allow = [\"test\", \"staging\"]", "");
    let err = HubConfig::parse_str(&bad).unwrap_err().to_string();
    assert!(
        err.contains("route 'ci'") && err.contains("deploy-env"),
        "{err}"
    );
    let rule =
        "\n[[routes.argument_rules]]\nname = \"deploy-env\"\nargument = \"x\"\nallow = [1]\n";
    let twice = format!("{}{rule}", hub_toml("127.0.0.1:1"));
    let err = HubConfig::parse_str(&twice).unwrap_err().to_string();
    assert!(err.contains("two argument rules are named"), "{err}");
}
