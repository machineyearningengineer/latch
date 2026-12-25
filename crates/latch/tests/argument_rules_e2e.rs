//! A call that breaks one of a route's argument rules (PLAN L9) is refused and
//! never sent upstream: on a Hub, in the laptop's proxy and by `latch mcp serve`.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::BodyExt;
use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::{StatePaths, UserConfig};
use latch::custody::crypto::MasterKey;
use latch::hub::config::HubConfig;
use latch::hub::server::start_hub_server;
use latch::hub::state::{HubCtlRequest, HubCtlResponse, send_hub_ctl};
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::pipe::tunnel::{HubRun, forward_via_paired_hub, pair_with_hub};
use latch::run::build_http_policy;
use latch_kernel::{RouteKey, RouteScope};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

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
        role_from_config: false,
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

#[test]
fn hub_toml_refuses_a_rule_on_a_tool() {
    let toml = hub_toml("127.0.0.1:1").replace("path = \"/deploy\"", "tool = \"deploy\"");
    let err = HubConfig::parse_str(&toml).unwrap_err().to_string();
    assert!(err.contains("a Hub checks query parameters only"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_laptops_proxy_refuses_a_forbidden_argument() {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
    let master = MasterKey::generate().unwrap();
    let (addr, seen) = upstream().await;
    let add = || {
        let spec = AddApiKeySpec {
            route_key: "ci".to_owned(),
            url: Some(format!("http://{addr}")),
            preset: None,
            header_name: Some("Authorization".to_owned()),
            header_prefix: Some("Bearer ".to_owned()),
        };
        add_api_key_route(&paths, &master, &spec, Zeroizing::new("sk-test".to_owned())).unwrap();
    };
    add();
    let mut cfg = UserConfig::load(&paths.config_file).unwrap();
    let rule = "name='deploy-env'\npath='/deploy'\nargument='env'\nallow=['test']";
    cfg.routes.get_mut("ci").unwrap().argument_rules = vec![toml::from_str(rule).unwrap()];
    cfg.save(&paths.config_file).unwrap();
    // A new key for the route keeps its rules.
    add();

    let state = HttpProxyState::new(paths.clone(), master).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
        .await
        .unwrap();
    let route = RouteKey::parse("ci").unwrap();
    let gates = ["DELETE /deploy".to_owned()];
    let one = std::slice::from_ref(&route);
    let needs = BTreeSet::new();
    let policy = build_http_policy(one, &gates, &[], &needs, None, true).unwrap();
    let minted = state
        .mint_lease(MintLeaseRequest {
            routes: vec![route],
            hub_alias: None,
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 600_000,
            needs,
            repo_scope_id: None,
            repo_budget_micros: None,
            gate_wait_timeout: None,
        })
        .unwrap();
    let send = async |method: reqwest::Method, path: &str| {
        let url = format!("http://{proxy}/l/{}/up/local/ci{path}", minted.token);
        let resp = reqwest::Client::new()
            .request(method, url)
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    };
    let (get, delete) = (reqwest::Method::GET, reqwest::Method::DELETE);
    assert_eq!(send(get.clone(), "/deploy?env=test").await.0, 200);
    assert_eq!(send(get.clone(), "/status").await.0, 200);
    for (method, path) in [
        (get.clone(), "/deploy?env=prod"),
        (get, "/deploy"),
        (delete, "/deploy?env=prod"),
    ] {
        let (status, body) = send(method, path).await;
        assert_eq!(status, 403, "{path}: {body}");
        assert!(body.contains("rule 'deploy-env'"), "{body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}

const TOOL_RULE: &str = r#"ungated_operations.write_thing = ["list"]
ungated_limits.write_thing = { per_day = 99 }
[[routes.mock.argument_rules]]
name = "only-test"
tool = "write_thing"
argument = ["input", "env"]
allow = ["test"]
"#;

fn an_agent_cannot_send_a_forbidden_argument(daemon: bool) {
    let env = Env::new();
    env.write_gated_tool(TOOL_RULE);
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    let call = |serve: &mut Serve, name: &str, arguments: Value| {
        let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}});
        let params = json!({"name": name, "arguments": arguments, "_meta": meta});
        serve.modern("tools/call", params).to_string()
    };
    let sent = || {
        std::fs::read_to_string(env.upstream_calls())
            .unwrap_or_default()
            .lines()
            .count()
    };
    let mut serve = Serve::spawn(&env, "");
    let tool = "mock__write_thing";
    let ok = call(
        &mut serve,
        tool,
        json!({"operation": "list", "input": {"env": "test"}}),
    );
    assert!(ok.contains("wrote:"), "daemon={daemon}: {ok}");
    assert_eq!(sent(), 1);
    for arguments in [
        json!({"operation": "list", "input": {"env": "prod"}}),
        json!({"operation": "list", "input": {"env": ["test"]}}),
        json!({"operation": "list", "input": {"env": "test", "ENV": "prod"}}),
        json!({"operation": "list"}),
        // Gated: refused at once, so no approval is ever asked for.
        json!({"operation": "write", "input": {"env": "prod"}}),
    ] {
        let reply = call(&mut serve, tool, arguments.clone());
        assert!(
            reply.contains("argument 'input.env' is refused by rule 'only-test'"),
            "daemon={daemon} {arguments}: {reply}"
        );
    }
    serve.close();

    let mut compact = Serve::spawn_as(&env, r#""$BIN" mcp serve --compact"#, "");
    let script =
        r#"return latch.call("mock__write_thing", {operation = "list", input = {env = "prod"}})"#;
    let reply = call(&mut compact, "eval", json!({"script": script}));
    assert!(reply.contains("only-test"), "daemon={daemon}: {reply}");
    compact.close();
    assert_eq!(sent(), 1, "daemon={daemon}: only the allowed call was sent");
}

#[test]
fn an_agent_cannot_send_a_forbidden_argument_without_the_daemon() {
    an_agent_cannot_send_a_forbidden_argument(false);
}

#[test]
fn an_agent_cannot_send_a_forbidden_argument_through_the_daemon() {
    an_agent_cannot_send_a_forbidden_argument(true);
}
