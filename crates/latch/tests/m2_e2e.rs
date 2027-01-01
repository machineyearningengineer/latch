#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::run::build_http_policy;
use latch::store::Store;
use latch_kernel::{RouteKey, brand};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

async fn spawn_mock_upstream() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                h.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or_default();
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let has_secret = req
                    .to_ascii_lowercase()
                    .contains("authorization: bearer sk-real-secret-never-in-child");

                if path == "/v1/drop-response" {
                    return;
                }
                if path == "/v1/slow-sse" {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let chunk1 = "data: {\"chunk\":1}\n\n";
                    let frame1 = format!("{:x}\r\n{chunk1}\r\n", chunk1.len());
                    let _ = sock.write_all(frame1.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let chunk2 = "data: {\"chunk\":2}\n\n";
                    let frame2 = format!("{:x}\r\n{chunk2}\r\n0\r\n\r\n", chunk2.len());
                    let _ = sock.write_all(frame2.as_bytes()).await;
                    return;
                }

                if path == "/v1/burst-sse" {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let c = "data: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":200}}\n\ndata: [DONE]\n\n";
                    let frame = format!("{:x}\r\n{c}\r\n0\r\n\r\n", c.len());
                    let _ = sock.write_all(frame.as_bytes()).await;
                    return;
                }

                let body = format!(
                    r#"{{"ok":true,"path":"{path}","secret_injected":{has_secret},"usage":{{"prompt_tokens":10,"completion_tokens":20}}}}"#
                );
                let body = match path {
                    "/v1/models" | "/v1/models/example" => r#"{"data":[]}"#.to_owned(),
                    "/v1/messages/count_tokens" => r#"{"input_tokens":42}"#.to_owned(),
                    "/v1/messages" => r#"{"content":"missing usage"}"#.to_owned(),
                    _ => body,
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=should-strip\r\nWWW-Authenticate: Bearer realm=\"strip\"\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    (addr, hits, handle)
}

#[tokio::test]
async fn m2_http_proxy_attacks_gate_replay_budget_burst_and_sub100ms_revoke() {
    let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let tmp = PathBuf::from(format!("/tmp/lt-m2-{short_id}"));
    let paths = StatePaths::from_root(tmp.join("s"), Some(tmp.join("k")));
    let master_key = MasterKey::generate().unwrap();

    let (upstream_addr, upstream_hits, upstream_task) = spawn_mock_upstream().await;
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
        Zeroizing::new("sk-real-secret-never-in-child".to_owned()),
    )
    .unwrap();

    let state = HttpProxyState::new(paths.clone(), master_key).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (proxy_addr, proxy_task) = bind_http_proxy(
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
            routes: vec![route_key.clone()],
            hub_alias: None,
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 600_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            tool_routes: BTreeSet::new(),
            gate_wait_timeout: Some(Duration::from_millis(800)),
        })
        .unwrap();

    let client = reqwest::Client::new();
    let valid_url = format!(
        "http://{proxy_addr}/l/{}/up/local/myapi/v1/ok",
        minted.token
    );

    // 1. Valid request injects secret at last hop and strips Set-Cookie / WWW-Authenticate.
    let ok_resp = client.get(&valid_url).send().await.unwrap();
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    assert!(ok_resp.headers().get("set-cookie").is_none());
    assert!(ok_resp.headers().get("www-authenticate").is_none());
    let ok_body = ok_resp.text().await.unwrap();
    assert!(
        ok_body.contains("\"secret_injected\":true"),
        "body={ok_body}"
    );

    // 2. Unauthenticated request rejected (401).
    let unauth = client
        .get(format!("http://{proxy_addr}/up/local/myapi/v1/ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. CSRF browser headers hard-rejected (403).
    for (hdr, val) in [
        ("Origin", "https://evil.example"),
        ("Referer", "https://evil.example/page"),
        ("Sec-Fetch-Site", "cross-site"),
    ] {
        let r = client
            .get(&valid_url)
            .header(hdr, val)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::FORBIDDEN,
            "header {hdr} not rejected"
        );
    }

    // 4. DNS rebinding (`Host: attacker.com`) hard-rejected (403).
    let rebind = client
        .get(&valid_url)
        .header("Host", "attacker.com")
        .send()
        .await
        .unwrap();
    assert_eq!(rebind.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. Path traversal rejected (400) via raw TCP (bypassing client-side URL normalization).
    {
        let mut raw_sock = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET /l/{}/up/local/myapi/v1/%2e%2e/admin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            minted.token
        );
        raw_sock.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        raw_sock.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400"),
            "expected 400 on raw path traversal, got: {resp_str}"
        );
    }

    // 6. Single-use digest-bound `gate` approval + replay protection.
    let send_url = format!(
        "http://{proxy_addr}/l/{}/up/local/myapi/v1/send",
        minted.token
    );
    let state_approver = Arc::clone(&state);
    let approver = tokio::spawn(async move {
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let store = Store::open(&state_approver.paths.db_file).unwrap();
            let pending = store.list_pending_gates(i64::MIN, 10).unwrap();
            if let Some(g) = pending.first() {
                state_approver
                    .gates
                    .decide(g.id, true, state_approver.owner_id)
                    .unwrap();
                return;
            }
        }
    });
    let first_send = client
        .post(&send_url)
        .body(r#"{"to":"alice@example.com"}"#)
        .send()
        .await
        .unwrap();
    approver.await.unwrap();
    assert_eq!(first_send.status(), reqwest::StatusCode::OK);

    // Replaying exact same gated request must fail closed (gate already consumed: status=3).
    let replay_send = client
        .post(&send_url)
        .body(r#"{"to":"alice@example.com"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_send.status(), reqwest::StatusCode::FORBIDDEN);

    // 7. Unpriced model fail-closed + parallel SSE burst cannot overrun budget cap.
    let budgeted_policy = build_http_policy(
        std::slice::from_ref(&route_key),
        &[],
        &[],
        &BTreeSet::new(),
        Some(5_000), // $0.005 cap
        false,       // fail-closed on unpriced models
    )
    .unwrap();
    let budget_request = MintLeaseRequest {
        routes: vec![route_key.clone()],
        hub_alias: None,
        ephemeral_hub_session: None,
        policy: budgeted_policy,
        budget_micros: Some(5_000),
        ttl_ms: 600_000,
        needs: BTreeSet::new(),
        repo_scope_id: None,
        repo_budget_micros: None,
        tool_routes: BTreeSet::new(),
        gate_wait_timeout: None,
    };
    let budgeted = state.mint_lease(budget_request.clone()).unwrap();
    let delivery = state.mint_lease(budget_request).unwrap();

    let base = format!("http://{proxy_addr}/l/{}/up/local/myapi/v1", delivery.token);
    let ledger = Store::open(&paths.db_file).unwrap();
    for _ in 0..6 {
        for request in [
            client.get(format!("{base}/models")),
            client.get(format!("{base}/models/example")),
            client
                .post(format!("{base}/messages/count_tokens"))
                .body(r#"{"model":"gpt-4o"}"#),
        ] {
            let reply = request.send().await.unwrap();
            assert_eq!(reply.status(), reqwest::StatusCode::OK);
            reply.bytes().await.unwrap();
        }
    }
    assert!(ledger.pending_holds().unwrap().is_empty());

    let hits_before_unpriced = upstream_hits.load(Ordering::SeqCst);
    let unpriced_resp = client
        .post(format!(
            "http://{proxy_addr}/l/{}/up/local/myapi/v1/chat",
            budgeted.token
        ))
        .body(r#"{"model":"unpriced-mystery-model","max_tokens":100}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        unpriced_resp.status(),
        reqwest::StatusCode::PAYMENT_REQUIRED
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_unpriced);

    // The server reads this request but sends no response. Delivery is ambiguous.
    let uncertain = client
        .post(format!(
            "http://{proxy_addr}/l/{}/up/local/myapi/v1/drop-response",
            delivery.token
        ))
        .body(r#"{"model":"gpt-4o","max_tokens":10}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(uncertain.status(), reqwest::StatusCode::BAD_GATEWAY);
    let pending = ledger.pending_holds().unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].amount_micros > 0);

    // 8 parallel SSE burst calls (each gpt-4o max_tokens=200 reserves >= 2_040 micros -> max 2 fit in 5_000).
    let mut burst_tasks = Vec::new();
    for _ in 0..8 {
        let c = client.clone();
        let u = format!(
            "http://{proxy_addr}/l/{}/up/local/myapi/v1/burst-sse",
            budgeted.token
        );
        burst_tasks.push(tokio::spawn(async move {
            let r = c
                .post(u)
                .body(r#"{"model":"gpt-4o","max_tokens":200,"stream":true}"#)
                .send()
                .await
                .unwrap();
            let status = r.status();
            let _ = r.text().await;
            status
        }));
    }
    let mut ok_count = 0usize;
    let mut cap_count = 0usize;
    for t in burst_tasks {
        match t.await.unwrap() {
            reqwest::StatusCode::OK => ok_count += 1,
            reqwest::StatusCode::PAYMENT_REQUIRED => cap_count += 1,
            other => panic!("unexpected burst status: {other}"),
        }
    }
    assert!((1..=2).contains(&ok_count), "ok={ok_count} cap={cap_count}");
    assert_eq!(ok_count + cap_count, 8);

    // 8. <100 ms mid-stream revocation proof.
    let mut slow_resp = client
        .get(format!(
            "http://{proxy_addr}/l/{}/up/local/myapi/v1/slow-sse",
            minted.token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(slow_resp.status(), reqwest::StatusCode::OK);
    // Read first SSE chunk.
    let first_chunk = slow_resp.chunk().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first_chunk).contains("\"chunk\":1"));

    let revoke_start = Instant::now();
    let revoke = async {
        assert!(state.revoke_lease(minted.lease_id).await.unwrap());
        revoke_start.elapsed()
    };
    // Stream must terminate with error/EOF in <100 ms (upstream would sleep 5s), however long the
    // store takes to record it (`revoke_store_e2e.rs`).
    let end = async { (slow_resp.chunk().await, revoke_start.elapsed()) };
    let (stored, (next, elapsed)) = tokio::join!(revoke, end);
    assert!(
        next.is_err() || matches!(next, Ok(None)),
        "stream should abort on revoke, got {next:?}"
    );
    assert!(
        elapsed < Duration::from_millis(100),
        "revoke took {elapsed:?} (>= 100ms); it was stored after {stored:?}"
    );

    let incomplete = client
        .post(format!("{base}/messages"))
        .body(r#"{"model":"gpt-4o","max_tokens":1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(incomplete.status(), reqwest::StatusCode::OK);
    incomplete.bytes().await.unwrap();
    assert_eq!(ledger.pending_holds().unwrap().len(), 2);

    // Refused connections cannot have reached the provider. Retries must
    // leave only the two ambiguous requests above, even after the burst.
    upstream_task.abort();
    let _ = upstream_task.await;
    for _ in 0..5 {
        let refused = client
            .post(format!(
                "http://{proxy_addr}/l/{}/up/local/myapi/v1/chat",
                delivery.token
            ))
            .body(r#"{"model":"gpt-4o","max_tokens":1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), reqwest::StatusCode::BAD_GATEWAY);
        let holds = ledger.pending_holds().unwrap();
        assert_eq!(holds.len(), 2);
        assert!(holds.iter().any(|h| h.operation == pending[0].operation));
    }
    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_real_binary_run_zero_secret_child_osc7577_and_repo_trust_e2e() {
    let bin = env!("CARGO_BIN_EXE_latch");
    let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let tmp = PathBuf::from(format!("/tmp/lt-run-{short_id}"));
    let state_dir = tmp.join("s");
    let key_file = tmp.join("k");
    let repo_dir = tmp.join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    let (upstream_addr, _hits, upstream_task) = spawn_mock_upstream().await;

    let home_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
    let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());

    // 1. Add API key secret via stdin (never argv).
    let mut add_child = Command::new(bin)
        .args([
            "add",
            "myapi",
            "--api-key-stdin",
            "--url",
            &format!("http://{upstream_addr}"),
        ])
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    add_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"sk-real-secret-never-in-child\n")
        .unwrap();
    let add_out = add_child.wait_with_output().unwrap();
    assert!(
        add_out.status.success(),
        "add stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // 2. Untrusted repo latch.toml must block `latch run`.
    let manifest_path = repo_dir.join(brand::REPO_MANIFEST);
    std::fs::write(&manifest_path, "routes = [\"myapi\"]\nbudget_usd = 1.0\n").unwrap();

    let untrusted_run = Command::new(bin)
        .args(["run", "--", "/usr/bin/env"])
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        !untrusted_run.status.success(),
        "expected untrusted failure; stdout={} stderr={}",
        String::from_utf8_lossy(&untrusted_run.stdout),
        String::from_utf8_lossy(&untrusted_run.stderr)
    );
    assert!(String::from_utf8_lossy(&untrusted_run.stderr).contains("not trusted"));

    // 3. Non-interactive `latch trust` must refuse (protects against agent shells bypassing trust).
    let non_tty_trust = Command::new(bin)
        .arg("trust")
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(
        !non_tty_trust.status.success(),
        "non-interactive latch trust must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&non_tty_trust.stderr).contains("interactive terminal"),
        "stderr={}",
        String::from_utf8_lossy(&non_tty_trust.stderr)
    );

    // Approve repo via trusted operator API (interactive confirmation tested above).
    let trust_store = Store::open(&state_dir.join("state.db")).unwrap();
    latch::trust::trust_repo(
        &trust_store,
        &repo_dir,
        latch::custody::oauth::now_unix_ms(),
    )
    .unwrap();

    // 4. `latch run` inside trusted repo:
    //    - Child env NEVER sees raw secret or OSC7577_TOKEN
    //    - Child calls MYAPI_BASE_URL/v1/ok -> upstream receives real secret!
    //    - Caller stderr emits token-MAC'd OSC 7577 resume sequence.
    let probe_py = "import os, urllib.request, sys; \
        assert 'sk-real-secret-never-in-child' not in str(dict(os.environ)); \
        assert 'OSC7577_TOKEN' not in os.environ; \
        url = os.environ['MYAPI_BASE_URL'] + '/v1/ok'; \
        body = urllib.request.urlopen(url).read().decode(); \
        print(body)";

    let run_out = Command::new(bin)
        .args(["run", "--", "/usr/bin/python3", "-c", probe_py])
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .env(brand::OSC7577_TOKEN_ENV, "caller-osc-secret")
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "run stderr: {}\nrun stdout: {}",
        String::from_utf8_lossy(&run_out.stderr),
        String::from_utf8_lossy(&run_out.stdout)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.contains("\"secret_injected\":true"),
        "stdout={stdout}"
    );
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(stderr.contains("\x1b]7577;"), "missing OSC 7577 in stderr");
    assert!(!stderr.contains("caller-osc-secret"));
    assert!(!stderr.contains("sk-real-secret-never-in-child"));

    // 5. Tampering latch.toml after `latch trust` must fail closed again.
    std::fs::write(&manifest_path, "routes = [\"myapi\"]\nbudget_usd = 500.0\n").unwrap();
    let tampered_run = Command::new(bin)
        .args(["run", "--", "/usr/bin/env"])
        .current_dir(&repo_dir)
        .env(&home_key, &state_dir)
        .env(&key_env, &key_file)
        .output()
        .unwrap();
    assert!(!tampered_run.status.success());
    assert!(String::from_utf8_lossy(&tampered_run.stderr).contains("changed"));

    upstream_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A URL left unfinished is not completed by the path of a request.
#[tokio::test]
async fn a_route_with_no_host_in_its_url_is_refused_before_its_key_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
    let master_key = MasterKey::generate().unwrap();
    let (upstream, hits, _task) = spawn_mock_upstream().await;
    let url = format!("http://{upstream}");
    for route_key in ["bad", "good"] {
        let spec = AddApiKeySpec {
            route_key: route_key.to_owned(),
            url: Some(url.clone()),
            preset: None,
            header_name: None,
            header_prefix: None,
        };
        add_api_key_route(&paths, &master_key, &spec, Zeroizing::new("sk".to_owned())).unwrap();
    }
    let good = latch::config::UserConfig::load(&paths.config_file).unwrap();
    let state = HttpProxyState::new(paths.clone(), master_key).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let (proxy, _task) = bind_http_proxy(any, Arc::clone(&state), stopped)
        .await
        .unwrap();
    let routes = ["bad", "good"].map(|key| RouteKey::parse(key).unwrap());
    let policy = build_http_policy(&routes, &[], &[], &BTreeSet::new(), None, true).unwrap();
    let lease = MintLeaseRequest {
        routes: routes.to_vec(),
        hub_alias: None,
        ephemeral_hub_session: None,
        policy,
        budget_micros: None,
        ttl_ms: 600_000,
        needs: BTreeSet::new(),
        repo_scope_id: None,
        repo_budget_micros: None,
        tool_routes: BTreeSet::new(),
        gate_wait_timeout: None,
    };
    let token = state.mint_lease(lease).unwrap().token;
    let get = async |route: &str, path: &str| {
        let url = format!("http://{proxy}/l/{token}/up/local/{route}/{path}");
        let answer = reqwest::get(url).await.unwrap();
        (answer.status().as_u16(), answer.text().await.unwrap())
    };
    for bad in ["https://", "http:", "http:///"] {
        let mut config = good.clone();
        config.routes.get_mut("bad").unwrap().url = Some(bad.to_owned());
        config.save(&paths.config_file).unwrap();
        let (status, said) = get("bad", &format!("{upstream}/v1/ok")).await;
        assert_eq!(status, 502, "{bad}: {said}");
        assert!(said.contains("URL of route 'bad' can't be read"), "{said}");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "{bad}: it was sent");
    }
    assert_eq!(get("good", "v1/ok").await.0, 200);
}
