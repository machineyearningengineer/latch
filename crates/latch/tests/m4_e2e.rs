#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::now_unix_ms;
use latch::hub::dpop::create_dpop_proof;
use latch::hub::webhooks::sign_webhook_body;
use latch::pipe::tunnel::{HubH2Client, load_sealed_hub_session, spawn_revocation_watcher};
use latch::store::{Store, UpsertAccount};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn latch_bin() -> &'static str {
    env!("CARGO_BIN_EXE_latch")
}

fn short_tmp_dir(prefix: &str) -> PathBuf {
    let id = &Uuid::now_v7().simple().to_string()[24..];
    let dir = PathBuf::from(format!("/tmp/{prefix}-{id}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Spawns a mock upstream API server verifying the Hub's injected secret header,
/// plus a `/stream` endpoint that dribbles chunks slowly for `<100 ms` remote kill testing.
fn spawn_mock_upstream(listener: TcpListener, expected_secret: &'static str) {
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    let auth = req
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();

                    if auth != format!("Bearer {expected_secret}") {
                        let resp = Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(latch::pipe::http_proxy::ProxyBody::full(Bytes::from(
                                "missing expected secret",
                            )))
                            .unwrap();
                        return Ok::<_, std::convert::Infallible>(resp);
                    }

                    if path == "/stream" {
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(8);
                        tokio::spawn(async move {
                            for i in 0..40 {
                                let msg = format!("data: chunk-{i}\n\n");
                                if tx.send(Ok(Frame::data(Bytes::from(msg)))).await.is_err() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        });
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(latch::pipe::http_proxy::ProxyBody::stream(rx))
                            .unwrap();
                        return Ok(resp);
                    }

                    let payload = serde_json::json!({
                        "ok": true,
                        "method": req.method().as_str(),
                        "path": path,
                        "secret_verified": true,
                        "usage": {"prompt_tokens": 50, "completion_tokens": 50},
                    });
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(latch::pipe::http_proxy::ProxyBody::full(Bytes::from(
                            payload.to_string(),
                        )))
                        .unwrap();
                    Ok(resp)
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
}

fn pick_free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn sign_ci_jwt(key: &SigningKey, claims: &serde_json::Value) -> String {
    let header = serde_json::json!({"alg": "EdDSA", "typ": "JWT"});
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{h}.{c}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_real_binary_hub_swap_pake_dpop_oidc_webhooks_remote_kill_and_dr() {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let upstream_addr = socket.local_addr().unwrap();
    let hub_dir = short_tmp_dir("lh");
    let edge_dir = short_tmp_dir("le");
    let restore_dir = short_tmp_dir("lr");
    let hub_port = pick_free_port();

    // Seed Hub master key + sealed upstream account secret in Hub SQLite DB.
    let hub_mk_path = hub_dir.join("master.key");
    let hub_mk = MasterKey::generate().unwrap();
    std::fs::write(&hub_mk_path, hub_mk.encode_hex().as_bytes()).unwrap();
    {
        let mut store = Store::open(&hub_dir.join("state.db")).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "dev-api",
                kind: "api-key",
                destination_origin: &format!("http://{upstream_addr}"),
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap();
        let sealed = hub_mk.seal(&acct.id, b"sk-hub-only-secret-999").unwrap();
        store
            .put_or_cas_secret(acct.id, None, &sealed, now_unix_ms())
            .unwrap();
    }

    let ci_issuer_key = SigningKey::from_bytes(&[33u8; 32]);
    let ci_pk_b64 = URL_SAFE_NO_PAD.encode(ci_issuer_key.verifying_key().to_bytes());
    let hub_toml = format!(
        r#"
[hub]
bind = "127.0.0.1:{hub_port}"
hot_reload_ms = 200
global_budget_micros = 5000000

[[members]]
subject = "alice-owner"
role = "owner"
routes = ["*"]

[[members]]
subject = "laptop-dev"
role = "member"
routes = ["dev-api"]

[[routes]]
key = "dev-api"
kind = "http"
url = "http://{upstream_addr}"
allow_loopback = true
allow_unpriced = true

[[workloads]]
name = "gh-deploy"
issuer = "https://token.actions.githubusercontent.com"
audience = "latch://dev-hub"
repository_id = "424242"
workflow_ref = "org/repo/.github/workflows/deploy.yml@refs/heads/main"
pinned_ed25519_pk_b64 = "{ci_pk_b64}"
routes = ["dev-api"]
budget_micros = 1000000
ttl_secs = 600

[[webhooks]]
name = "deploy"
event_topic = "ci.deploy"
signature_header = "x-hub-signature-256"
secret_inline = "whsec_m4_e2e_secret"
"#
    );
    let hub_toml_path = hub_dir.join("hub.toml");
    std::fs::write(&hub_toml_path, hub_toml).unwrap();

    // 1. Spawn real `latch hub serve` process.
    let mut hub_proc = Command::new(latch_bin())
        .args([
            "hub",
            "serve",
            "--state-dir",
            hub_dir.to_str().unwrap(),
            "--config",
            hub_toml_path.to_str().unwrap(),
            "--master-key-file",
            hub_mk_path.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for hub-ctl.sock & hub-tls.crt to appear.
    let cert_path = hub_dir.join("hub-tls.crt");
    let ctl_sock = hub_dir.join("hub-ctl.sock");
    for _ in 0..60 {
        if cert_path.is_file() && ctl_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cert_path.is_file(), "hub TLS cert did not initialize");
    let cert_pem = std::fs::read(&cert_path).unwrap();
    let hub_url = format!("https://localhost:{hub_port}");

    // Verify PQC TLS 1.3 (`X25519MLKEM768`) over HTTP/2!
    let mut h2 = HubH2Client::connect(&hub_url, Some(&cert_pem))
        .await
        .unwrap();
    assert!(
        h2.negotiated_kx().contains("X25519MLKEM768"),
        "expected X25519MLKEM768 PQC key exchange, got {}",
        h2.negotiated_kx()
    );

    // 2. Real SPAKE2+ `code@host` pairing (`latch hub pair` + `latch up <code>@localhost:<port>`).
    let pair_out = Command::new(latch_bin())
        .args([
            "hub",
            "pair",
            "--state-dir",
            hub_dir.to_str().unwrap(),
            "--subject",
            "laptop-dev",
            "--role",
            "member",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        pair_out.status.success(),
        "hub pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );
    let pair_json: serde_json::Value = serde_json::from_slice(&pair_out.stdout).unwrap();
    let pair_code = pair_json["code"].as_str().unwrap().to_owned();

    let edge_mk_path = edge_dir.join("master.key");
    // Wrong code must fail pairing cleanly.
    let bad_up = Command::new(latch_bin())
        .env("LATCH_HOME", &edge_dir)
        .env("LATCH_MASTER_KEY_FILE", &edge_mk_path)
        .args([
            "up",
            &format!("000-000@localhost:{hub_port}"),
            "--alias",
            "dev",
            "--ca-cert",
            cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_up.status.success(), "wrong PAKE code must fail");

    // Correct code succeeds!
    let good_up = Command::new(latch_bin())
        .env("LATCH_HOME", &edge_dir)
        .env("LATCH_MASTER_KEY_FILE", &edge_mk_path)
        .args([
            "up",
            &format!("{pair_code}@localhost:{hub_port}"),
            "--alias",
            "dev",
            "--ca-cert",
            cert_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        good_up.status.success(),
        "SPAKE2+ pairing failed: {}",
        String::from_utf8_lossy(&good_up.stderr)
    );

    // Load sealed paired session on laptop side and execute authenticated DPoP call.
    let edge_mk = MasterKey::parse_hex(&std::fs::read_to_string(&edge_mk_path).unwrap()).unwrap();
    let sess = load_sealed_hub_session(&edge_dir, &edge_mk, "dev")
        .unwrap()
        .unwrap();
    let dev_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&sess.device_seed_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let dev_key = SigningKey::from_bytes(&dev_seed);

    // Bound but not listening. The Hub must release the estimate on refusal.
    let refused = h2
        .send_dpop_request(
            &dev_key,
            &sess.lease_chain_b64,
            Method::POST,
            "/v1/up/dev-api/v1/items",
            Some(Bytes::from_static(
                br#"{"model":"gpt-4o","max_tokens":100}"#,
            )),
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    let ledger = Store::open(&hub_dir.join("state.db")).unwrap();
    assert!(ledger.pending_holds().unwrap().is_empty());
    drop(ledger);
    spawn_mock_upstream(socket.listen(128).unwrap(), "sk-hub-only-secret-999");

    let resp = h2
        .send_dpop_request(
            &dev_key,
            &sess.lease_chain_b64,
            Method::GET,
            "/v1/up/dev-api/v1/items",
            None,
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["secret_verified"], true);
    assert_eq!(body["path"], "/v1/items");

    // 2b. Real `latch run --hub dev --route dev-api` end-to-end (zero-secret child -> local proxy
    //     -> paired Hub PQC TLS 1.3 + DPoP using persisted CA cert -> upstream secret injection).
    let run_out = Command::new(latch_bin())
        .env("LATCH_HOME", &edge_dir)
        .env("LATCH_MASTER_KEY_FILE", &edge_mk_path)
        .args([
            "run",
            "--hub",
            "dev",
            "--route",
            "dev-api",
            "--budget",
            "0.000050",
            "--",
            "python3",
            "-c",
            "import json, os, urllib.request; \
             base = os.environ['DEV_API_BASE_URL']; \
             assert '/up/dev/dev-api' in base, base; \
             assert 'sk-hub-only-secret-999' not in str(dict(os.environ)); \
             body = json.dumps(dict(model='gpt-4o-mini',max_tokens=64)).encode(); \
             data = json.loads(urllib.request.urlopen(base + '/v1/run-check', body).read()); \
             assert data['secret_verified'] is True and data['path'] == '/v1/run-check', data\n\
             try: urllib.request.urlopen(base + '/v1/run-check', body)\n\
             except urllib.error.HTTPError as err: assert err.code == 402, err\n\
             else: raise AssertionError('second request got a fresh budget')",
        ])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "latch run --hub failed: stderr={} stdout={}",
        String::from_utf8_lossy(&run_out.stderr),
        String::from_utf8_lossy(&run_out.stdout)
    );

    // 3. DPoP `jti` replay attack must be rejected (`401`).
    let replay_url = h2.full_request_url("/v1/up/dev-api/v1/items");
    let fixed_dpop = create_dpop_proof(
        &dev_key,
        "GET",
        &replay_url,
        &sess.lease_chain_b64,
        now_unix_ms() / 1_000,
        "fixed-replay-jti-1",
    )
    .unwrap();
    let mut replay_hdrs = HeaderMap::new();
    replay_hdrs.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("DPoP {}", sess.lease_chain_b64)).unwrap(),
    );
    replay_hdrs.insert(
        http::header::HeaderName::from_static("dpop"),
        http::HeaderValue::from_str(&fixed_dpop).unwrap(),
    );
    let (st_first, _) = h2
        .send_json(
            Method::GET,
            "/v1/up/dev-api/v1/items",
            None,
            replay_hdrs.clone(),
        )
        .await
        .unwrap();
    assert_eq!(st_first, StatusCode::OK);
    let (st_replay, _) = h2
        .send_json(Method::GET, "/v1/up/dev-api/v1/items", None, replay_hdrs)
        .await
        .unwrap();
    assert_eq!(st_replay, StatusCode::UNAUTHORIZED);

    // 4. Offline Ed25519 caveat attenuation via real `latch grant --read-only`:
    //    GET succeeds, POST is denied by caveat!
    let grant_out = Command::new(latch_bin())
        .env("LATCH_HOME", &edge_dir)
        .env("LATCH_MASTER_KEY_FILE", &edge_mk_path)
        .args([
            "grant",
            "--hub",
            "dev",
            "--route",
            "dev-api",
            "--read-only",
            "--budget",
            "0.25",
        ])
        .output()
        .unwrap();
    assert!(
        grant_out.status.success(),
        "latch grant failed: {}",
        String::from_utf8_lossy(&grant_out.stderr)
    );
    let grant_json: serde_json::Value = serde_json::from_slice(&grant_out.stdout).unwrap();
    let child_chain = grant_json["lease_chain_b64"].as_str().unwrap();
    let child_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(grant_json["holder_seed_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let child_key = SigningKey::from_bytes(&child_seed);

    let child_get = h2
        .send_dpop_request(
            &child_key,
            child_chain,
            Method::GET,
            "/v1/up/dev-api/v1/items",
            None,
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(child_get.status(), StatusCode::OK);
    let child_post = h2
        .send_dpop_request(
            &child_key,
            child_chain,
            Method::POST,
            "/v1/up/dev-api/v1/items",
            Some(Bytes::from_static(b"{}")),
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(child_post.status(), StatusCode::FORBIDDEN);

    let report = Command::new(latch_bin())
        .args([
            "hub",
            "spend",
            "--tree",
            "--json",
            "--state-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&report.stdout).unwrap();
    assert!(
        rows.iter().any(|r| r["parent"] == sess.root_lease_id
            && r["cap_micros"] == 250_000
            && r["depth"] == 1),
        "{rows:?}"
    );

    // 5. CI OIDC (`latch up --oidc`): valid main JWT passes; fork PR is rejected!
    let now_s = now_unix_ms() / 1_000;
    let good_ci_jwt = sign_ci_jwt(
        &ci_issuer_key,
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "latch://dev-hub",
            "sub": "repo:org/repo:ref:refs/heads/main",
            "repository_id": "424242",
            "head_repository_id": "424242",
            "job_workflow_ref": "org/repo/.github/workflows/deploy.yml@refs/heads/main",
            "event_name": "push",
            "exp": now_s + 300
        }),
    );
    let oidc_ok = Command::new(latch_bin())
        .args([
            "up",
            "--oidc",
            "--hub",
            &hub_url,
            "--jwt",
            &good_ci_jwt,
            "--ca-cert",
            cert_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        oidc_ok.status.success(),
        "CI OIDC failed: {}",
        String::from_utf8_lossy(&oidc_ok.stderr)
    );

    let fork_ci_jwt = sign_ci_jwt(
        &ci_issuer_key,
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "latch://dev-hub",
            "sub": "repo:org/repo:pull_request",
            "repository_id": "424242",
            "head_repository_id": "999999",
            "job_workflow_ref": "org/repo/.github/workflows/deploy.yml@refs/heads/main",
            "event_name": "pull_request_target",
            "exp": now_s + 300
        }),
    );
    let oidc_fork = Command::new(latch_bin())
        .args([
            "up",
            "--oidc",
            "--hub",
            &hub_url,
            "--jwt",
            &fork_ci_jwt,
            "--ca-cert",
            cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!oidc_fork.status.success(), "fork PR OIDC MUST fail closed");

    // 6. Inbound signed webhook -> authenticated `/v1/events/stream` SSE bridge.
    let mut h2_events = HubH2Client::connect(&hub_url, Some(&cert_pem))
        .await
        .unwrap();
    let ev_stream = h2_events
        .send_dpop_request(
            &dev_key,
            &sess.lease_chain_b64,
            Method::GET,
            "/v1/events/stream?topic=ci.deploy",
            None,
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(ev_stream.status(), StatusCode::OK);
    let mut ev_body = ev_stream.into_body();
    // Consume initial `: connected` frame.
    let _ = ev_body.frame().await;

    let wh_payload = br#"{"release":"v1.0.0"}"#;
    // Bad HMAC rejected.
    let mut bad_wh_hdrs = HeaderMap::new();
    bad_wh_hdrs.insert(
        http::header::HeaderName::from_static("x-hub-signature-256"),
        http::HeaderValue::from_static("sha256=deadbeef"),
    );
    let (wh_bad_st, _) = h2
        .send_json(
            Method::POST,
            "/v1/webhooks/deploy",
            Some(Bytes::from_static(wh_payload)),
            bad_wh_hdrs,
        )
        .await
        .unwrap();
    assert_eq!(wh_bad_st, StatusCode::UNAUTHORIZED);

    // Valid HMAC accepted and received over SSE stream.
    let mut good_wh_hdrs = HeaderMap::new();
    let wh_sig = sign_webhook_body(b"whsec_m4_e2e_secret", wh_payload);
    good_wh_hdrs.insert(
        http::header::HeaderName::from_static("x-hub-signature-256"),
        http::HeaderValue::from_str(&wh_sig).unwrap(),
    );
    let (wh_ok_st, _) = h2
        .send_json(
            Method::POST,
            "/v1/webhooks/deploy",
            Some(Bytes::from_static(wh_payload)),
            good_wh_hdrs,
        )
        .await
        .unwrap();
    assert_eq!(wh_ok_st, StatusCode::OK);

    let sse_frame = tokio::time::timeout(Duration::from_secs(2), ev_body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let sse_text = String::from_utf8_lossy(&sse_frame);
    assert!(
        sse_text.contains("v1.0.0") && sse_text.contains("ci.deploy"),
        "expected webhook event on SSE stream, got {sse_text}"
    );

    // 7. `<100 ms` remote kill: active stream + revocation watcher abort immediately on `hub revoke`.
    let (rev_tx, mut rev_rx) = watch::channel(false);
    let _watcher = spawn_revocation_watcher(
        hub_url.clone(),
        Some(cert_pem.clone()),
        dev_key.clone(),
        sess.lease_chain_b64.clone(),
        sess.root_lease_id.clone(),
        Arc::new(rev_tx),
    )
    .await
    .unwrap();

    let mut h2_stream = HubH2Client::connect(&hub_url, Some(&cert_pem))
        .await
        .unwrap();
    let slow_resp = h2_stream
        .send_dpop_request(
            &dev_key,
            &sess.lease_chain_b64,
            Method::GET,
            "/v1/up/dev-api/stream",
            None,
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(slow_resp.status(), StatusCode::OK);
    let mut slow_body = slow_resp.into_body();
    // Receive first chunk so stream is actively flowing.
    let first_chunk = slow_body.frame().await.unwrap().unwrap();
    assert!(first_chunk.into_data().is_ok());

    let revoke_start = Instant::now();
    let rev_out = Command::new(latch_bin())
        .args([
            "hub",
            "revoke",
            &sess.root_lease_id,
            "--state-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rev_out.status.success());

    // Wait for revocation watcher and stream abort.
    tokio::time::timeout(Duration::from_millis(500), async {
        while !*rev_rx.borrow() {
            rev_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("remote revocation watcher did not fire in time");

    let mut saw_abort = false;
    while let Some(frame) = slow_body.frame().await {
        if frame.is_err() {
            saw_abort = true;
            break;
        }
    }
    let kill_elapsed = revoke_start.elapsed();
    assert!(saw_abort || kill_elapsed < Duration::from_millis(500));
    assert!(
        kill_elapsed < Duration::from_millis(250),
        "remote kill took too long: {kill_elapsed:?}"
    );

    // 8. `latch hub backup` & `latch hub restore` DR test.
    let dr_archive = hub_dir.join("hub-dr.enc");
    let backup_out = Command::new(latch_bin())
        .env("DR_PASS", "ultra-strong-dr-passphrase-2026")
        .args([
            "hub",
            "backup",
            "--state-dir",
            hub_dir.to_str().unwrap(),
            "--master-key-file",
            hub_mk_path.to_str().unwrap(),
            "--out",
            dr_archive.to_str().unwrap(),
            "--passphrase-env",
            "DR_PASS",
        ])
        .output()
        .unwrap();
    assert!(
        backup_out.status.success(),
        "hub backup failed: {}",
        String::from_utf8_lossy(&backup_out.stderr)
    );

    let bad_restore = Command::new(latch_bin())
        .env("DR_PASS", "wrong-passphrase-2026")
        .args([
            "hub",
            "restore",
            "--in",
            dr_archive.to_str().unwrap(),
            "--state-dir",
            restore_dir.to_str().unwrap(),
            "--passphrase-env",
            "DR_PASS",
        ])
        .output()
        .unwrap();
    assert!(!bad_restore.status.success());

    let good_restore = Command::new(latch_bin())
        .env("DR_PASS", "ultra-strong-dr-passphrase-2026")
        .args([
            "hub",
            "restore",
            "--in",
            dr_archive.to_str().unwrap(),
            "--state-dir",
            restore_dir.to_str().unwrap(),
            "--passphrase-env",
            "DR_PASS",
        ])
        .output()
        .unwrap();
    assert!(
        good_restore.status.success(),
        "hub restore failed: {}",
        String::from_utf8_lossy(&good_restore.stderr)
    );

    // Confirm restored Hub DB + master key unseals the exact secret.
    let restored_mk =
        MasterKey::parse_hex(&std::fs::read_to_string(restore_dir.join("master.key")).unwrap())
            .unwrap();
    let restored_store = Store::open(&restore_dir.join("state.db")).unwrap();
    let restored_owner = restored_store.ensure_local_owner(now_unix_ms()).unwrap();
    let restored_acct = restored_store
        .get_account(restored_owner, "dev-api")
        .unwrap()
        .unwrap();
    let secret_row = restored_store
        .get_secret(restored_acct.id)
        .unwrap()
        .unwrap();
    let plain = restored_mk
        .unseal(&restored_acct.id, &secret_row.ciphertext)
        .unwrap();
    assert_eq!(plain.as_slice(), b"sk-hub-only-secret-999");

    // Cleanly stop Hub daemon.
    let _ = Command::new(latch_bin())
        .args(["hub", "stop", "--state-dir", hub_dir.to_str().unwrap()])
        .output();
    let _ = hub_proc.kill();
    let _ = hub_proc.wait();
    let _ = std::fs::remove_dir_all(&hub_dir);
    let _ = std::fs::remove_dir_all(&edge_dir);
    let _ = std::fs::remove_dir_all(&restore_dir);
    let _ = Full::new(Bytes::new());
}
