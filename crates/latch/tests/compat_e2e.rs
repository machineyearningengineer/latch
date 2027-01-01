//! End-to-end tests for protocol negotiation, version-skew tolerance, 426 Upgrade Required,
//! SQLite forward-schema guards, manifest `min_version`, and `latch doctor --hubs` / `up --restart`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use latch::compat::{HEADER_PROTOCOL, HEADER_VERSION, HUB_PROTOCOL_VERSION};
use latch::config::UserConfig;
use latch::hub::server::start_hub_server;
use latch::pipe::tunnel::HubH2Client;
use latch::pipe::tunnel::probe_hub_health;
use latch::store::{Store, StoreError};
use latch::trust::RepoManifest;

fn short_tmp_dir(tag: &str) -> PathBuf {
    let dir = PathBuf::from(format!(
        "/tmp/la-{tag}-{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn hub_tolerates_binary_version_skew_and_rejects_only_unsupported_protocol_major() {
    let tmp = short_tmp_dir("compat");
    let hub_state = tmp.join("hub-state");
    std::fs::create_dir_all(&hub_state).unwrap();
    let hub_key = hub_state.join("master.key");
    let hub_toml = hub_state.join("hub.toml");
    std::fs::write(
        &hub_toml,
        r#"
[hub]
bind = "127.0.0.1:0"

[[routes]]
key = "echo"
url = "http://127.0.0.1:9"
"#,
    )
    .unwrap();

    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let hub = start_hub_server(
        hub_state.clone(),
        hub_toml.clone(),
        Some(bind),
        Some(&hub_key),
    )
    .await
    .unwrap();
    let endpoint = format!("https://127.0.0.1:{}", hub.addr.port());

    // 1. Standard client probe receives version, protocol range, features, and response headers.
    let info = probe_hub_health(&endpoint, Some(&hub.cert_pem))
        .await
        .unwrap();
    assert_eq!(info.status, "ok");
    assert_eq!(info.protocol, Some(HUB_PROTOCOL_VERSION));
    assert_eq!(info.min_protocol, Some(1));
    assert_eq!(info.max_protocol, Some(1));
    assert!(info.features.iter().any(|f| f == "dpop"));
    assert!(info.features.iter().any(|f| f == "budget_attenuation"));

    // 2. Binary version skew (`X-Latch-Version: 9.8.7`) on same protocol `1` SUCCEEDS cleanly.
    let mut client = HubH2Client::connect(&endpoint, Some(&hub.cert_pem))
        .await
        .unwrap();
    let mut skewed = HeaderMap::new();
    skewed.insert(
        HeaderName::from_static(HEADER_VERSION),
        HeaderValue::from_static("9.8.7"),
    );
    skewed.insert(
        HeaderName::from_static(HEADER_PROTOCOL),
        HeaderValue::from_static("1"),
    );
    let resp = client
        .send_raw(Method::GET, "/v1/health", None, skewed)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(HEADER_PROTOCOL)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert!(resp.headers().get(HEADER_VERSION).is_some());

    // 3. Unsupported major protocol (`X-Latch-Protocol: 99`) returns 426 Upgrade Required.
    let mut bad_proto = HeaderMap::new();
    bad_proto.insert(
        HeaderName::from_static(HEADER_PROTOCOL),
        HeaderValue::from_static("99"),
    );
    let (st, body) = client
        .send_json(Method::GET, "/v1/health", None, bad_proto)
        .await
        .unwrap();
    assert_eq!(st, StatusCode::UPGRADE_REQUIRED);
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(val["code"], "protocol_unsupported");
    assert_eq!(val["min_protocol"], 1);
    assert_eq!(val["max_protocol"], 1);

    let _ = hub.state.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn web_intake_batch_seal_blocks_csrf_and_seals_multiple_routes() {
    use latch::config::StatePaths;
    use latch::custody::crypto::load_or_create_master_key;
    use latch::web_intake::{WebIntakeOptions, WebIntakeOutcome, start_web_intake};

    let tmp = short_tmp_dir("webin");
    let key_file = tmp.join("master.key");
    let paths = StatePaths::from_root(tmp.clone(), Some(key_file.clone()));
    let master_key = load_or_create_master_key(&tmp, Some(&key_file)).unwrap();

    let intake = start_web_intake(
        paths.clone(),
        master_key.clone(),
        WebIntakeOptions {
            routes: vec!["openai".to_owned(), "stripe".to_owned()],
            custody_label: "Key file".to_owned(),
            ttl_secs: 60,
            url_override: None,
            preset_override: None,
            header_name: None,
            header_prefix: None,
            target_hub: None,
        },
    )
    .await
    .unwrap();

    let client = reqwest::Client::new();

    // 1. Wrong path token is rejected with 404.
    let bad = client
        .get(format!(
            "http://127.0.0.1:{}/seal/deadbeef",
            intake.addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), reqwest::StatusCode::NOT_FOUND);

    // 2. Valid GET returns the card HTML with no-store & CSP headers.
    let page = client.get(&intake.url).send().await.unwrap();
    assert_eq!(page.status(), reqwest::StatusCode::OK);
    assert!(
        page.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .contains("no-store")
    );
    assert!(page.headers().contains_key("content-security-policy"));
    let html = page.text().await.unwrap();
    assert!(html.contains("Seal credentials"));

    // 3. Cross-origin POST is hard-blocked with 403 (CSRF protection).
    let csrf = client
        .post(&intake.submit_url)
        .header("origin", "https://evil.example")
        .json(&serde_json::json!({
            "items": [{ "route": "openai", "secret": "sk-evil" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Legitimate loopback batch submit seals multiple routes cleanly and shuts down.
    let ok = client
        .post(&intake.submit_url)
        .header("origin", format!("http://127.0.0.1:{}", intake.addr.port()))
        .json(&serde_json::json!({
            "items": [
                { "route": "openai", "secret": "sk-batch-openai-123" },
                { "route": "stripe", "secret": "sk_test_batch_456", "url": "https://api.stripe.com" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);

    let outcome = intake.wait().await;
    assert_eq!(
        outcome,
        WebIntakeOutcome::Sealed {
            routes: vec!["openai".to_owned(), "stripe".to_owned()],
        }
    );

    let cfg = UserConfig::load(&paths.config_file).unwrap();
    assert!(cfg.routes.contains_key("openai"));
    assert!(cfg.routes.contains_key("stripe"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn p0_security_invariants_hub_pivot_empty_scope_child_attenuation_and_revoke_preserve_keys() {
    use ed25519_dalek::SigningKey;
    use latch::add::{AddApiKeySpec, add_api_key_route};
    use latch::config::StatePaths;
    use latch::custody::crypto::load_or_create_master_key;
    use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
    use latch::run::build_http_policy;
    use latch_kernel::{
        CaveatSpec, LeaseChain, LeaseId, PublicKeyBytes, RootGrant, RootGrantSpec, RouteKey,
        RouteScope,
    };
    use std::collections::BTreeSet;
    use tokio::sync::watch;
    use zeroize::Zeroizing;

    let tmp = short_tmp_dir("p0sec");
    let key_file = tmp.join("master.key");
    let paths = StatePaths::from_root(tmp.clone(), Some(key_file.clone()));
    let master_key = load_or_create_master_key(&tmp, Some(&key_file)).unwrap();

    // 1. Seal an API key route and confirm `add_api_key_route` rejects invalid URLs & unknown presets.
    add_api_key_route(
        &paths,
        &master_key,
        &AddApiKeySpec {
            route_key: "openai".to_owned(),
            url: None,
            preset: None,
            header_name: None,
            header_prefix: None,
        },
        Zeroizing::new("sk-preserved-key-999".to_owned()),
    )
    .unwrap();
    assert!(
        add_api_key_route(
            &paths,
            &master_key,
            &AddApiKeySpec {
                route_key: "bad".to_owned(),
                url: Some("not-a-url".to_owned()),
                preset: None,
                header_name: None,
                header_prefix: None,
            },
            Zeroizing::new("sk-123".to_owned()),
        )
        .is_err()
    );

    // 2. Lease bound to hub_alias="team" MUST reject `/up/local/openai` pivot with 403.
    let state = HttpProxyState::new(paths.clone(), master_key.clone()).unwrap();
    let rk = RouteKey::parse("openai").unwrap();
    let policy = build_http_policy(
        std::slice::from_ref(&rk),
        &[],
        &[],
        &BTreeSet::new(),
        None,
        true,
    )
    .unwrap();
    let minted = state
        .mint_lease(MintLeaseRequest {
            routes: vec![rk.clone()],
            hub_alias: Some("team".to_owned()),
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 60_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            tool_routes: BTreeSet::new(),
            gate_wait_timeout: None,
        })
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let (addr, handle) = bind_http_proxy("127.0.0.1:0".parse().unwrap(), state.clone(), rx)
        .await
        .unwrap();
    let resp = reqwest::Client::new()
        .get(format!(
            "http://{addr}/l/{}/up/local/openai/v1/models",
            minted.token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(resp.text().await.unwrap().contains("hub target"));

    // 3. `revoke_leases_for_route("openai")` cuts the active lease while preserving the sealed API key.
    assert_eq!(state.revoke_leases_for_route("openai").await.unwrap(), 1);
    let store = Store::open(&paths.db_file).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let acct = store.get_account(owner, "openai").unwrap().unwrap();
    assert!(
        store.get_secret(acct.id).unwrap().is_some(),
        "API key must be preserved after route lease revocation"
    );

    // 4. Empty route list builds a fail-closed policy (never widens to RouteScope::All).
    let empty_policy = build_http_policy(&[], &[], &[], &BTreeSet::new(), None, true).unwrap();
    let empty_lease = state
        .mint_lease(MintLeaseRequest {
            routes: vec![],
            hub_alias: Some("local".to_owned()),
            ephemeral_hub_session: None,
            policy: empty_policy,
            budget_micros: None,
            ttl_ms: 60_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            tool_routes: BTreeSet::new(),
            gate_wait_timeout: None,
        })
        .unwrap();
    let denied = reqwest::Client::new()
        .get(format!(
            "http://{addr}/l/{}/up/local/openai/v1/models",
            empty_lease.token
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);

    // 5. Chained attenuation from an already-narrowed child lease uses `effective_bounds()` cleanly.
    let root_k = SigningKey::from_bytes(&[1u8; 32]);
    let child1_k = SigningKey::from_bytes(&[2u8; 32]);
    let child2_k = SigningKey::from_bytes(&[3u8; 32]);
    let root = RootGrant::mint(
        &root_k,
        RootGrantSpec {
            root_lease_id: LeaseId([10u8; 16]),
            jti: LeaseId([10u8; 16]),
            holder_pk: PublicKeyBytes(child1_k.verifying_key().to_bytes()),
            expires_at_ms: 10_000_000,
            budget_micros: Some(1_000_000),
            routes: RouteScope::All,
            read_only_only: false,
            needs: BTreeSet::new(),
        },
    );
    let mut only_openai = BTreeSet::new();
    only_openai.insert(rk);
    let c1 = LeaseChain::from_root(root)
        .attenuate(
            &child1_k,
            CaveatSpec {
                jti: LeaseId([11u8; 16]),
                next_holder_pk: PublicKeyBytes(child2_k.verifying_key().to_bytes()),
                expires_at_ms: 5_000_000,
                budget_micros: Some(500_000),
                routes: RouteScope::Only(only_openai),
                read_only_only: true,
                extra_needs: BTreeSet::new(),
            },
        )
        .unwrap();
    let (exp, bud, rscope, ro) = c1.effective_bounds().unwrap();
    assert_eq!(exp, 5_000_000);
    assert_eq!(bud, Some(500_000));
    assert!(ro);
    let c2 = c1
        .attenuate(
            &child2_k,
            CaveatSpec {
                jti: LeaseId([12u8; 16]),
                next_holder_pk: PublicKeyBytes(child2_k.verifying_key().to_bytes()),
                expires_at_ms: exp,
                budget_micros: Some(250_000),
                routes: rscope,
                read_only_only: ro,
                extra_needs: BTreeSet::new(),
            },
        )
        .unwrap();
    assert_eq!(c2.caveats.len(), 2);

    // 6. Malformed `[scopes]` budget in config.toml fails closed on load.
    let bad_cfg = tmp.join("bad-scope.toml");
    std::fs::write(&bad_cfg, "[scopes.\"~/work/**\"]\nbudget = \"2,50\"\n").unwrap();
    assert!(UserConfig::load(&bad_cfg).is_err());

    let _ = tx.send(true);
    handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn ephemeral_vm_grant_holder_pk_0600_and_durable_jti_revocation_e2e() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;
    use http_body_util::Full;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use latch::config::StatePaths;
    use latch::grant_bundle::{PortableGrant, load_grant_from_file};
    use latch::hub::server::start_hub_server;
    use latch::pipe::tunnel::{HubH2Client, pair_with_hub};
    use latch::run::{RunOptions, execute_run};
    use latch_kernel::{
        CaveatSpec, LeaseId, PublicKeyBytes, RouteKey, RouteScope, decode_lease_chain,
        encode_lease_chain,
    };
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::TcpListener;

    let tmp = short_tmp_dir("ephemvm");

    // 1. Minimal mock upstream returning 200 OK JSON.
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req| async move {
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(bytes::Bytes::from_static(br#"{"ok":true}"#)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Start Hub and pair a root session (`alice`).
    let hub_state = tmp.join("hub-state");
    std::fs::create_dir_all(&hub_state).unwrap();
    let hub_key = hub_state.join("master.key");
    let hub_toml = hub_state.join("hub.toml");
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

[[routes]]
key = "openai"
kind = "http"
url = "http://127.0.0.1:{up_port}"
allow_unpriced = true
allow_loopback = true
"#
        ),
    )
    .unwrap();

    let hub = start_hub_server(
        hub_state.clone(),
        hub_toml.clone(),
        Some("127.0.0.1:0".parse().unwrap()),
        Some(&hub_key),
    )
    .await
    .unwrap();
    let hub_port = hub.addr.port();
    let endpoint = format!("https://127.0.0.1:{hub_port}");

    let (_, code) = hub
        .state
        .pairings
        .lock()
        .unwrap()
        .create_slot(
            "alice".to_owned(),
            "owner".to_owned(),
            &hub.state.hub_pk(),
            latch::custody::oauth::now_unix_ms(),
            Some("424-242"),
        )
        .unwrap();

    let laptop_home = tmp.join("laptop");
    let laptop_key = laptop_home.join("master.key");
    let laptop_paths = StatePaths::from_root(laptop_home.clone(), Some(laptop_key.clone()));
    let parent_session = pair_with_hub(
        &format!("{code}@127.0.0.1:{hub_port}"),
        &laptop_paths,
        Some("team"),
        Some(&hub.cert_pem),
    )
    .await
    .unwrap();

    // 3. Generate VM Ed25519 keypair inside VM; mint offline `--holder-pk` grant (no private key in grant!).
    let vm_seed = [77u8; 32];
    let vm_sk = SigningKey::from_bytes(&vm_seed);
    let vm_pk = PublicKeyBytes(vm_sk.verifying_key().to_bytes());
    let vm_key_file = tmp.join("vm.key");
    std::fs::write(&vm_key_file, URL_SAFE_NO_PAD.encode(vm_seed)).unwrap();
    std::fs::set_permissions(&vm_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let parent_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&parent_session.device_seed_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let parent_sk = SigningKey::from_bytes(&parent_seed);
    let parent_chain = decode_lease_chain(
        &URL_SAFE_NO_PAD
            .decode(&parent_session.lease_chain_b64)
            .unwrap(),
    )
    .unwrap();
    let (p_exp, _, _, _) = parent_chain.effective_bounds().unwrap();
    let vm_jti = uuid::Uuid::now_v7();
    let mut only_openai = BTreeSet::new();
    only_openai.insert(RouteKey::parse("openai").unwrap());
    let vm_chain = parent_chain
        .attenuate(
            &parent_sk,
            CaveatSpec {
                jti: LeaseId(*vm_jti.as_bytes()),
                next_holder_pk: vm_pk,
                expires_at_ms: p_exp,
                budget_micros: Some(500_000),
                routes: RouteScope::Only(only_openai),
                read_only_only: false,
                extra_needs: BTreeSet::new(),
            },
        )
        .unwrap();

    let grant = PortableGrant {
        version: 1,
        jti: vm_jti.to_string(),
        root_lease_id: parent_session.root_lease_id.clone(),
        endpoint: endpoint.clone(),
        hub_pk_b64: parent_session.hub_pk_b64.clone(),
        subject: parent_session.subject.clone(),
        role: parent_session.role.clone(),
        lease_chain_b64: URL_SAFE_NO_PAD.encode(encode_lease_chain(&vm_chain)),
        holder_seed_b64: None, // zero private key in transit!
        expires_at_ms: i64::try_from(p_exp).unwrap(),
        routes: vec!["openai".to_owned()],
        ca_cert_pem: Some(String::from_utf8_lossy(&hub.cert_pem).into_owned()),
    };

    // 4. `0644` grant file MUST fail closed.
    let grant_file = tmp.join("grant.json");
    std::fs::write(&grant_file, serde_json::to_vec(&grant).unwrap()).unwrap();
    std::fs::set_permissions(&grant_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let perm_err = load_grant_from_file(&grant_file, false).unwrap_err();
    assert!(perm_err.contains("unsafe permissions"));

    // 5. `0600` grant file + `--holder-key-file` + `--shred-grant` works statelessly and leaks no secret.
    std::fs::set_permissions(&grant_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let vm_home = tmp.join("vm-home");
    let vm_paths = StatePaths::from_root(vm_home.clone(), None);
    let exit = execute_run(
        &vm_paths,
        RunOptions {
            grant_file: Some(grant_file.clone()),
            holder_key_file: Some(vm_key_file.clone()),
            shred_grant: true,
            allow_unpriced: true,
            command: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "test -n \"$OPENAI_BASE_URL\" && test \"$OPENAI_API_KEY\" = \"latch-lease-scoped\" && ! env | grep -Fq '{}' && out=$(curl -sS -w ' HTTP:%{{http_code}}' \"$OPENAI_BASE_URL/v1/models\") && echo \"$out\" | grep -q '\"ok\":true' || {{ echo \"CURL_OUT: $out\" >&2; exit 1; }}",
                    grant.lease_chain_b64
                ),
            ],
            ..RunOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(exit, std::process::ExitCode::SUCCESS);
    assert!(!grant_file.exists(), "--shred-grant must delete grant file");

    // 6. Revoke ONLY the VM's `jti`, RESTART the Hub, verify VM grant stays revoked while parent root works!
    hub.state.revoke_target(&vm_jti.to_string()).unwrap();
    let _ = hub.state.shutdown_tx.send(true);
    let _ = hub.handle.await;

    let hub2 = start_hub_server(
        hub_state.clone(),
        hub_toml.clone(),
        Some(format!("127.0.0.1:{hub_port}").parse().unwrap()),
        Some(&hub_key),
    )
    .await
    .unwrap();

    let mut c_vm = HubH2Client::connect(&endpoint, Some(&hub2.cert_pem))
        .await
        .unwrap();
    let vm_resp = c_vm
        .send_dpop_request(
            &vm_sk,
            &grant.lease_chain_b64,
            Method::GET,
            "/v1/up/openai/v1/models",
            None,
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        vm_resp.status(),
        StatusCode::UNAUTHORIZED,
        "revoked offline VM jti must stay revoked after Hub restart"
    );

    let mut c_parent = HubH2Client::connect(&endpoint, Some(&hub2.cert_pem))
        .await
        .unwrap();
    let parent_resp = c_parent
        .send_dpop_request(
            &parent_sk,
            &parent_session.lease_chain_b64,
            Method::GET,
            "/v1/up/openai/v1/models",
            None,
            HeaderMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        parent_resp.status(),
        StatusCode::OK,
        "parent root session must remain active after revoking child VM jti"
    );

    let _ = hub2.state.shutdown_tx.send(true);
    up_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn sqlite_forward_schema_guard_and_manifest_min_version_fail_closed() {
    let tmp = short_tmp_dir("schema");
    let db_path = tmp.join("state.db");

    // Seed normal DB, then simulate a newer future binary writing schema version 999.
    {
        let _store = Store::open(&db_path).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("INSERT INTO schema_meta (version) VALUES (999)", [])
            .unwrap();
    }
    let err = Store::open(&db_path).err().unwrap();
    assert!(
        matches!(
            err,
            StoreError::UnsupportedSchemaVersion { db_ver: 999, .. }
        ),
        "expected UnsupportedSchemaVersion, got: {err}"
    );

    // Manifest explicit min_version fails closed only when exceeding running binary.
    assert!(RepoManifest::parse_strict("min_version = \"0.1.0\"\nroutes = [\"openai\"]\n").is_ok());
    let ver_err = RepoManifest::parse_strict("min_version = \"99.0.0\"\n").unwrap_err();
    assert!(ver_err.to_string().contains("requires latch >= 99.0.0"));

    // UserConfig allows unknown future keys (forward-compat) while enforcing explicit min_version.
    let cfg_ok = tmp.join("ok.toml");
    std::fs::write(&cfg_ok, "future_feature_flag = true\n").unwrap();
    assert!(UserConfig::load(&cfg_ok).is_ok());

    let cfg_new = tmp.join("new.toml");
    std::fs::write(&cfg_new, "min_version = \"99.0.0\"\n").unwrap();
    assert!(UserConfig::load(&cfg_new).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn managed_upgrade_waits_for_daemon_and_preserves_a_wal_snapshot() {
    use latch::store::schema::SCHEMA_VERSION;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let tmp = short_tmp_dir("migrate");
    let path = tmp.join("state.db");
    let old = SCHEMA_VERSION - 1;
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE schema_meta(version INTEGER PRIMARY KEY) STRICT;",
    )
    .unwrap();
    conn.execute("INSERT INTO schema_meta VALUES (?)", [old])
        .unwrap();
    let marker = std::fs::File::create(tmp.join("daemon.lock")).unwrap();
    marker.set_len(1).unwrap();
    marker.try_lock().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_latch"))
            .env("LATCH_HOME", &tmp)
            .env("LATCH_MASTER_KEY_FILE", tmp.join("key"))
            .env("LATCH_HTTP_PORT", "0")
            .args(args)
            .output()
            .unwrap()
    };
    let doctor = run(&["doctor"]);
    assert!(!doctor.status.success());
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("Upgrade the installed daemon"));
    assert!(!conn.table_exists(None, "accounts").unwrap());
    marker.unlock().unwrap();
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::DaemonUpgradeRequired { .. })
    ));
    let start = run(&["up"]);
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    let reload = run(&["up", "--reload"]);
    let stop = run(&["up", "--stop"]);
    assert!(reload.status.success() && stop.status.success());
    let ver = |c: &rusqlite::Connection| {
        c.query_row("SELECT MAX(version) FROM schema_meta", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(ver(&conn), SCHEMA_VERSION);
    assert!(conn.table_exists(None, "accounts").unwrap());
    let backup = std::fs::read_dir(&tmp)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("state.db.before-")
        })
        .unwrap()
        .path();
    assert_eq!(
        std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved = rusqlite::Connection::open(backup).unwrap();
    assert_eq!(ver(&saved), old);
    assert!(!saved.table_exists(None, "accounts").unwrap());
    drop((saved, conn));
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn refuses_future_schema_before_applying_any_ddl() {
    let tmp = short_tmp_dir("future");
    let path = tmp.join("state.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE schema_meta(version INTEGER PRIMARY KEY); INSERT INTO schema_meta VALUES(999);").unwrap();
    assert!(matches!(
        Store::open(&path),
        Err(StoreError::UnsupportedSchemaVersion { .. })
    ));
    assert!(!conn.table_exists(None, "accounts").unwrap());
    assert_eq!(
        conn.pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0))
            .unwrap(),
        "delete"
    );
    drop(conn);
    std::fs::remove_dir_all(tmp).unwrap();
}
