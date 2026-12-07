//! End-to-end tests for protocol negotiation, version-skew tolerance, 426 Upgrade Required,
//! SQLite forward-schema guards, manifest `min_version`, and `latch doctor --hubs` / `up --restart`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use latch::compat::{HEADER_PROTOCOL, HEADER_VERSION, HUB_PROTOCOL_VERSION, probe_hub_health};
use latch::config::UserConfig;
use latch::hub::server::start_hub_server;
use latch::pipe::tunnel::HubH2Client;
use latch::store::{Store, StoreError};
use latch::trust::RepoManifest;

fn short_tmp_dir(tag: &str) -> PathBuf {
    let dir = PathBuf::from(format!(
        "/tmp/la-{tag}-{}",
        &uuid::Uuid::now_v7().simple().to_string()[..12]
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
