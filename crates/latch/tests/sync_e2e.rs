//! End-to-end tests for Hub metadata pull, owner-only write-only custody push, remote web intake,
//! encrypted local backup/restore, and ephemeral SPAKE2+ laptop-to-laptop peer transfer.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::load_or_create_master_key;
use latch::custody::oauth::now_unix_ms;
use latch::hub::custody_sync::{
    CredentialKind, PushRouteSpec, pull_hub_metadata, push_routes_to_hub, push_single_route_to_hub,
};
use latch::hub::server::start_hub_server;
use latch::local_clone::{
    LocalExportOptions, create_local_backup, receive_peer_transfer, restore_local_backup,
    start_peer_transfer_server,
};
use latch::pipe::tunnel::{HubH2Client, load_sealed_hub_session, pair_with_hub};
use latch::store::custody_moves::Decision;
use latch::store::{Store, UpsertAccount};
use latch::web_intake::{WebIntakeOptions, WebIntakeOutcome, start_web_intake};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

fn short_tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lsync-{tag}-{}",
        &uuid::Uuid::now_v7().simple().to_string()[24..]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Spawns a tiny HTTP/1.1 mock upstream that echoes the incoming `Authorization` header in JSON.
async fn spawn_auth_echo_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let auth = req_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("authorization") {
                            Some(v.trim().to_owned())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();
                let body = serde_json::json!({ "ok": true, "auth": auth }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

fn seed_local_oauth_route(
    paths: &StatePaths,
    mk: &latch::custody::crypto::MasterKey,
    route_key: &str,
    url: &str,
    access_token: &str,
    refresh_token: &str,
) -> [u8; 16] {
    let mut cfg = UserConfig::load(&paths.config_file).unwrap_or_default();
    let rc = RouteConfig {
        kind: "oauth2".to_owned(),
        description: Some("Linear OAuth test".to_owned()),
        url: Some(url.to_owned()),
        command: None,
        args: Vec::new(),
        cwd: None,
        lifecycle: "on-demand".to_owned(),
        blocked_tools: Vec::new(),
        gate_tools: Vec::new(),
        ungated_operations: std::collections::BTreeMap::new(),
        ungated_listing: std::collections::BTreeSet::new(),
        ungated_limits: std::collections::BTreeMap::new(),
        allow_destructive: false,
        require_env: Vec::new(),
        oauth: None,
        actions: BTreeMap::new(),
        silence_secs: None,
        lease_channel: false,
        argument_rules: Vec::new(),
    };
    cfg.routes.insert(route_key.to_owned(), rc.clone());
    cfg.save(&paths.config_file).unwrap();

    let mut store = Store::open(&paths.db_file).unwrap();
    let now = now_unix_ms();
    let owner_id = store.ensure_local_owner(now).unwrap();
    let acct = store
        .upsert_account(&UpsertAccount {
            owner_id,
            route_key,
            kind: "oauth2",
            destination_origin: &rc.destination_origin(),
            issuer: Some("https://linear.app"),
            token_origin: Some("https://api.linear.app/oauth/token"),
            config_json: "{}",
            now_ms: now,
        })
        .unwrap();
    let token_set = OAuthTokenSet {
        access_token: access_token.to_owned(),
        refresh_token: Some(refresh_token.to_owned()),
        token_type: "Bearer".to_owned(),
        expires_at_ms: Some(now + 3_600_000),
        scope: Some("read write".to_owned()),
        client_id: "cid-1".to_owned(),
        client_secret: None,
        token_endpoint: "https://api.linear.app/oauth/token".to_owned(),
        token_endpoint_auth_method: "none".to_owned(),
        issuer: "https://linear.app".to_owned(),
    };
    let json = serde_json::to_vec(&token_set).unwrap();
    let ct = mk.seal(&acct.id, &json).unwrap();
    store
        .put_or_cas_secret(acct.id, None, &ct, now)
        .unwrap()
        .stored()
        .unwrap();
    acct.id
}

#[tokio::test]
async fn hub_push_dry_run_owner_only_oauth_handoff_remote_intake_and_pull_never_leaks_secrets_e2e()
{
    let tmp = short_tmp_dir("hubsync");
    let up_port = spawn_auth_echo_upstream().await;
    let up_url = format!("http://127.0.0.1:{up_port}");

    // 1. Start Hub with alice (owner), bob (member), zero initial routes, and 1 custom preset.
    let hub_state = tmp.join("hub-state");
    std::fs::create_dir_all(hub_state.join("presets")).unwrap();
    std::fs::write(
        hub_state.join("presets/custom.toml"),
        "[providers.custom_api]\nbase_url = \"https://api.custom.example\"\nauth_header = \"authorization\"\nauth_prefix = \"Bearer \"\n",
    )
    .unwrap();
    let hub_key = hub_state.join("master.key");
    let hub_toml = hub_state.join("hub.toml");
    std::fs::write(
        &hub_toml,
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
"#,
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

    // 2. Pair alice (owner) and bob (member).
    let (_, alice_code) = hub
        .state
        .pairings
        .lock()
        .unwrap()
        .create_slot(
            "alice".to_owned(),
            "owner".to_owned(),
            &hub.state.hub_pk(),
            now_unix_ms(),
            Some("111-222"),
        )
        .unwrap();
    let (_, bob_code) = hub
        .state
        .pairings
        .lock()
        .unwrap()
        .create_slot(
            "bob".to_owned(),
            "member".to_owned(),
            &hub.state.hub_pk(),
            now_unix_ms(),
            Some("333-444"),
        )
        .unwrap();

    let alice_home = tmp.join("alice");
    let alice_key_file = alice_home.join("master.key");
    let alice_paths = StatePaths::from_root(alice_home.clone(), Some(alice_key_file.clone()));
    pair_with_hub(
        &format!("{alice_code}@127.0.0.1:{hub_port}"),
        &alice_paths,
        Some("team"),
        Some(&hub.cert_pem),
    )
    .await
    .unwrap();
    let alice_mk = load_or_create_master_key(&alice_home, Some(&alice_key_file)).unwrap();

    let bob_home = tmp.join("bob");
    let bob_key_file = bob_home.join("master.key");
    let bob_paths = StatePaths::from_root(bob_home.clone(), Some(bob_key_file.clone()));
    let bob_sess = pair_with_hub(
        &format!("{bob_code}@127.0.0.1:{hub_port}"),
        &bob_paths,
        Some("team"),
        Some(&hub.cert_pem),
    )
    .await
    .unwrap();
    let bob_mk = load_or_create_master_key(&bob_home, Some(&bob_key_file)).unwrap();

    // 3. Seed local routes on alice's laptop (1 static api-key + 1 oauth2) and bob's laptop.
    add_api_key_route(
        &alice_paths,
        &alice_mk,
        &AddApiKeySpec {
            route_key: "openai".to_owned(),
            url: Some(up_url.clone()),
            preset: Some("openai".to_owned()),
            header_name: None,
            header_prefix: None,
        },
        Zeroizing::new("sk-live-secret-openai-999".to_owned()),
    )
    .unwrap();
    let alice_linear_id = seed_local_oauth_route(
        &alice_paths,
        &alice_mk,
        "linear",
        &up_url,
        "lin_access_token_777",
        "lin_refresh_888",
    );

    add_api_key_route(
        &bob_paths,
        &bob_mk,
        &AddApiKeySpec {
            route_key: "openai".to_owned(),
            url: Some(up_url.clone()),
            preset: Some("openai".to_owned()),
            header_name: None,
            header_prefix: None,
        },
        Zeroizing::new("sk-bob-unauthorized".to_owned()),
    )
    .unwrap();

    // 4. Non-owner (bob) MUST be rejected with 403 Forbidden on custody push.
    let bob_err = push_routes_to_hub(&bob_paths, &bob_mk, "team", &[], false, false)
        .await
        .unwrap_err();
    assert!(
        bob_err.contains("403"),
        "member push must be 403 Forbidden, got: {bob_err}"
    );

    // 5. Owner dry-run preview does NOT mutate Hub and does NOT scrub local OAuth token.
    let dry = push_routes_to_hub(&alice_paths, &alice_mk, "team", &[], true, false)
        .await
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.response.created, 2);
    assert!(hub.state.current_config().routes.is_empty());
    let alice_store = Store::open(&alice_paths.db_file).unwrap();
    assert!(
        alice_store.get_secret(alice_linear_id).unwrap().is_some(),
        "dry-run must NOT delete local OAuth secret"
    );

    // A laptop from before transfer IDs is told to update, and the Hub stores nothing. It keeps
    // its login, as it does after any error.
    let sess = latch::pipe::tunnel::load_sealed_hub_session(&alice_home, &alice_mk, "team")
        .unwrap()
        .unwrap();
    let seed: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&sess.device_seed_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let old_push = serde_json::json!({ "routes": [
        { "key": "openai", "url": up_url, "credential_kind": "api-key", "secret_value": "sk" },
        { "key": "linear", "url": up_url, "credential_kind": "oauth2", "secret_value": "{}" },
    ]});
    let refused =
        latch::pipe::tunnel::HubH2Client::connect(&sess.endpoint, Some(hub.cert_pem.as_ref()))
            .await
            .unwrap()
            .send_dpop_request(
                &ed25519_dalek::SigningKey::from_bytes(&seed),
                &sess.lease_chain_b64,
                http::Method::POST,
                "/v1/custody/push",
                Some(old_push.to_string().into()),
                http::HeaderMap::new(),
            )
            .await
            .unwrap();
    assert_eq!(refused.status(), StatusCode::UPGRADE_REQUIRED);
    assert!(hub.state.current_config().routes.is_empty());
    let hub_store = Store::open(&hub.state.db_path).unwrap();
    let hub_accounts = hub_store.list_accounts(hub.state.hub_owner_id).unwrap();
    assert!(hub_accounts.is_empty());

    // 6. Real push: Hub seals both routes, hands off linear OAuth (scrubbed locally), keeps openai local.
    let pushed = push_routes_to_hub(&alice_paths, &alice_mk, "team", &[], false, false)
        .await
        .unwrap();
    assert_eq!(pushed.response.created, 2);
    assert_eq!(pushed.oauth_handed_off, vec!["linear".to_owned()]);
    assert!(
        alice_store.get_secret(alice_linear_id).unwrap().is_none(),
        "OAuth custody handoff must scrub local refresh token after Hub confirms"
    );

    // 7. Remote web intake (`latch add --web --hub team`) seals `stripe` straight on Hub with zero local copy.
    let intake = start_web_intake(
        alice_paths.clone(),
        alice_mk.clone(),
        WebIntakeOptions {
            routes: vec!["stripe".to_owned()],
            custody_label: "Hub 'team'".to_owned(),
            ttl_secs: 60,
            url_override: Some(up_url.clone()),
            preset_override: Some("stripe".to_owned()),
            header_name: None,
            header_prefix: None,
            target_hub: Some("team".to_owned()),
        },
    )
    .await
    .unwrap();
    let http_client = reqwest::Client::new();
    let origin = format!("http://127.0.0.1:{}", intake.addr.port());
    let resp = http_client
        .post(&intake.submit_url)
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "items": [{ "route": "stripe", "secret": "sk_live_remote_intake_555" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        intake.wait().await,
        WebIntakeOutcome::Sealed {
            routes: vec!["stripe".to_owned()]
        }
    );
    let alice_cfg = UserConfig::load(&alice_paths.config_file).unwrap();
    assert!(
        !alice_cfg.routes.contains_key("stripe"),
        "remote intake must NOT save raw secret/route locally"
    );

    // 8. Bob pulls non-secret metadata from Hub — sees all 3 routes + custom preset, ZERO secrets leaked!
    let pulled = pull_hub_metadata(&bob_paths, &bob_mk, "team")
        .await
        .unwrap();
    assert_eq!(pulled.routes.len(), 3);
    assert_eq!(pulled.presets_synced, 1);
    assert!(bob_paths.root.join("presets/custom.toml").is_file());
    let pulled_json = serde_json::to_string(&pulled).unwrap();
    for forbidden in [
        "sk-live-secret-openai-999",
        "lin_access_token_777",
        "lin_refresh_888",
        "sk_live_remote_intake_555",
    ] {
        assert!(
            !pulled_json.contains(forbidden),
            "hub pull MUST NEVER leak secret '{forbidden}'"
        );
    }
    let updated_bob = load_sealed_hub_session(&bob_paths.root, &bob_mk, "team")
        .unwrap()
        .unwrap();
    assert_eq!(updated_bob.routes.len(), 3);

    // 9. Verify all 3 pushed routes proxy LIVE through the Hub with the exact sealed upstream credentials!
    let bob_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&bob_sess.device_seed_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let bob_sk = SigningKey::from_bytes(&bob_seed);
    let endpoint = format!("https://127.0.0.1:{hub_port}");
    for (route, expected_auth) in [
        ("openai", "Bearer sk-live-secret-openai-999"),
        ("linear", "Bearer lin_access_token_777"),
        ("stripe", "Bearer sk_live_remote_intake_555"),
    ] {
        let mut h2 = HubH2Client::connect(&endpoint, Some(&hub.cert_pem))
            .await
            .unwrap();
        let r = h2
            .send_dpop_request(
                &bob_sk,
                &bob_sess.lease_chain_b64,
                Method::GET,
                &format!("/v1/up/{route}/v1/test"),
                None,
                HeaderMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "route '{route}' failed on Hub");
        let body: Bytes = r.into_body().collect().await.unwrap().to_bytes();
        let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            val["auth"], expected_auth,
            "wrong upstream auth for {route}"
        );
    }

    let _ = hub.state.shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A Hub with no routes, and the laptop of its owner paired with it as `team`.
struct Paired {
    tmp: PathBuf,
    hub_toml: PathBuf,
    hub: latch::hub::server::RunningHub,
    paths: StatePaths,
    mk: latch::custody::crypto::MasterKey,
}

impl Paired {
    async fn new(tag: &str) -> Self {
        let tmp = short_tmp_dir(tag);
        let hub_state = tmp.join("hub-state");
        std::fs::create_dir_all(&hub_state).unwrap();
        let hub_toml = tmp.join("hub.toml");
        std::fs::write(
            &hub_toml,
            "[hub]\nbind = \"127.0.0.1:0\"\n[[members]]\nsubject = \"alice\"\nrole = \"owner\"\nroutes = [\"*\"]\n",
        )
        .unwrap();
        let hub = start_hub_server(
            hub_state.clone(),
            hub_toml.clone(),
            Some("127.0.0.1:0".parse().unwrap()),
            Some(&hub_state.join("master.key")),
        )
        .await
        .unwrap();
        let (_, code) = hub
            .state
            .pairings
            .lock()
            .unwrap()
            .create_slot(
                "alice".to_owned(),
                "owner".to_owned(),
                &hub.state.hub_pk(),
                now_unix_ms(),
                Some("111-222"),
            )
            .unwrap();
        let home = tmp.join("alice");
        let key_file = home.join("master.key");
        let paths = StatePaths::from_root(home.clone(), Some(key_file.clone()));
        pair_with_hub(
            &format!("{code}@127.0.0.1:{}", hub.addr.port()),
            &paths,
            Some("team"),
            Some(&hub.cert_pem),
        )
        .await
        .unwrap();
        let mk = load_or_create_master_key(&home, Some(&key_file)).unwrap();
        Self {
            tmp,
            hub_toml,
            hub,
            paths,
            mk,
        }
    }

    /// The Hub's account for a route, and its secret in the clear.
    fn on_hub(&self, route: &str) -> Option<(latch::store::AccountRow, String)> {
        let state = &self.hub.state;
        let store = Store::open(&state.db_path).unwrap();
        let account = store.get_account(state.hub_owner_id, route).unwrap()?;
        let sealed = store.get_secret(account.id).unwrap()?.ciphertext;
        let plain = state.master_key.unseal(&account.id, &sealed).unwrap();
        Some((account, String::from_utf8(plain.to_vec()).unwrap()))
    }
}

/// A Hub that can't replace `hub.toml`, as when it is mounted into a container as a single file,
/// stores nothing of a push that adds a route, and the laptop's login stays in use.
#[tokio::test]
async fn a_hub_that_cannot_save_the_route_takes_no_login() {
    let team = Paired::new("roconf").await;
    let Paired {
        tmp,
        hub_toml,
        paths,
        mk,
        ..
    } = &team;
    let url = "https://mcp.example";
    let account = seed_local_oauth_route(paths, mk, "linear", url, "at-1", "rt-1");
    let push = || push_routes_to_hub(paths, mk, "team", &[], false, false);
    let laptop = Store::open(&paths.db_file).unwrap();
    // Nothing can be renamed over a directory, whoever runs this.
    let aside = tmp.join("aside.toml");
    std::fs::rename(hub_toml, &aside).unwrap();
    std::fs::create_dir(hub_toml).unwrap();
    let err = push().await.unwrap_err();
    assert!(err.contains("it stored nothing"), "{err}");
    assert!(err.contains("It works here as before"), "{err}");
    assert!(laptop.get_secret(account).unwrap().is_some(), "{err}");
    assert!(
        team.on_hub("linear").is_none(),
        "the hub kept a login with no route"
    );
    assert!(team.hub.state.current_config().routes.is_empty());
    let left = std::fs::read_dir(tmp).unwrap().flatten();
    let left = left.filter(|e| e.file_name().to_string_lossy().contains(".tmp"));
    assert_eq!(left.count(), 0, "a temporary file was left behind");

    // The same push works once the Hub can save the route.
    std::fs::remove_dir(hub_toml).unwrap();
    std::fs::rename(&aside, hub_toml).unwrap();
    assert_eq!(push().await.unwrap().oauth_handed_off, ["linear"]);
    assert!(laptop.get_secret(account).unwrap().is_none());
    assert!(team.on_hub("linear").unwrap().1.contains("rt-1"));
    assert!(std::fs::read_to_string(hub_toml).unwrap().contains(url));

    // A login for a route hub.toml already has leaves the file alone.
    seed_local_oauth_route(&paths, &mk, "linear", url, "at-2", "rt-2");
    std::fs::rename(hub_toml, &aside).unwrap();
    std::fs::create_dir(hub_toml).unwrap();
    assert_eq!(push().await.unwrap().oauth_handed_off, ["linear"]);
    assert!(team.on_hub("linear").unwrap().1.contains("rt-2"));
    let _ = std::fs::remove_dir_all(tmp);
}

/// A transfer the Hub has already decided changes nothing when it comes again: by then the route
/// may have another credential.
#[tokio::test]
async fn a_repeated_transfer_leaves_a_newer_credential_alone() {
    let team = Paired::new("again").await;
    let url = "https://mcp.example";
    let push = |kind, secret: &str, transfer_id| {
        let spec = PushRouteSpec {
            key: "linear".to_owned(),
            kind: "http".to_owned(),
            url: url.to_owned(),
            auth_header: None,
            auth_prefix: None,
            budget_micros: None,
            allow_unpriced: false,
            allow_loopback: false,
            blocked_tools: Vec::new(),
            credential_kind: kind,
            secret_value: Some(secret.to_owned()),
            issuer: None,
            token_origin: None,
            config_json: "{}".to_owned(),
            transfer_id,
        };
        push_single_route_to_hub(&team.paths, &team.mk, "team", spec)
    };
    let id = Some(uuid::Uuid::now_v7());
    push(CredentialKind::Oauth2, "login", id).await.unwrap();
    assert_eq!(team.on_hub("linear").unwrap().0.kind, "oauth2");
    push(CredentialKind::ApiKey, "key", None).await.unwrap();

    let again = push(CredentialKind::Oauth2, "login", id).await.unwrap();
    assert_eq!(again.results[0].decided, Some(Decision::Took));
    let (account, secret) = team.on_hub("linear").unwrap();
    assert_eq!((account.kind.as_str(), secret.as_str()), ("api-key", "key"));
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A push fences only what it sends, and gives every login back when the Hub refuses the push,
/// also when there are more than one request may name.
#[tokio::test]
async fn a_refused_push_gives_every_login_back() {
    let team = Paired::new("many").await;
    let Paired { paths, mk, .. } = &team;
    let url = "https://mcp.example";
    let mut accounts = Vec::new();
    for n in 0..65 {
        let route = format!("r{n}");
        accounts.push(seed_local_oauth_route(paths, mk, &route, url, "at", "rt"));
    }
    let stored = || {
        let store = Store::open(&paths.db_file).unwrap();
        let stored = |id: &&[u8; 16]| store.get_secret(**id).unwrap().is_some();
        accounts.iter().filter(stored).count()
    };
    let push = || push_routes_to_hub(paths, mk, "team", &[], false, false);
    let err = push().await.unwrap_err();
    assert!(err.contains("maximum 64 routes"), "{err}");
    assert_eq!(stored(), 65, "{err}");

    // The route of the last account now runs a command, which is not pushed.
    let mut cfg = UserConfig::load(&paths.config_file).unwrap();
    let route = cfg.routes.get_mut("r64").unwrap();
    (route.kind, route.url, route.command) = ("mcp".to_owned(), None, Some("true".to_owned()));
    cfg.save(&paths.config_file).unwrap();
    let report = push().await.unwrap();
    assert_eq!(report.oauth_handed_off.len(), 64);
    assert!(report.oauth_not_moved.is_empty(), "{report:?}");
    assert_eq!(stored(), 1);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

#[tokio::test]
async fn local_backup_restore_and_spake2_peer_transfer_oauth_guard_e2e() {
    let tmp = short_tmp_dir("locclone");

    // 1. Seed Machine A with static api-key + oauth2 + custom preset.
    let home_a = tmp.join("laptop-a");
    let key_a_file = home_a.join("master.key");
    let paths_a = StatePaths::from_root(home_a.clone(), Some(key_a_file.clone()));
    paths_a.ensure_dirs().unwrap();
    let mk_a = load_or_create_master_key(&home_a, Some(&key_a_file)).unwrap();
    std::fs::create_dir_all(home_a.join("presets")).unwrap();
    std::fs::write(
        home_a.join("presets/team.toml"),
        "[providers.team_llm]\nbase_url = \"https://llm.team.example\"\nauth_header = \"authorization\"\nauth_prefix = \"Bearer \"\n",
    )
    .unwrap();

    add_api_key_route(
        &paths_a,
        &mk_a,
        &AddApiKeySpec {
            route_key: "openai".to_owned(),
            url: None,
            preset: Some("openai".to_owned()),
            header_name: None,
            header_prefix: None,
        },
        Zeroizing::new("sk-laptop-a-static-123".to_owned()),
    )
    .unwrap();
    let linear_a_id = seed_local_oauth_route(
        &paths_a,
        &mk_a,
        "linear",
        "https://mcp.linear.app/mcp",
        "oa_tok_a",
        "oa_ref_a",
    );

    // 2. Channel A: Encrypted local backup rejects weak passphrase; succeeds with strong passphrase.
    let archive = tmp.join("laptop-a.latch");
    assert!(
        create_local_backup(
            &paths_a,
            &mk_a,
            "too-short",
            &archive,
            &LocalExportOptions::default()
        )
        .await
        .is_err()
    );
    let exp = create_local_backup(
        &paths_a,
        &mk_a,
        "correct-horse-battery-staple",
        &archive,
        &LocalExportOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(exp.static_keys_exported, 1);
    assert!(exp.oauth_moved.is_empty());
    assert_eq!(exp.oauth_skipped, vec!["linear".to_owned()]);
    assert_eq!(exp.presets_exported, 1);

    // Machine B restores with a brand-new MasterKey; wrong passphrase fails closed.
    let home_b = tmp.join("laptop-b");
    let key_b_file = home_b.join("master.key");
    let paths_b = StatePaths::from_root(home_b.clone(), Some(key_b_file.clone()));
    let mk_b = load_or_create_master_key(&home_b, Some(&key_b_file)).unwrap();

    assert!(
        restore_local_backup(&archive, "wrong-passphrase-12345", &paths_b, &mk_b, false).is_err()
    );
    let rest_b = restore_local_backup(
        &archive,
        "correct-horse-battery-staple",
        &paths_b,
        &mk_b,
        false,
    )
    .unwrap();
    assert_eq!(rest_b.static_keys_sealed, 1);
    assert!(rest_b.oauth_restored.is_empty());
    assert_eq!(rest_b.oauth_reauth_needed, vec!["linear".to_owned()]);
    assert_eq!(rest_b.presets_restored, 1);
    assert!(home_b.join("presets/team.toml").is_file());

    // Verify openai is re-sealed under Machine B's own master key, and linear has NO OAuth secret on B.
    let store_b = Store::open(&paths_b.db_file).unwrap();
    let owner_b = store_b.ensure_local_owner(now_unix_ms()).unwrap();
    let openai_b = store_b.get_account(owner_b, "openai").unwrap().unwrap();
    let openai_b_sec = store_b.get_secret(openai_b.id).unwrap().unwrap();
    let plain_b = mk_b.unseal(&openai_b.id, &openai_b_sec.ciphertext).unwrap();
    assert!(String::from_utf8_lossy(plain_b.as_slice()).contains("sk-laptop-a-static-123"));
    assert!(store_b.get_account(owner_b, "linear").unwrap().is_none());

    // 3. Channel B: Ephemeral SPAKE2+ peer transfer with `--move-oauth` (old Mac -> new Mac C).
    let handle = start_peer_transfer_server(
        paths_a.clone(),
        mk_a.clone(),
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(30),
        LocalExportOptions {
            route_filter: Vec::new(),
            move_oauth: true,
        },
        Some("482-910"),
    )
    .await
    .unwrap();
    let port = handle.addr.port();

    let home_c = tmp.join("laptop-c");
    let key_c_file = home_c.join("master.key");
    let paths_c = StatePaths::from_root(home_c.clone(), Some(key_c_file.clone()));
    let mk_c = load_or_create_master_key(&home_c, Some(&key_c_file)).unwrap();

    // Wrong 6-digit code MUST fail closed without consuming/scrubbing Machine A's OAuth secret!
    let wrong_err =
        receive_peer_transfer(&format!("111-111@127.0.0.1:{port}"), &paths_c, &mk_c, false)
            .await
            .unwrap_err();
    assert!(wrong_err.contains("SPAKE2+"), "unexpected err: {wrong_err}");
    let store_a = Store::open(&paths_a.db_file).unwrap();
    assert!(
        store_a.get_secret(linear_a_id).unwrap().is_some(),
        "failed attempt must NOT scrub source OAuth token"
    );

    // Correct 6-digit code transfers static keys + moves linear OAuth + scrubs Machine A after ACK!
    let recv_c =
        receive_peer_transfer(&format!("482-910@127.0.0.1:{port}"), &paths_c, &mk_c, false)
            .await
            .unwrap();
    assert_eq!(recv_c.static_keys_sealed, 1);
    assert_eq!(recv_c.oauth_restored, vec!["linear".to_owned()]);
    assert!(recv_c.oauth_reauth_needed.is_empty());

    let send_rep = handle.result_rx.await.unwrap().unwrap();
    assert_eq!(send_rep.oauth_moved, vec!["linear".to_owned()]);

    // Source Machine A's OAuth secret MUST now be scrubbed (strict N = 1 OAuth custody!).
    assert!(
        store_a.get_secret(linear_a_id).unwrap().is_none(),
        "source OAuth secret must be scrubbed after authenticated --move-oauth ACK"
    );

    // Target Machine C holds and can unseal the moved OAuth token under its own fresh master key!
    let store_c = Store::open(&paths_c.db_file).unwrap();
    let owner_c = store_c.ensure_local_owner(now_unix_ms()).unwrap();
    let linear_c = store_c.get_account(owner_c, "linear").unwrap().unwrap();
    let linear_c_sec = store_c.get_secret(linear_c.id).unwrap().unwrap();
    let plain_c = mk_c.unseal(&linear_c.id, &linear_c_sec.ciphertext).unwrap();
    assert!(String::from_utf8_lossy(plain_c.as_slice()).contains("oa_tok_a"));

    let _ = std::fs::remove_dir_all(&tmp);
}
