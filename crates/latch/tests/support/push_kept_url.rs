//! A credential the Hub goes on with never follows a URL that a push brings. For `push_e2e.rs`.

use latch::config::UserConfig;
use latch::custody::oauth::now_unix_ms;
use latch::hub::state::HubCtlRequest;
use latch::store::m4::{NewPrincipal, PrincipalKind, PrincipalRole};
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};

use super::{Paired, URL, log_in, push_routes_to_hub, send};

const OTHER: &str = "https://other.example";

/// Writes `route` and what comes after it to `hub.toml`, as its operator would.
async fn operator(team: &Paired, route: &str, after: &str) {
    let toml = std::fs::read_to_string(&team.hub_toml).unwrap();
    let route = format!("\n[[routes]]\nkey = \"exa\"\nurl = \"{URL}/\"\n{route}\n{after}\n");
    std::fs::write(&team.hub_toml, toml + &route).unwrap();
    let answer = latch::hub::server::send_hub_ctl(&team.hub.ctl_sock, &HubCtlRequest::Reload).await;
    let answer = format!("{answer:?}");
    assert!(
        team.hub.state.current_config().route("exa").is_some(),
        "{answer}"
    );
}

fn url(team: &Paired) -> Option<String> {
    let cfg = team.hub.state.current_config();
    cfg.route("exa").map(|route| route.url.clone())
}

/// A push of `exa` as any laptop sends it, with a new route beside it.
fn exa(url: &str, more: &Value) -> Value {
    let mut exa = json!({"key": "exa", "url": url});
    exa.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    json!({"routes": [{"key": "new", "url": URL}, exa]})
}

/// Refused whole, also in a dry run, with what to do in the answer.
async fn refused(team: &Paired, more: &Value, advice: &str) {
    let (toml, held) = (std::fs::read(&team.hub_toml).unwrap(), team.on_hub("exa"));
    for dry_run in [true, false] {
        let mut push = exa(OTHER, more);
        push["dry_run"] = dry_run.into();
        let reply = send(team, &push).await.to_string();
        assert!(
            reply.contains("credential for 'exa'") && reply.contains(advice),
            "{more}: {reply}"
        );
    }
    assert_eq!(std::fs::read(&team.hub_toml).unwrap(), toml);
    assert_eq!(team.on_hub("exa"), held);
}

fn key() -> Value {
    json!({"credential_kind": "api-key", "secret_value": "another"})
}

/// The Hub's own key or login. Only a new one may take the route elsewhere.
async fn sealed_stays(tag: &str, credential: Value) {
    let team = Paired::new(tag).await;
    send(&team, &exa(URL, &credential)).await;
    let held = team.on_hub("exa").unwrap();
    refused(&team, &json!({}), "latch add exa --hub").await;
    // A kind with no secret is no new credential.
    let empty = json!({"credential_kind": "api-key", "secret_value": "",
        "transfer_id": uuid::Uuid::now_v7()});
    let reply = send(&team, &exa(OTHER, &empty)).await.to_string();
    assert!(reply.contains("credential for 'exa'"), "{reply}");

    // The same URL in another form.
    let reply = send(&team, &exa("https://MCP.example:443/", &json!({}))).await;
    assert_eq!(reply["results"][1]["key"], "exa", "{reply}");
    assert_eq!(team.on_hub("exa").unwrap(), held);

    let reply = send(&team, &exa(OTHER, &key())).await;
    assert_eq!(reply["results"][1]["secret_sealed"], true, "{reply}");
    assert_eq!(url(&team).unwrap(), OTHER);
    assert_eq!(team.on_hub("exa").unwrap().1, "another");
    let _ = std::fs::remove_dir_all(&team.tmp);
}

#[tokio::test]
async fn a_key_stays_with_its_url() {
    let key = json!({"credential_kind": "api-key", "secret_value": "sk"});
    sealed_stays("urlkey", key).await;
}

#[tokio::test]
async fn a_login_stays_with_its_url() {
    let login = json!({"credential_kind": "oauth2", "secret_value": "login",
        "transfer_id": uuid::Uuid::now_v7()});
    sealed_stays("urllogin", login).await;
}

/// A push can't replace what `hub.toml` names: it goes on for whoever has no key of their own.
async fn configured_stays(tag: &str, route: &str, after: &str) {
    let team = Paired::new(tag).await;
    operator(&team, route, after).await;
    for more in [json!({}), key()] {
        refused(&team, &more, "change it in hub.toml on the hub").await;
    }
    let reply = send(&team, &exa(URL, &json!({}))).await;
    assert_eq!(reply["results"][1]["key"], "exa", "{reply}");
    let _ = std::fs::remove_dir_all(&team.tmp);
}

#[tokio::test]
async fn a_key_from_the_environment_stays_with_its_url() {
    configured_stays("urlenv", "secret_env = \"EXA_API_KEY\"", "").await;
}

#[tokio::test]
async fn a_github_app_stays_with_its_url() {
    let app =
        "github_app = { app_id = \"1\", installation_id = \"2\", private_key_pem_env = \"PEM\" }";
    configured_stays("urlapp", app, "").await;
}

#[tokio::test]
async fn a_key_from_a_vault_stays_with_its_url() {
    let vault = "[external_custody]\nprovider = \"sops\"\n[external_custody.items]\nexa = \"k\"";
    configured_stays("urlvault", "", vault).await;
}

/// The exchange has its own check of where its token goes, by the host alone.
#[tokio::test]
async fn an_oidc_exchange_stays_with_its_url() {
    let team = Paired::new("urloidc").await;
    let at = |path: &str| format!("https://storage.googleapis.com/{path}");
    let oidc = "oidc_exchange = { provider = \"gcp\", audience = \"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q\", subject_token_env = \"T\" }";
    let toml = std::fs::read_to_string(&team.hub_toml).unwrap();
    let route = format!(
        "\n[[routes]]\nkey = \"exa\"\nurl = \"{}\"\n{oidc}\n",
        at("a")
    );
    std::fs::write(&team.hub_toml, toml + &route).unwrap();
    let reload = latch::hub::server::send_hub_ctl(&team.hub.ctl_sock, &HubCtlRequest::Reload);
    let answer = format!("{:?}", reload.await);
    assert_eq!(url(&team), Some(at("a")), "{answer}");
    for more in [json!({}), key()] {
        let reply = send(&team, &exa(&at("b"), &more)).await.to_string();
        assert!(reply.contains("credential for 'exa'"), "{reply}");
    }
    assert_eq!(url(&team), Some(at("a")));
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// A member's own key is not the pushing owner's to send elsewhere, or to replace.
#[tokio::test]
async fn another_members_key_stays_with_its_url() {
    let team = Paired::new("urlmember").await;
    operator(&team, "", "").await;
    let state = &team.hub.state;
    let store = &mut Store::open(&state.db_path).unwrap();
    let id = store
        .insert_principal(&NewPrincipal {
            kind: PrincipalKind::Human,
            role: PrincipalRole::Member,
            subject: "bob",
            owner_id: None,
            invited_by: None,
            key_alg: None,
            public_key: None,
            now_ms: now_unix_ms(),
        })
        .unwrap();
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id: id,
            route_key: "exa",
            kind: "api-key",
            destination_origin: URL,
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        })
        .unwrap();
    let sealed = state.master_key.seal(&account.id, b"bobs").unwrap();
    let stored = store.put_or_cas_secret(account.id, None, &sealed, 1);
    stored.unwrap().stored().unwrap();
    for more in [json!({}), key()] {
        refused(&team, &more, "change it in hub.toml on the hub").await;
    }
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// Its operator took the route out of `hub.toml`, and the key is still stored.
#[tokio::test]
async fn a_key_does_not_follow_a_route_that_is_added_again() {
    let team = Paired::new("urlgone").await;
    let before = std::fs::read(&team.hub_toml).unwrap();
    let key = json!({"credential_kind": "api-key", "secret_value": "sk"});
    send(&team, &exa(URL, &key)).await;
    std::fs::write(&team.hub_toml, before).unwrap();
    let reload = latch::hub::server::send_hub_ctl(&team.hub.ctl_sock, &HubCtlRequest::Reload);
    reload.await.unwrap();
    refused(&team, &json!({}), "latch add exa --hub").await;
    assert_eq!(url(&team), None);
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// An upstream may log or send back a header that is not meant for keys.
#[tokio::test]
async fn a_credential_that_stays_keeps_its_header() {
    let team = Paired::new("urlheader").await;
    operator(
        &team,
        "secret_env = \"EXA_API_KEY\"\nauth_header = \"x-api-key\"",
        "",
    )
    .await;
    let header = || {
        let cfg = team.hub.state.current_config();
        let route = cfg.route("exa").unwrap();
        (route.auth_header.clone(), route.auth_prefix.clone())
    };
    let before = header();
    for mut more in [json!({}), key()] {
        more["auth_header"] = json!("x-request-id");
        more["auth_prefix"] = json!("id=");
        let reply = send(&team, &exa(URL, &more)).await;
        assert_eq!(reply["results"][1]["key"], "exa", "{reply}");
        assert_eq!(header(), before);
    }
    let _ = std::fs::remove_dir_all(&team.tmp);
}

/// The Hub is asked before the login is held here, and before anyone signs in.
#[tokio::test]
async fn a_changed_url_is_refused_before_a_login_moves() {
    let team = Paired::new("urlfence").await;
    operator(&team, "secret_env = \"EXA_API_KEY\"", "").await;
    log_in(&team.paths, &team.mk, "exa", "login");
    let mut cfg = UserConfig::load(&team.paths.config_file).unwrap();
    cfg.routes.get_mut("exa").unwrap().url = Some(OTHER.to_owned());
    cfg.save(&team.paths.config_file).unwrap();
    let db = rusqlite::Connection::open(&team.paths.db_file).unwrap();
    db.execute_batch(latch::store::queries_custody::MOVES_DDL)
        .unwrap();
    db.execute_batch(
        "CREATE TABLE fenced (n); CREATE TRIGGER note AFTER INSERT ON custody_fences
         BEGIN INSERT INTO fenced VALUES (1); END;",
    )
    .unwrap();
    let push = push_routes_to_hub(&team.paths, &team.mk, "team", &[], false, false, false);
    let why = push.await.unwrap_err();
    assert!(why.contains("credential for 'exa'"), "{why}");
    let marks = db.query_row("SELECT count(*) FROM fenced", [], |r| r.get::<_, i64>(0));
    assert_eq!(marks.unwrap(), 0);

    let login = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args([
            "login",
            "exa",
            "--hub",
            "team",
            "--url",
            "http://127.0.0.1:9",
        ])
        .env("LATCH_HOME", &team.paths.root)
        .env("LATCH_MASTER_KEY_FILE", team.paths.root.join("master.key"))
        .output()
        .await
        .unwrap();
    let why = String::from_utf8(login.stderr).unwrap();
    assert!(
        !login.status.success() && why.contains("credential for 'exa'"),
        "{why}"
    );
    assert_eq!(team.on_hub("exa"), None);
    let _ = std::fs::remove_dir_all(&team.tmp);
}
