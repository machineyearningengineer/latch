#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use super::*;
use crate::custody::crypto::MasterKey;
use crate::oidc::mock_sts::MockSts;
use crate::oidc::{Issuer, IssuerKey, KeyBackend};
use crate::store::UpsertAccount;

const GCP_PROVIDER: &str =
    "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/latch";

/// A Hub whose `cloud` route exchanges latch's own token at `sts`.
fn hub(dir: &std::path::Path, route: &str) -> Arc<HubState> {
    let master = MasterKey::generate().unwrap();
    let key_file = dir.join("master.key");
    std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
    let state = dir.join("state");
    let now = now_unix_ms() as u64 / 1_000;
    let key = IssuerKey::create(KeyBackend::Software, &master).unwrap();
    let mut issuer = Issuer::new("https://issuer.example.com/latch", "hub-1", key, now).unwrap();
    issuer.publish(&dir.join("site"), now).unwrap();
    let jwks = issuer.jwks(now).unwrap();
    issuer.activate(&master, &jwks, now).unwrap();
    Issuer::lock(&state).unwrap().save(&issuer).unwrap();
    let config = dir.join("hub.toml");
    std::fs::write(&config, format!("[hub]\nbind = \"127.0.0.1:0\"\n\n{route}")).unwrap();
    HubState::init(state, config, Some(&key_file)).unwrap()
}

/// The older form takes the token from `CARGO_PKG_NAME`, which cargo sets
/// for every test run.
const OLD_FORM: &str = "subject_token_env = \"CARGO_PKG_NAME\"";

fn gcp_route(sts: &MockSts) -> String {
    gcp_route_with(sts, "grant = \"bq\"")
}

fn gcp_route_with(sts: &MockSts, subject: &str) -> String {
    format!(
        "[[routes]]\nkey = \"cloud\"\nurl = \"https://storage.googleapis.com\"\nallow_loopback = true\n\
         [routes.oidc_exchange]\nprovider = \"gcp\"\naudience = \"{GCP_PROVIDER}\"\n{subject}\n\
         token_endpoint = \"{}\"\n",
        sts.url
    )
}

fn lease(n: u8) -> LeaseContext {
    LeaseContext {
        lease_id: [n; 16],
        root_id: [0xAA; 16],
        lineage: vec![[0xAA; 16], [n; 16]],
        expires_at_ms: now_unix_ms() as u64 + 3_600_000,
        scope: "*".to_owned(),
    }
}

async fn resolve(state: &HubState, l: &LeaseContext) -> Result<String, String> {
    let cfg = state.current_config();
    let route = cfg.route("cloud").unwrap();
    let (name, value) = state.resolve_upstream_auth(route, None, l).await?.unwrap();
    assert_eq!(name, http::header::AUTHORIZATION);
    assert!(value.is_sensitive());
    Ok(value.to_str().unwrap().to_owned())
}

#[tokio::test]
async fn a_gcp_grant_route_exchanges_per_lease_and_stops_on_revoke() {
    gcp_route_is_per_lease("grant = \"bq\"").await;
}

#[tokio::test]
async fn the_older_gcp_form_is_per_lease_and_stops_on_revoke() {
    gcp_route_is_per_lease(OLD_FORM).await;
}

async fn gcp_route_is_per_lease(subject: &str) {
    let dir = tempfile::tempdir().unwrap();
    let sts = MockSts::start("/v1/token", |_, n| {
        (
            200,
            format!(r#"{{"access_token":"ya29.fake{n}","expires_in":3599}}"#),
        )
    })
    .await;
    let state = hub(dir.path(), &gcp_route_with(&sts, subject));

    assert_eq!(
        resolve(&state, &lease(1)).await.unwrap(),
        "Bearer ya29.fake1"
    );
    assert_eq!(
        resolve(&state, &lease(1)).await.unwrap(),
        "Bearer ya29.fake1"
    );
    assert_eq!(
        resolve(&state, &lease(2)).await.unwrap(),
        "Bearer ya29.fake2"
    );
    assert_eq!(sts.calls(), 2);
    assert_eq!(sts.form(0)["audience"], GCP_PROVIDER);
    if subject == OLD_FORM {
        assert_eq!(sts.form(0)["subject_token"], env!("CARGO_PKG_NAME"));
    }
    // The same lease ID under another root is another lease.
    let mut other = lease(1);
    other.root_id = [0xCC; 16];
    other.lineage[0] = [0xCC; 16];
    assert_eq!(resolve(&state, &other).await.unwrap(), "Bearer ya29.fake3");

    state.broadcast_revocations(&[[0xAA; 16]], now_unix_ms());
    assert_eq!(state.oidc.cached(), 1);
    let err = resolve(&state, &lease(1)).await.unwrap_err();
    assert_eq!(err, "the lease was revoked");
    assert_eq!(sts.calls(), 3);
    assert_eq!(resolve(&state, &other).await.unwrap(), "Bearer ya29.fake3");
}

#[tokio::test]
async fn an_oidc_route_never_also_uses_a_stored_secret() {
    let dir = tempfile::tempdir().unwrap();
    let sts = MockSts::start("/v1/token", |_, _| {
        (200, r#"{"access_token":"t"}"#.to_owned())
    })
    .await;
    let state = hub(dir.path(), &gcp_route(&sts));
    let account = {
        let mut store = Store::open(&state.db_path).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: state.hub_owner_id,
                route_key: "cloud",
                kind: "api-key",
                destination_origin: "https://storage.googleapis.com",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap();
        let sealed = state.master_key.seal(&acct.id, b"stored-key").unwrap();
        store
            .put_or_cas_secret(acct.id, None, &sealed, now_unix_ms())
            .unwrap();
        acct
    };
    let cfg = state.current_config();
    let route = cfg.route("cloud").unwrap();
    let err = state
        .resolve_upstream_auth(route, Some(&account), &lease(3))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "route 'cloud' has both OIDC and a stored secret; remove one"
    );
    assert_eq!(sts.calls(), 0);
}

#[tokio::test]
async fn an_aws_grant_route_waits_for_request_signing() {
    let dir = tempfile::tempdir().unwrap();
    let route = "[[routes]]\nkey = \"cloud\"\nurl = \"https://s3.eu-west-2.amazonaws.com\"\n\
                 [routes.oidc_exchange]\nprovider = \"aws\"\naudience = \"sts.amazonaws.com\"\n\
                 grant = \"s3-reports\"\nrole_arn = \"arn:aws:iam::123456789012:role/r\"\n";
    let state = hub(dir.path(), route);
    let err = resolve(&state, &lease(4)).await.unwrap_err();
    assert!(err.contains("request signing"), "{err}");
}
