#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use super::*;
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;

use crate::oidc::mock_s3::MockS3;
use crate::oidc::mock_sts::{MockSts, aws_keys, aws_reply};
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
    let auth = state.resolve_upstream_auth(route, None, l, None).await?;
    let (name, value) = auth.unwrap().header;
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
            .unwrap()
            .stored()
            .unwrap();
        acct
    };
    let cfg = state.current_config();
    let route = cfg.route("cloud").unwrap();
    let err = state
        .resolve_upstream_auth(route, Some(&account), &lease(3), None)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        "route 'cloud' has both OIDC and a stored secret; remove one"
    );
    assert_eq!(sts.calls(), 0);
}

fn aws_route(sts: &MockSts, s3: &MockS3) -> String {
    format!(
        "[[routes]]\nkey = \"cloud\"\nurl = \"{}bucket\"\nallow_loopback = true\n\
         [routes.oidc_exchange]\nprovider = \"aws\"\naudience = \"sts.amazonaws.com\"\n\
         grant = \"s3-reports\"\nrole_arn = \"arn:aws:iam::123456789012:role/r\"\n\
         region = \"eu-west-2\"\ntoken_endpoint = \"{}\"\n",
        s3.url, sts.url
    )
}

async fn aws_hub(dir: &std::path::Path) -> (Arc<HubState>, MockSts, MockS3) {
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let objects = [("/bucket/reports/q1.csv".to_owned(), b"q1,42\n".to_vec())].into();
    let s3 = MockS3::start("eu-west-2", objects, Arc::new(aws_keys)).await;
    let state = hub(dir, &aws_route(&sts, &s3));
    (state, sts, s3)
}

async fn sign(
    state: &HubState,
    l: &LeaseContext,
    path: &str,
    caller: &http::HeaderMap,
) -> Result<Option<SignedRequest>, (StatusCode, String)> {
    let cfg = state.current_config();
    let route = cfg.route("cloud").unwrap();
    let get = HttpMethod::parse("GET").unwrap();
    let headers = latch_kernel::AllowedHeaders::from_caller(
        caller.iter().map(|(k, v)| (k.as_str(), v.as_bytes())),
    )
    .unwrap();
    state
        .sign_aws_request(route, None, l, get, path, None, &headers, b"")
        .await
}

async fn send_raw(signed: SignedRequest) -> reqwest::Response {
    let client =
        crate::custody::http::build_safe_client(std::time::Duration::from_secs(5)).unwrap();
    let mut req = client.get(signed.url);
    for (k, v) in signed.headers {
        req = req.header(k, v);
    }
    req.send().await.unwrap()
}

async fn send(signed: SignedRequest) -> (u16, Vec<u8>) {
    let resp = send_raw(signed).await;
    (resp.status().as_u16(), resp.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn an_aws_route_signs_with_per_lease_credentials_and_stops_on_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let (state, sts, s3) = aws_hub(dir.path()).await;
    let mut caller = http::HeaderMap::new();
    caller.insert(
        "authorization",
        "AWS4-HMAC-SHA256 Credential=AKIACALLER".parse().unwrap(),
    );
    caller.insert("x-amz-security-token", "caller".parse().unwrap());

    let signed = sign(&state, &lease(1), "/reports/q1.csv", &caller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(send(signed).await, (200, b"q1,42\n".to_vec()));
    let seen = s3.seen();
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("GET", "/bucket/reports/q1.csv")
    );
    assert_eq!(seen[0].verdict, Ok(()));
    let auth: Vec<_> = seen[0]
        .headers
        .iter()
        .filter(|(k, _)| k == "authorization")
        .collect();
    assert_eq!(auth.len(), 1);
    assert!(auth[0].1.contains("Credential=ASIAFAKE1/"), "{}", auth[0].1);

    // The same lease reuses its session; another lease gets its own.
    let again = sign(&state, &lease(1), "/reports/missing", &caller)
        .await
        .unwrap()
        .unwrap();
    // An S3 error reaches the caller as its code alone, never the echo.
    let resp = send_raw(again).await;
    assert_eq!(resp.status(), 404);
    let mut held =
        crate::oidc::HeldErrorBody::for_reply(true, false, false, resp.status()).unwrap();
    held.push(&resp.bytes().await.unwrap());
    let body = held.finish();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("<Code>NoSuchKey</Code>"), "{body}");
    assert!(
        !body.contains("FAKE") && !body.contains("Credential"),
        "{body}"
    );
    assert!(
        s3.seen()[1]
            .headers
            .iter()
            .any(|(_, v)| v.contains("FAKE+session"))
    );
    let other = sign(&state, &lease(2), "/reports/q1.csv", &caller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(send(other).await.0, 200);
    assert_eq!(sts.calls(), 2);
    assert!(
        s3.seen()[2]
            .headers
            .iter()
            .any(|(k, v)| k == "x-amz-security-token" && v.ends_with("==2"))
    );
    assert_eq!(sts.form(0)["RoleSessionName"], lease(1).rendered_id());

    // A path the policy could not see unchanged is refused before STS.
    let (status, err) = sign(&state, &lease(3), "/reports/%711.csv", &caller)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(sts.calls(), 2);

    state.broadcast_revocations(&[[0xAA; 16]], now_unix_ms());
    let (status, err) = sign(&state, &lease(1), "/reports/q1.csv", &caller)
        .await
        .unwrap_err();
    // Answered as every revoked request is, not as an upstream failure (#74).
    assert_eq!(
        (status, err.as_str()),
        (StatusCode::FORBIDDEN, "lease revoked")
    );
    assert_eq!(sts.calls(), 2);
}

#[tokio::test]
async fn an_aws_route_never_hands_out_a_header() {
    let dir = tempfile::tempdir().unwrap();
    let (state, sts, _s3) = aws_hub(dir.path()).await;
    let err = resolve(&state, &lease(4)).await.unwrap_err();
    assert!(err.contains("signed, not given a header"), "{err}");
    assert_eq!(sts.calls(), 0);
}

#[tokio::test]
async fn non_aws_routes_are_not_signed() {
    let dir = tempfile::tempdir().unwrap();
    let sts = MockSts::start("/v1/token", |_, _| {
        (200, r#"{"access_token":"t"}"#.to_owned())
    })
    .await;
    let state = hub(dir.path(), &gcp_route(&sts));
    assert!(
        sign(&state, &lease(5), "/b/o", &http::HeaderMap::new())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(sts.calls(), 0);
}

#[tokio::test]
async fn a_store_that_cannot_be_read_counts_as_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let sts = MockSts::start("/v1/token", |_, _| {
        (200, r#"{"access_token":"t"}"#.to_owned())
    })
    .await;
    let state = hub(dir.path(), &gcp_route(&sts));
    let l = lease(4);
    assert!(!state.is_lease_revoked(l.root_id, l.lease_id));

    // A directory where the database was: SQLite cannot open it.
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", state.db_path.display()));
    }
    std::fs::create_dir(&state.db_path).unwrap();
    assert!(state.is_lease_revoked(l.root_id, l.lease_id));
    assert_eq!(
        resolve(&state, &l).await.unwrap_err(),
        "the lease was revoked"
    );
    assert_eq!(sts.calls(), 0);
}
