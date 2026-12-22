#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;
use crate::custody::http::build_safe_client;
use crate::oidc::mock_sts::{MockSts, aws_reply};
use crate::oidc::sts_xml::parse_assume_role;
use crate::oidc::{IssuerKey, KeyBackend};

const T0_MS: u64 = 1_800_000_000_000;
const ISS: &str = "https://issuer.example.com/latch";
const ROLE: &str = "arn:aws:iam::123456789012:role/reports-reader";

fn aws_error(code: &str) -> String {
    format!(
        r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>{code}</Code><Message>secret detail ASIAFAKE</Message></Error>
  <RequestId>c6104cbe-af31-11e0-8154-cbc7ccf896c7</RequestId>
</ErrorResponse>"#
    )
}

fn part(token: &str, i: usize) -> Value {
    let seg = token.split('.').nth(i).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).unwrap()).unwrap()
}

/// Checks the token as a provider would, from the published JWKS alone.
fn verify(token: &str, jwks: &Value) -> Value {
    let kid = part(token, 0)["kid"].as_str().unwrap().to_owned();
    let jwk = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .unwrap();
    let mut point = vec![0x04];
    point.extend(URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap());
    point.extend(URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap());
    let (input, sig) = token.rsplit_once('.').unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).unwrap())
        .unwrap();
    part(token, 1)
}

/// A state directory holding an active issuer, and its JWKS.
pub(super) fn issuer_home(master: &MasterKey) -> (tempfile::TempDir, Value) {
    let home = tempfile::tempdir().unwrap();
    let site = tempfile::tempdir().unwrap();
    let key = IssuerKey::create(KeyBackend::Software, master).unwrap();
    let mut issuer = Issuer::new(ISS, "hub-1", key, T0_MS / 1_000).unwrap();
    issuer.publish(site.path(), T0_MS / 1_000).unwrap();
    let jwks = issuer.jwks(T0_MS / 1_000).unwrap();
    issuer.activate(master, &jwks, T0_MS / 1_000).unwrap();
    Issuer::lock(home.path()).unwrap().save(&issuer).unwrap();
    (home, jwks)
}

pub(super) fn lease(n: u8, scope: &str) -> LeaseContext {
    LeaseContext {
        lease_id: [n; 16],
        root_id: [0xAA; 16],
        lineage: vec![[0xAA; 16], [0xBB; 16]],
        expires_at_ms: T0_MS + 3_600_000,
        scope: scope.to_owned(),
    }
}

pub(super) fn aws(endpoint: &Url) -> Target<'static> {
    Target {
        route: "s3",
        provider: Provider::Aws,
        subject: Subject::Grant("s3-reports"),
        audience: "sts.amazonaws.com",
        role_arn: Some(ROLE),
        endpoint: endpoint.clone(),
        allow_loopback: true,
    }
}

pub(super) fn client() -> reqwest::Client {
    build_safe_client(std::time::Duration::from_secs(5)).unwrap()
}

pub(super) fn never() -> impl Fn() -> bool + Sync {
    || false
}

fn aws_creds(c: &Credentials) -> &AwsCredentials {
    match c {
        Credentials::Aws(a) => a,
        Credentials::Bearer(_) => panic!("expected AWS credentials"),
    }
}

#[tokio::test]
async fn aws_exchange_names_the_lease_and_reads_the_xml() {
    let master = MasterKey::generate().unwrap();
    let (home, jwks) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let lease = lease(7, "*");

    let creds = ex
        .credentials(&master, &client(), &lease, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap();
    let a = aws_creds(&creds);
    assert_eq!(a.access_key_id.as_str(), "ASIAFAKE1");
    assert_eq!(a.secret_access_key.as_str(), "fakeSecret&1");
    assert_eq!(a.session_token.as_str(), "FAKE+session/token==1");

    let form = sts.form(0);
    let session = Uuid::from_bytes([7; 16]).to_string();
    assert_eq!(form["Action"], "AssumeRoleWithWebIdentity");
    assert_eq!(form["Version"], "2011-06-15");
    assert_eq!(form["RoleArn"], ROLE);
    assert_eq!(form["RoleSessionName"], session);
    assert_eq!(form["DurationSeconds"], "900");
    let claims = verify(&form["WebIdentityToken"], &jwks);
    assert_eq!(claims["iss"], ISS);
    assert_eq!(claims["sub"], "latch:hub-1:grant:s3-reports");
    assert_eq!(claims["aud"], "sts.amazonaws.com");
    assert_eq!(claims["latch_lease"], session.as_str());
    assert_eq!(format!("{creds:?}"), "Credentials::Aws(..)");
}

#[tokio::test]
async fn credentials_are_cached_per_lease_and_scope_only() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let target = aws(&sts.url);
    let get = |l: LeaseContext, now: u64| {
        let ex = &ex;
        let master = &master;
        let target = &target;
        async move {
            let c = ex
                .credentials(master, &client(), &l, target, &never(), now)
                .await
                .unwrap();
            aws_creds(&c).access_key_id.to_string()
        }
    };

    assert_eq!(get(lease(1, "*"), T0_MS).await, "ASIAFAKE1");
    assert_eq!(get(lease(1, "*"), T0_MS + 1_000).await, "ASIAFAKE1");
    assert_eq!(sts.calls(), 1);
    // Another agent's lease never shares credentials.
    assert_eq!(get(lease(2, "*"), T0_MS).await, "ASIAFAKE2");
    // Nor does the same lease under another scope.
    assert_eq!(get(lease(1, "s3"), T0_MS).await, "ASIAFAKE3");
    // Nor another role (a grant name keeps one role, so another grant too).
    let other_role = Target {
        subject: Subject::Grant("other-reports"),
        role_arn: Some("arn:aws:iam::123456789012:role/other"),
        ..aws(&sts.url)
    };
    ex.credentials(
        &master,
        &client(),
        &lease(1, "*"),
        &other_role,
        &never(),
        T0_MS,
    )
    .await
    .unwrap();
    assert_eq!(sts.calls(), 4);
    assert_eq!(ex.cached(), 4);

    // Refreshed a minute before the 900 s session ends.
    assert_eq!(get(lease(1, "*"), T0_MS + 839_000).await, "ASIAFAKE1");
    assert_eq!(get(lease(1, "*"), T0_MS + 840_000).await, "ASIAFAKE5");
}

#[tokio::test]
async fn the_cache_never_outlives_the_lease() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let mut short = lease(3, "*");
    short.expires_at_ms = T0_MS + 120_000;

    ex.credentials(&master, &client(), &short, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap();
    ex.credentials(
        &master,
        &client(),
        &short,
        &aws(&sts.url),
        &never(),
        T0_MS + 119_000,
    )
    .await
    .unwrap();
    assert_eq!(sts.calls(), 1);
    // Once the lease ends nothing is exchanged for it.
    let err = ex
        .credentials(
            &master,
            &client(),
            &short,
            &aws(&sts.url),
            &never(),
            T0_MS + 120_000,
        )
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "the lease has expired");
    assert_eq!(sts.calls(), 1);
    assert_eq!(ex.cached(), 0);
}

#[tokio::test]
async fn a_lease_id_seen_under_another_root_is_another_lease() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let first = lease(9, "*");
    let mut other = lease(9, "*");
    other.root_id = [0xCC; 16];
    other.lineage = vec![[0xCC; 16]];

    let a = ex
        .credentials(&master, &client(), &first, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap();
    let b = ex
        .credentials(&master, &client(), &other, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap();
    assert_eq!(sts.calls(), 2);
    assert_ne!(aws_creds(&a).access_key_id, aws_creds(&b).access_key_id);
    // Revoking one root leaves the other's entry.
    ex.purge(&[[0xAA; 16]]);
    assert_eq!(ex.cached(), 1);
}

#[tokio::test]
async fn only_gcp_takes_a_token_from_the_environment() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let target = Target {
        subject: Subject::Env("CARGO_PKG_NAME"),
        ..aws(&sts.url)
    };
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(11, "*"),
            &target,
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("only gcp"), "{err}");
    assert_eq!(sts.calls(), 0);
}

#[tokio::test]
async fn a_revoke_during_the_exchange_wins() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let flag = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&flag);
    // The revoke lands while STS is answering.
    let sts = MockSts::start("/", move |_, n| {
        set.store(true, Ordering::SeqCst);
        (200, aws_reply(n))
    })
    .await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let revoked = || flag.load(Ordering::SeqCst);

    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(4, "*"),
            &aws(&sts.url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Revoked), "{err}");
    assert_eq!(ex.cached(), 0);
    // And no new exchange starts once revoked.
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(4, "*"),
            &aws(&sts.url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Revoked));
    assert_eq!(sts.calls(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_landing_after_the_last_check_still_purges() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Arc::new(Exchanger::new(home.path().to_path_buf()));
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let purger = Mutex::new(None);
    // On the last check (the fourth: on entry, after signing, before STS,
    // under the cache lock), a revoke starts on another thread: it marks
    // the lease and purges, as `broadcast_revocations` does.
    let revoked = || {
        if calls.fetch_add(1, Ordering::SeqCst) == 3 {
            let ex = Arc::clone(&ex);
            *purger.lock().unwrap() = Some(std::thread::spawn(move || ex.purge(&[[0xAA; 16]])));
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        false
    };
    ex.credentials(
        &master,
        &client(),
        &lease(12, "*"),
        &aws(&sts.url),
        &revoked,
        T0_MS,
    )
    .await
    .unwrap();
    purger.lock().unwrap().take().unwrap().join().unwrap();
    assert_eq!(ex.cached(), 0);
}

#[tokio::test]
async fn a_revoke_between_the_last_check_and_the_call_sends_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let flag = AtomicBool::new(false);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    // The third check (on entry, after signing, before STS) passes, and the
    // revoke lands right after it: the lease is marked, then purged, as
    // `revoke_lease` and `broadcast_revocations` do (#78).
    let revoked = || {
        if flag.load(Ordering::SeqCst) {
            return true;
        }
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            flag.store(true, Ordering::SeqCst);
            ex.purge(&[[0xAA; 16]]);
        }
        false
    };
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(13, "*"),
            &aws(&sts.url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Revoked), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(sts.calls(), 0, "the provider was called after the revoke");
    assert_eq!(ex.cached(), 0);
}

#[tokio::test]
async fn a_revoke_during_the_call_abandons_it() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    // A provider that takes the request and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let (arrived_tx, arrived) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (held, _) = listener.accept().await.unwrap();
        let _ = arrived_tx.send(());
        std::future::pending::<()>().await;
        drop(held);
    });
    let ex = Arc::new(Exchanger::new(home.path().to_path_buf()));
    let flag = Arc::new(AtomicBool::new(false));
    let (ex2, flag2) = (Arc::clone(&ex), Arc::clone(&flag));
    tokio::spawn(async move {
        arrived.await.unwrap();
        flag2.store(true, Ordering::SeqCst);
        ex2.purge(&[[0xAA; 16]]);
    });
    let revoked = || flag.load(Ordering::SeqCst);
    let started = std::time::Instant::now();
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(14, "*"),
            &aws(&url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Revoked), "{err}");
    // Well before the client's 5 s timeout.
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(ex.cached(), 0);
}

#[tokio::test]
async fn revoking_any_ancestor_purges_the_entry() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    for (n, ancestor) in [(5u8, [0xAA; 16]), (6, [0xBB; 16]), (7, [7; 16])] {
        ex.credentials(
            &master,
            &client(),
            &lease(n, "*"),
            &aws(&sts.url),
            &never(),
            T0_MS,
        )
        .await
        .unwrap();
        ex.purge(&[[0xCC; 16]]);
        assert_eq!(ex.cached(), 1);
        ex.purge(&[ancestor]);
        assert_eq!(ex.cached(), 0);
    }
}

#[tokio::test]
async fn an_sts_refusal_reports_only_its_code() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, _| (400, aws_error("InvalidIdentityToken"))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(8, "*"),
            &aws(&sts.url),
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(err, "AWS STS refused: InvalidIdentityToken");
    assert_eq!(ex.cached(), 0);
}

#[tokio::test]
async fn an_uninitialised_or_inactive_issuer_sends_nothing() {
    let master = MasterKey::generate().unwrap();
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let empty = tempfile::tempdir().unwrap();
    let err = Exchanger::new(empty.path().to_path_buf())
        .credentials(
            &master,
            &client(),
            &lease(9, "*"),
            &aws(&sts.url),
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::NotInitialized), "{err}");

    // Another master cannot sign with this issuer's key.
    let (home, _) = issuer_home(&master);
    let other = MasterKey::generate().unwrap();
    Exchanger::new(home.path().to_path_buf())
        .credentials(
            &other,
            &client(),
            &lease(9, "*"),
            &aws(&sts.url),
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err();
    assert_eq!(sts.calls(), 0);
}

#[tokio::test]
async fn gcp_exchange_sends_an_rfc8693_form() {
    let master = MasterKey::generate().unwrap();
    let (home, jwks) = issuer_home(&master);
    let sts = MockSts::start("/v1/token", |_, _| {
        (
            200,
            r#"{"access_token":"ya29.fake","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3599}"#
                .to_owned(),
        )
    })
    .await;
    let provider =
        "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/latch";
    let target = Target {
        route: "bq",
        provider: Provider::Gcp,
        subject: Subject::Grant("bq-reader"),
        audience: provider,
        role_arn: None,
        endpoint: sts.url.clone(),
        allow_loopback: true,
    };
    let creds = Exchanger::new(home.path().to_path_buf())
        .credentials(
            &master,
            &client(),
            &lease(10, "*"),
            &target,
            &never(),
            T0_MS,
        )
        .await
        .unwrap();
    match creds.as_ref() {
        Credentials::Bearer(t) => assert_eq!(t.as_str(), "ya29.fake"),
        Credentials::Aws(_) => panic!("expected a bearer token"),
    }
    let form = sts.form(0);
    assert_eq!(form["audience"], provider);
    assert_eq!(
        form["subject_token_type"],
        "urn:ietf:params:oauth:token-type:jwt"
    );
    let claims = verify(&form["subject_token"], &jwks);
    assert_eq!(claims["aud"], format!("https:{provider}"));
    assert_eq!(claims["sub"], "latch:hub-1:grant:bq-reader");
}

#[tokio::test]
async fn an_oversized_reply_is_refused() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, _| (200, "x".repeat(MAX_REPLY_BYTES + 1))).await;
    let err = Exchanger::new(home.path().to_path_buf())
        .credentials(
            &master,
            &client(),
            &lease(11, "*"),
            &aws(&sts.url),
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("more than"), "{err}");
}

#[test]
fn only_the_pinned_endpoint_receives_a_token() {
    let aws = |region, configured, lo| {
        sts_endpoint(Provider::Aws, region, configured, lo).map(|u| u.to_string())
    };
    assert_eq!(
        aws(None, None, false).unwrap(),
        "https://sts.amazonaws.com/"
    );
    assert_eq!(
        aws(Some("eu-west-2"), None, false).unwrap(),
        "https://sts.eu-west-2.amazonaws.com/"
    );
    assert_eq!(
        aws(
            Some("eu-west-2"),
            Some("https://sts.eu-west-2.amazonaws.com"),
            false
        )
        .unwrap(),
        "https://sts.eu-west-2.amazonaws.com/"
    );
    assert_eq!(
        aws(None, Some("http://127.0.0.1:9/"), true).unwrap(),
        "http://127.0.0.1:9/"
    );
    for bad in [
        "https://sts.amazonaws.com.evil.example/",
        "https://evil.example/",
        "http://sts.amazonaws.com/",
        "https://sts.eu-west-2.amazonaws.com/",
    ] {
        assert!(aws(None, Some(bad), true).is_err(), "{bad}");
    }
    assert!(aws(None, Some("http://127.0.0.1:9/"), false).is_err());
    assert!(aws(Some("us-gov-west-1"), None, false).is_ok());
    for region in [
        "EU-WEST-2",
        "eu_west_2",
        "-eu",
        "a",
        "eu.west",
        "s3",
        "eu-west",
        "eu--2",
    ] {
        assert!(aws(Some(region), None, false).is_err(), "{region}");
    }
    assert_eq!(
        sts_endpoint(Provider::Gcp, None, None, false)
            .unwrap()
            .as_str(),
        "https://sts.googleapis.com/v1/token"
    );
    assert!(sts_endpoint(Provider::Gcp, Some("us"), None, false).is_err());
    assert!(Provider::parse("azure").is_err());
    assert_eq!(Provider::parse("AWS").unwrap(), Provider::Aws);
}

#[test]
fn the_xml_reader_takes_the_documented_shape_only() {
    let ok = parse_assume_role(&aws_reply(1)).unwrap();
    assert_eq!(ok.access_key_id.as_str(), "ASIAFAKE1");

    // Namespace prefixes, character references and a BOM are fine.
    let prefixed = "\u{feff}<a:AssumeRoleWithWebIdentityResponse xmlns:a=\"x\"><a:AssumeRoleWithWebIdentityResult><a:Credentials>\
        <a:AccessKeyId>AS&#73;A</a:AccessKeyId><a:SecretAccessKey>s&#x2F;k</a:SecretAccessKey>\
        <a:SessionToken>t&lt;</a:SessionToken><a:Expiration>2026-12-20T12:15:00.123Z</a:Expiration>\
        </a:Credentials></a:AssumeRoleWithWebIdentityResult></a:AssumeRoleWithWebIdentityResponse>";
    let p = parse_assume_role(prefixed).unwrap();
    assert_eq!(p.access_key_id.as_str(), "ASIA");
    assert_eq!(p.secret_access_key.as_str(), "s/k");
    assert_eq!(p.session_token.as_str(), "t<");

    let good = aws_reply(1);
    let bad = [
        good.replace("<?xml", "<!DOCTYPE x [<!ENTITY e \"y\">]><?xml"),
        good.replace(
            "<AccessKeyId>ASIAFAKE1",
            "<AccessKeyId><![CDATA[ASIAFAKE1]]>",
        ),
        good.replace("<Credentials>", "<Credentials><!-- c -->"),
        good.replace("<Credentials>", "<Credentials><?pi x?>"),
        good.replace(
            "<AccessKeyId>ASIAFAKE1</AccessKeyId>",
            "<AccessKeyId>ASIAFAKE1</AccessKeyId><AccessKeyId>ASIAOTHER</AccessKeyId>",
        ),
        good.replace("<Expiration>2026-12-20T12:15:00Z</Expiration>", ""),
        good.replace(
            "<SessionToken>FAKE+session/token==1</SessionToken>",
            "<SessionToken/>",
        ),
        good.replace("<AccessKeyId>ASIAFAKE1", "<AccessKeyId>ASIA FAKE1"),
        good.replace("ASIAFAKE1", "&unknown;"),
        good.replace("</Credentials>", ""),
        format!("{good}<extra/>"),
        format!("{good}trailing"),
        good.replace("AssumeRoleWithWebIdentityResponse", "AssumeRoleResponse"),
        "<a>".repeat(17) + &"</a>".repeat(17),
        // End tags repeat the start tag's prefix; attributes are pairs.
        good.replace("</AccessKeyId>", "</x:AccessKeyId>"),
        good.replace("<Credentials>", "<Credentials junk>"),
        good.replace("<Credentials>", "<Credentials a=\"1\"b=\"2\">"),
        good.replace("<Credentials>", "<Credentials a=\"<\">"),
        good.replace("<Credentials>", "<:Credentials>")
            .replace("</Credentials>", "</:Credentials>"),
        // No control characters by reference.
        good.replace("ASIAFAKE1", "ASIA&#0;FAKE1"),
        format!("<?xml-stylesheet href='x'?>{good}"),
        good.replace("<Credentials>", "<Credentials a=\"&unknown;\">"),
        good.replace("<Credentials>", "<Credentials broken=>"),
        good.replace("2026-12-20T12:15:00Z", "e"),
        String::new(),
    ];
    for (i, body) in bad.iter().enumerate() {
        assert!(parse_assume_role(body).is_err(), "case {i} parsed");
    }

    let err = parse_assume_role(&aws_error("IDPRejectedClaim"))
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "AWS STS refused: IDPRejectedClaim");
    let err = parse_assume_role(&aws_error("Bad Code")).err();
    assert_eq!(err.unwrap().to_string(), "AWS STS refused: unknown");
}

#[tokio::test]
async fn a_grant_name_keeps_its_first_role_and_a_retired_one_signs_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());

    // A request that cannot be signed reserves nothing.
    let mut unsignable = aws(&sts.url);
    unsignable.audience = "not an audience";
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(1, "*"),
            &unsignable,
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("audience"), "{err}");
    assert_eq!(
        Issuer::load(home.path()).unwrap().unwrap().grants().count(),
        0
    );

    ex.credentials(
        &master,
        &client(),
        &lease(1, "*"),
        &aws(&sts.url),
        &never(),
        T0_MS,
    )
    .await
    .unwrap();
    let issuer = Issuer::load(home.path()).unwrap().unwrap();
    let (name, record) = issuer.grants().next().unwrap();
    assert_eq!(name, "s3-reports");
    assert_eq!(record.binding, format!("aws:{ROLE}"));

    // The same name for another role is refused before anything is signed.
    let mut other = aws(&sts.url);
    other.role_arn = Some("arn:aws:iam::123456789012:role/admin");
    let err = ex
        .credentials(&master, &client(), &lease(2, "*"), &other, &never(), T0_MS)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("is reserved for aws:"), "{err}");
    assert_eq!(sts.calls(), 1);

    let lock = Issuer::lock(home.path()).unwrap();
    let mut issuer = lock.load().unwrap().unwrap();
    issuer.retire_grant("s3-reports", T0_MS / 1_000).unwrap();
    lock.save(&issuer).unwrap();
    drop(lock);
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(3, "*"),
            &aws(&sts.url),
            &never(),
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("was retired"), "{err}");
    assert_eq!(sts.calls(), 1);

    // Lease 1 still has credentials cached for the grant; they stop at
    // their next use.
    assert_eq!(ex.cached(), 1);
    let l = lease(1, "*");
    let err = ex
        .credentials(&master, &client(), &l, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("was retired"), "{err}");
    assert_eq!((ex.cached(), sts.calls()), (0, 1));
}
