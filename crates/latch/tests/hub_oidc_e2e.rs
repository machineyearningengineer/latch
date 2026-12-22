//! A paired client reads S3 through a Hub AWS OIDC route: the real `latch
//! hub serve` swaps the URL, signs with SigV4, sends the signed headers and
//! settles S3 errors, and `latch hub revoke` stops it. Loopback mocks only.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[path = "../src/oidc/mock_s3.rs"]
#[allow(dead_code)]
mod mock_s3;
#[path = "../src/oidc/mock_sts.rs"]
#[allow(dead_code)]
mod mock_sts;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use latch::custody::crypto::MasterKey;
use latch::oidc::Issuer;
use latch::pipe::tunnel::{HubH2Client, load_sealed_hub_session};

const ROLE: &str = "arn:aws:iam::123456789012:role/reports-reader";
const GCP_PROVIDER: &str =
    "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/latch";

fn latch_bin() -> &'static str {
    env!("CARGO_BIN_EXE_latch")
}

/// Short, because the Hub's control socket lives inside it.
fn short_tmp_dir(prefix: &str) -> PathBuf {
    let id = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let dir = PathBuf::from(format!("/tmp/{prefix}-{id}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pick_free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Cleanup {
    hub: Option<Child>,
    dirs: Vec<PathBuf>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(hub) = &mut self.hub {
            let _ = hub.kill();
            let _ = hub.wait();
        }
        for dir in &self.dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Creates the Hub's issuer with the CLI, then activates it as the live
/// JWKS would (activation fetches it from the public host otherwise).
fn hub_issuer(hub_dir: &Path, mk_path: &Path, master: &MasterKey) {
    let out = Command::new(latch_bin())
        .args([
            "oidc",
            "init",
            "--hub",
            "--state-dir",
            hub_dir.to_str().unwrap(),
            "--master-key-file",
            mk_path.to_str().unwrap(),
            "--issuer",
            "https://issuer.example.com/latch",
            "--id",
            "hub-1",
            "--key",
            "software",
        ])
        .output()
        .unwrap();
    assert_ok(&out, "oidc init --hub");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lock = Issuer::lock(hub_dir).unwrap();
    let mut issuer = lock.load().unwrap().unwrap();
    issuer.publish(&hub_dir.join("site"), now).unwrap();
    let jwks = issuer.jwks(now).unwrap();
    issuer.activate(master, &jwks, now).unwrap();
    lock.save(&issuer).unwrap();
}

/// One GET through the Hub as the paired device: status and body.
async fn get(
    h2: &mut HubH2Client,
    device: &SigningKey,
    chain: &str,
    path: &str,
    headers: HeaderMap,
) -> (StatusCode, String) {
    let resp = h2
        .send_dpop_request(device, chain, Method::GET, path, None, headers)
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paired_client_reads_s3_through_a_hub_aws_route_and_revoke_stops_it() {
    let sts = mock_sts::MockSts::start("/", |form, n| {
        assert_eq!(form["Action"], "AssumeRoleWithWebIdentity");
        (200, mock_sts::aws_reply(n))
    })
    .await;
    let objects = [("/bucket/reports/q1.csv".to_owned(), b"q1,42\n".to_vec())].into();
    let s3 = mock_s3::MockS3::start("eu-west-2", objects, Arc::new(mock_sts::aws_keys)).await;
    let gcp_sts = mock_sts::MockSts::start("/v1/token", |_, n| {
        (
            200,
            format!(r#"{{"access_token":"ya29.fake{n}","expires_in":3599}}"#),
        )
    })
    .await;

    let hub_dir = short_tmp_dir("lho");
    let edge_dir = short_tmp_dir("leo");
    let mut cleanup = Cleanup {
        hub: None,
        dirs: vec![hub_dir.clone(), edge_dir.clone()],
    };
    let hub_port = pick_free_port();
    let mk_path = hub_dir.join("master.key");
    let master = MasterKey::generate().unwrap();
    std::fs::write(&mk_path, master.encode_hex().as_bytes()).unwrap();
    hub_issuer(&hub_dir, &mk_path, &master);

    let hub_toml = format!(
        r#"
[hub]
bind = "127.0.0.1:{hub_port}"

[[members]]
subject = "laptop-dev"
role = "member"
routes = ["s3", "gcs"]

[[routes]]
key = "s3"
url = "{s3}bucket"
allow_loopback = true
allow_unpriced = true

[routes.oidc_exchange]
provider = "aws"
audience = "sts.amazonaws.com"
grant = "s3-reports"
role_arn = "{ROLE}"
region = "eu-west-2"
token_endpoint = "{sts}"

[[routes]]
key = "gcs"
url = "{s3}gcs"
allow_loopback = true
allow_unpriced = true

[routes.oidc_exchange]
provider = "gcp"
audience = "{GCP_PROVIDER}"
grant = "gcs-reports"
token_endpoint = "{gcp_sts}"
"#,
        s3 = s3.url,
        sts = sts.url,
        gcp_sts = gcp_sts.url,
    );
    let config = hub_dir.join("hub.toml");
    std::fs::write(&config, hub_toml).unwrap();
    cleanup.hub = Some(
        Command::new(latch_bin())
            .args([
                "hub",
                "serve",
                "--state-dir",
                hub_dir.to_str().unwrap(),
                "--config",
                config.to_str().unwrap(),
                "--master-key-file",
                mk_path.to_str().unwrap(),
            ])
            // The mocks are on loopback; a proxy in the environment must
            // not carry the Hub's upstream calls elsewhere.
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let cert_path = hub_dir.join("hub-tls.crt");
    let ctl_sock = hub_dir.join("hub-ctl.sock");
    for _ in 0..200 {
        if cert_path.is_file() && ctl_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cert_path.is_file(), "hub did not start");

    // Pair a client over SPAKE2+.
    let pair = Command::new(latch_bin())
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
    assert_ok(&pair, "hub pair");
    let pair: serde_json::Value = serde_json::from_slice(&pair.stdout).unwrap();
    let code = pair["code"].as_str().unwrap();
    let edge_mk = edge_dir.join("master.key");
    let up = Command::new(latch_bin())
        .env("LATCH_HOME", &edge_dir)
        .env("LATCH_MASTER_KEY_FILE", &edge_mk)
        .args([
            "up",
            &format!("{code}@localhost:{hub_port}"),
            "--alias",
            "dev",
            "--ca-cert",
            cert_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_ok(&up, "up");
    let edge_master = MasterKey::parse_hex(&std::fs::read_to_string(&edge_mk).unwrap()).unwrap();
    let sess = load_sealed_hub_session(&edge_dir, &edge_master, "dev")
        .unwrap()
        .unwrap();
    let seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&sess.device_seed_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let device = SigningKey::from_bytes(&seed);
    let cert = std::fs::read(&cert_path).unwrap();
    let mut h2 = HubH2Client::connect(&format!("https://localhost:{hub_port}"), Some(&cert))
        .await
        .unwrap();

    let chain = sess.lease_chain_b64.clone();
    // A path the policy could not see unchanged is refused before any
    // token is exchanged or anything reaches S3.
    let (status, _) = get(
        &mut h2,
        &device,
        &chain,
        "/v1/up/s3/reports//q1.csv",
        HeaderMap::new(),
    )
    .await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!((sts.calls(), s3.seen().len()), (0, 0));

    // Credentials the caller sends are dropped before signing.
    let mut caller = HeaderMap::new();
    caller.insert("x-amz-security-token", "caller-token".parse().unwrap());
    caller.insert("x-amz-date", "20200101T000000Z".parse().unwrap());

    let (status, text) = get(&mut h2, &device, &chain, "/v1/up/s3/reports/q1.csv", caller).await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "q1,42\n"));
    let seen = s3.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("GET", "/bucket/reports/q1.csv")
    );
    assert_eq!(seen[0].verdict, Ok(()), "S3 verified the Hub's signature");
    let header = |name: &str| -> Vec<String> {
        seen[0]
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.trim().to_owned())
            .collect()
    };
    let auth = header("authorization");
    assert_eq!(auth.len(), 1);
    assert!(
        auth[0].starts_with("AWS4-HMAC-SHA256 Credential=ASIAFAKE1/"),
        "{auth:?}"
    );
    assert_eq!(header("x-amz-security-token"), ["FAKE+session/token==1"]);
    assert!(!header("x-amz-date").contains(&"20200101T000000Z".to_owned()));
    assert!(
        header("dpop").is_empty(),
        "the client's proof stays at the Hub"
    );
    assert_eq!(sts.calls(), 1);
    let form = sts.form(0);
    assert_eq!(form["RoleArn"], ROLE);
    assert_eq!(form["DurationSeconds"], "900");

    // An S3 error reaches the client as its code alone; mock S3 echoed the
    // signed request's credentials into it.
    let (status, text) = get(
        &mut h2,
        &device,
        &chain,
        "/v1/up/s3/reports/missing",
        HeaderMap::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(text.contains("<Code>NoSuchKey</Code>"), "{text}");
    assert!(
        !text.contains("FAKE") && !text.contains("Credential") && !text.contains("<Request"),
        "{text}"
    );
    assert_eq!(sts.calls(), 1, "the lease reuses its role session");

    // A GCP route gets the exchanged bearer token, and no credential the
    // caller sent rides along with it.
    let mut caller = HeaderMap::new();
    for name in ["x-goog-api-key", "x-api-key", "proxy-authorization"] {
        caller.insert(name, "caller-credential".parse().unwrap());
    }
    get(&mut h2, &device, &chain, "/v1/up/gcs/b/o", caller).await;
    let seen = s3.seen();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[2].target, "/gcs/b/o");
    let auth: Vec<_> = seen[2]
        .headers
        .iter()
        .filter(|(k, _)| k == "authorization")
        .map(|(_, v)| v.trim())
        .collect();
    assert_eq!(auth, ["Bearer ya29.fake1"]);
    assert!(
        !seen[2].headers.iter().any(|(k, v)| {
            v.trim() == "caller-credential"
                || ["dpop", "x-goog-api-key", "x-api-key", "proxy-authorization"]
                    .contains(&k.as_str())
        }),
        "{:?}",
        seen[2].headers
    );
    assert_eq!(gcp_sts.form(0)["audience"], GCP_PROVIDER);

    // Revoking the member stops the client at once, with no new exchange.
    let revoke = Command::new(latch_bin())
        .args([
            "hub",
            "revoke",
            "laptop-dev",
            "--state-dir",
            hub_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ok(&revoke, "hub revoke");
    let (status, _) = get(
        &mut h2,
        &device,
        &chain,
        "/v1/up/s3/reports/q1.csv",
        HeaderMap::new(),
    )
    .await;
    assert!(status.is_client_error(), "after revoke: {status}");
    assert_eq!(s3.seen().len(), 3, "nothing reaches S3 after revoke");
    assert_eq!(sts.calls(), 1, "no exchange after revoke");
    drop(cleanup);
}
