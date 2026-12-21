//! An agent under `latch run` reads S3 through an OIDC route with no AWS key
//! stored anywhere, and `latch revoke` stops it at once. Loopback mocks only.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

#[path = "../src/oidc/mock_s3.rs"]
#[allow(dead_code)]
mod mock_s3;
#[path = "../src/oidc/mock_sts.rs"]
#[allow(dead_code)]
mod mock_sts;

use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latch::custody::crypto::load_or_create_master_key;
use latch::oidc::Issuer;
use latch_kernel::brand;

/// Reads an object, then a missing key, waits for `DIR/go`, then reads again.
/// `latch run` clears the child's env, so `DIR` is written in.
const AGENT: &str = r#"
DIR='@DIR@'
get() { curl -q -s --max-time 10 -o "$DIR/$2.body" -w '%{http_code}' "$S3_BASE_URL/$1" > "$DIR/$2.code"; }
get reports/q1.csv first
get reports/missing missing
touch "$DIR/ready"
n=0
while [ ! -f "$DIR/go" ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
get reports/q1.csv after
"#;

/// AWS variables a developer machine may have set; the agent must not need them.
const AWS_ENV: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
];

struct Env {
    bin: &'static str,
    tmp: PathBuf,
}

impl Env {
    fn cmd(&self, program: &str) -> Command {
        let app = brand::APP_NAME.to_ascii_uppercase();
        let mut cmd = Command::new(program);
        cmd.env(format!("{app}_HOME"), self.tmp.join("s"))
            .env(format!("{app}_MASTER_KEY_FILE"), self.tmp.join("k"))
            .env_remove(brand::LEASE_ENV)
            .env("HOME", &self.tmp)
            .env("DIR", &self.tmp);
        for var in AWS_ENV {
            cmd.env_remove(var);
        }
        cmd
    }

    fn latch(&self, args: &[&str]) -> Output {
        self.cmd(self.bin).args(args).output().unwrap()
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.tmp.join(name)).unwrap_or_default()
    }

    fn wait_for(&self, name: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.tmp.join(name).exists() {
            assert!(Instant::now() < deadline, "timed out waiting for {name}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The agent under `latch run`; stopped if the test fails first.
struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.latch(&["up", "--stop"]);
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Creates the laptop issuer with the CLI, then activates it as the live
/// JWKS would (activation fetches it from the public host otherwise).
fn issuer(env: &Env) {
    assert_ok(
        &env.latch(&[
            "oidc",
            "init",
            "--issuer",
            "https://issuer.example.com/latch",
            "--id",
            "laptop-1",
            "--key",
            "software",
        ]),
        "oidc init",
    );
    let state = env.tmp.join("s");
    let master = load_or_create_master_key(&state, Some(&env.tmp.join("k"))).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lock = Issuer::lock(&state).unwrap();
    let mut issuer = lock.load().unwrap().unwrap();
    issuer.publish(&env.tmp.join("site"), now).unwrap();
    let jwks = issuer.jwks(now).unwrap();
    issuer.activate(&master, &jwks, now).unwrap();
    lock.save(&issuer).unwrap();
}

#[test]
fn an_agent_reads_s3_with_no_key_stored_and_revoke_stops_it() {
    run_agent(true);
}

/// With no daemon, `latch run` serves its own proxy and `latch revoke`
/// records the lease in the store alone; that still stops the agent.
#[test]
fn revoke_stops_an_agent_whose_run_has_no_daemon() {
    run_agent(false);
}

/// The one lease `latch run` minted, as `latch revoke` takes it.
fn only_lease(env: &Env) -> String {
    let db = rusqlite::Connection::open(env.tmp.join("s").join("state.db")).unwrap();
    let id: Vec<u8> = db
        .query_row(
            "SELECT id FROM leases WHERE revoked_at_ms IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    uuid::Uuid::from_slice(&id).unwrap().to_string()
}

fn run_agent(daemon: bool) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let sts = rt.block_on(mock_sts::MockSts::start("/", |form, n| {
        assert_eq!(form["Action"], "AssumeRoleWithWebIdentity");
        (200, mock_sts::aws_reply(n))
    }));
    let objects = [("/bucket/reports/q1.csv".to_owned(), b"q1,42\n".to_vec())].into();
    let s3 = rt.block_on(mock_s3::MockS3::start(
        "eu-west-2",
        objects,
        Arc::new(mock_sts::aws_keys),
    ));

    let short_id = &uuid::Uuid::now_v7().simple().to_string()[24..];
    let env = Env {
        bin: env!("CARGO_BIN_EXE_latch"),
        // Unix socket paths must stay short.
        tmp: PathBuf::from(format!("/tmp/lt-oidc-{short_id}")),
    };
    std::fs::create_dir_all(env.tmp.join("s")).unwrap();
    issuer(&env);
    std::fs::write(
        env.tmp.join("s").join(brand::CONFIG_FILE),
        format!(
            "[routes.s3]\nkind = \"http\"\nurl = \"{}bucket\"\n\n\
             [oidc_exchange.s3]\nprovider = \"aws\"\naudience = \"sts.amazonaws.com\"\n\
             grant = \"s3-reports\"\nrole_arn = \"arn:aws:iam::123456789012:role/r\"\n\
             region = \"eu-west-2\"\ntoken_endpoint = \"{}\"\n",
            s3.url, sts.url
        ),
    )
    .unwrap();
    if daemon {
        assert_ok(&env.latch(&["up"]), "up");
    }

    let script = AGENT.replace("@DIR@", &env.tmp.to_string_lossy());
    let mut agent = Agent(
        env.cmd(env.bin)
            .args(["run", "--route", "s3", "--", "/bin/sh", "-c", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    env.wait_for("ready");

    assert_eq!(env.read("first.code"), "200", "{}", env.read("first.body"));
    assert_eq!(env.read("first.body"), "q1,42\n");
    let seen = s3.seen();
    assert_eq!(seen[0].target, "/bucket/reports/q1.csv");
    assert_eq!(seen[0].verdict, Ok(()));
    assert_eq!(sts.calls(), 1, "one role session for the lease");
    let sub = &sts.form(0)["WebIdentityToken"];
    assert!(!sub.is_empty());

    // An S3 error reaches the agent as its code alone; mock S3 echoed the
    // request's credentials into it.
    assert_eq!(env.read("missing.code"), "404");
    let missing = env.read("missing.body");
    assert!(missing.contains("<Code>NoSuchKey</Code>"), "{missing}");
    assert!(
        !missing.contains("FAKE") && !missing.contains("Credential"),
        "{missing}"
    );
    assert_eq!(sts.calls(), 1, "the same lease reuses its session");

    let target = if daemon {
        "s3".to_owned()
    } else {
        only_lease(&env)
    };
    assert_ok(&env.latch(&["revoke", &target]), "revoke");
    std::fs::write(env.tmp.join("go"), b"").unwrap();
    assert!(agent.0.wait().unwrap().code().is_some());
    let after = env.read("after.code");
    assert!(after.starts_with('4'), "after revoke: {after}");
    assert_eq!(s3.seen().len(), 2, "nothing reaches S3 after revoke");
    assert_eq!(sts.calls(), 1, "no exchange after revoke");
}
