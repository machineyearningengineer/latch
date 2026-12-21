//! `latch oidc trust`, `retire-grant` and `revoke-role-sessions` print policy
//! and change no IAM; a retired grant name stays reserved.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use latch_kernel::brand;
use serde_json::Value;

const ROLE: &str = "arn:aws:iam::123456789012:role/latch-s3-reports";
const ISSUER: &str = "https://issuer.example.com/latch";

fn latch(home: &Path, args: &[&str], stdin: &str) -> Output {
    let app = brand::APP_NAME.to_ascii_uppercase();
    let mut child = Command::new(env!("CARGO_BIN_EXE_latch"))
        .env(format!("{app}_HOME"), home.join("s"))
        .env(format!("{app}_MASTER_KEY_FILE"), home.join("k"))
        .env_remove(brand::LEASE_ENV)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn trust_prints_a_pinned_policy_and_a_retired_grant_stays_reserved() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let init = latch(
        h,
        &[
            "oidc", "init", "--issuer", ISSUER, "--id", "laptop-1", "--key", "software",
        ],
        "",
    );
    assert!(init.status.success(), "{}", text(&init.stderr));

    let out = latch(
        h,
        &[
            "oidc",
            "trust",
            "aws",
            "--role",
            ROLE,
            "--grant",
            "s3-reports",
        ],
        "",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let policy: Value = serde_json::from_slice(&out.stdout).unwrap();
    let st = &policy["Statement"][0];
    assert_eq!(
        st["Principal"]["Federated"],
        "arn:aws:iam::123456789012:oidc-provider/issuer.example.com/latch"
    );
    let eq = &st["Condition"]["StringEquals"];
    assert_eq!(eq["issuer.example.com/latch:aud"], "sts.amazonaws.com");
    assert_eq!(
        eq["issuer.example.com/latch:sub"],
        format!("{}:laptop-1:grant:s3-reports", brand::APP_NAME)
    );
    assert!(text(&out.stderr).contains("changes no IAM"));

    // A role under an IAM path keeps it, so the ARN created is the one bound.
    let pathed = "arn:aws:iam::123456789012:role/team/reports";
    let out = latch(
        h,
        &["oidc", "trust", "aws", "--role", pathed, "--grant", "team"],
        "",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("--role-name 'reports' --path '/team/'"));
    // IAM paths may hold any printable ASCII; the printed command quotes it.
    let quoted = "arn:aws:iam::123456789012:role/O'Brien/reports";
    let out = latch(
        h,
        &[
            "oidc", "trust", "aws", "--role", quoted, "--grant", "obrien",
        ],
        "",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(r"--path '/O'\''Brien/'"));

    // Nothing is printed for an audience the issuer would refuse to sign,
    // or for a flag with no value.
    for args in [
        &["--audience", "example team"][..],
        &["--audience"][..],
        &["--help"][..],
    ] {
        let mut all = vec!["oidc", "trust", "aws", "--role", ROLE, "--grant", "g2"];
        all.extend_from_slice(args);
        let out = latch(h, &all, "");
        assert!(!out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }

    let bad = latch(
        h,
        &[
            "oidc",
            "trust",
            "aws",
            "--role",
            "arn:aws:iam::1:role/x",
            "--grant",
            "g",
        ],
        "",
    );
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());

    // Help or a stray argument retires nothing.
    let help = latch(
        h,
        &["oidc", "retire-grant", "--grant", "unused", "--help"],
        "",
    );
    assert!(!help.status.success());
    let status = latch(h, &["oidc", "status"], "");
    assert!(!text(&status.stdout).contains("unused"));

    let retire = latch(h, &["oidc", "retire-grant", "--grant", "s3-reports"], "");
    assert!(retire.status.success(), "{}", text(&retire.stderr));
    let again = latch(
        h,
        &[
            "oidc",
            "trust",
            "aws",
            "--role",
            ROLE,
            "--grant",
            "s3-reports",
        ],
        "",
    );
    assert!(!again.status.success());
    assert!(again.stdout.is_empty());
    assert!(
        text(&again.stderr).contains("was retired"),
        "{}",
        text(&again.stderr)
    );
    let status = latch(h, &["oidc", "status"], "");
    assert!(text(&status.stdout).contains("grant    s3-reports  retired"));
}

#[test]
fn revoke_role_sessions_warns_and_asks_before_printing() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let args = ["oidc", "revoke-role-sessions", "--role", ROLE];

    for answer in ["", "no\n", "latch-s3\n"] {
        let out = latch(h, &args, answer);
        assert!(!out.status.success());
        assert!(
            out.stdout.is_empty(),
            "nothing printed without the role name"
        );
        assert!(text(&out.stderr).contains("every machine, tool and person"));
    }

    let out = latch(h, &args, "latch-s3-reports\n");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let policy: Value = serde_json::from_slice(&out.stdout).unwrap();
    let st = &policy["Statement"][0];
    assert_eq!(st["Effect"], "Deny");
    assert!(st["Condition"]["DateLessThan"]["aws:TokenIssueTime"].is_string());
    assert!(text(&out.stderr).contains("put-role-policy --role-name latch-s3-reports"));
}
