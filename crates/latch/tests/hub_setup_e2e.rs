//! Setting up a Hub with the real command: pairing the people in `hub.toml`, and `latch grant`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use latch::custody::crypto::MasterKey;

const ALICE: &str = r#"
[[members]]
subject = "alice"
role = "owner"
routes = ["*"]
"#;

const BOB: &str = r#"
[[members]]
subject = "bob"
routes = ["dev-api"]
budget_micros = 2000000
"#;

struct Hub {
    dir: PathBuf,
    port: u16,
    process: Child,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Hub {
    /// `hub.toml` is outside the state folder, and is not reloaded by itself during a test.
    fn start(people: &str) -> Self {
        let id = &uuid::Uuid::now_v7().simple().to_string()[24..];
        let dir = PathBuf::from(format!("/tmp/ls-{id}"));
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        for key in ["hub.key", "laptop.key"] {
            let hex = MasterKey::generate().unwrap().encode_hex();
            std::fs::write(dir.join(key), hex.as_bytes()).unwrap();
        }
        // The Hub picks its port: one picked here could be taken before the Hub binds it.
        let toml = format!(
            "[hub]\nbind = \"127.0.0.1:0\"\nhot_reload_ms = 3600000\n{people}\n\
             [[routes]]\nkey = \"dev-api\"\nurl = \"https://api.example.com\"\n"
        );
        std::fs::write(dir.join("etc/hub.toml"), toml).unwrap();
        let mut process = Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(["hub", "serve", "--state-dir"])
            .arg(dir.join("state"))
            .arg("--config")
            .arg(dir.join("etc/hub.toml"))
            .arg("--master-key-file")
            .arg(dir.join("hub.key"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = process.stdout.take().unwrap();
        let mut hub = Self {
            dir,
            port: 0,
            process,
        };
        // Printed once it answers, `latch hub` commands included.
        let lines = BufReader::new(stdout).lines().take(3);
        let lines: Vec<String> = lines.map(Result::unwrap).collect();
        let address = lines.first().expect("the hub did not start");
        hub.port = address.rsplit(':').next().unwrap().parse().unwrap();
        hub
    }

    /// Runs `latch` as the laptop; `latch hub` commands go to this Hub.
    fn latch(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_latch"));
        cmd.args(args)
            .env("LATCH_HOME", self.dir.join("laptop"))
            .env("LATCH_MASTER_KEY_FILE", self.dir.join("laptop.key"));
        if args[0] == "hub" {
            cmd.arg("--state-dir").arg(self.dir.join("state"));
        }
        cmd.output().unwrap()
    }

    /// Pairs a laptop and returns what `latch up --json` printed.
    fn pair(&self, args: &[&str]) -> serde_json::Value {
        let slot = json(&self.latch(&[&["hub", "pair", "--json"], args].concat()));
        let target = format!("{}@localhost:{}", slot["code"].as_str().unwrap(), self.port);
        let cert = self.dir.join("state/hub-tls.crt");
        let cert = cert.to_str().unwrap();
        let up = [
            "up",
            &target,
            "--alias",
            "team",
            "--ca-cert",
            cert,
            "--json",
        ];
        json(&self.latch(&up))
    }

    fn add(&self, text: &str) {
        let path = self.dir.join("etc/hub.toml");
        let old = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, old + text).unwrap();
    }
}

fn json(out: &Output) -> serde_json::Value {
    assert!(out.status.success(), "{}", stderr(out));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn pairing_without_a_role_uses_the_one_in_hub_toml() {
    let hub = Hub::start(&format!("{ALICE}{BOB}"));
    assert_eq!(hub.pair(&["--subject", "alice"])["role"], "owner");
    // Pairing a second laptop keeps it too.
    assert_eq!(hub.pair(&["--subject", "alice"])["role"], "owner");
    assert_eq!(hub.pair(&["--subject", "bob"])["role"], "member");
    // A role that is given still wins.
    let bob = hub.pair(&["--subject", "bob", "--role", "admin"]);
    assert_eq!(bob["role"], "admin");
}

#[test]
fn a_person_not_in_hub_toml_is_refused_until_added() {
    let hub = Hub::start(ALICE);
    let refused = hub.latch(&["hub", "pair", "--subject", "bob", "--role", "member"]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let why = stderr(&refused);
    assert!(why.contains("'bob' is not in hub.toml"), "{why}");
    assert!(why.contains("[[members]]\nsubject = \"bob\"\n"), "{why}");

    // Adding them is enough: no reload and no restart.
    hub.add(BOB);
    let bob = hub.pair(&["--subject", "bob"]);
    assert_eq!(bob["routes"], serde_json::json!(["dev-api"]));

    // A mistake in the edit is named, and nobody pairs until it is put right.
    hub.add("[[members]]\nsubject = \n");
    for args in [
        &["--subject", "carol"][..],
        &["--subject", "alice"],
        &["--subject", "alice", "--role", "member"],
    ] {
        let broken = hub.latch(&[&["hub", "pair"], args].concat());
        assert_eq!(broken.status.code(), Some(1), "{args:?}: {broken:?}");
        assert!(stderr(&broken).contains("parse"), "{}", stderr(&broken));
    }
}

#[test]
fn someone_listed_twice_pairs_with_the_lower_role() {
    let entry = |role| format!("[[members]]\nsubject = \"bob\"\nrole = \"{role}\"\n");
    let bot = "[[bots]]\nsubject = \"bob\"\nowner = \"alice\"\n".to_owned();
    for twice in [
        entry("admin") + &entry("member"),
        entry("member") + &entry("admin"),
        entry("admin") + &bot,
    ] {
        let hub = Hub::start(&format!("{ALICE}{twice}"));
        assert_eq!(hub.pair(&["--subject", "bob"])["role"], "member", "{twice}");
    }
}

#[test]
fn pair_refuses_unknown_flags_and_missing_values() {
    let hub = Hub::start(ALICE);
    for (bad, why) in [
        (
            &["--subject", "alice", "--role=member"][..],
            "--role member",
        ),
        (&["--subject", "alice", "--rol", "member"], "'--rol'"),
        (&["--subject", "alice", "--role"], "--role needs a value"),
        (
            &["--subject", "alice", "--role", "--json"],
            "--role needs a value",
        ),
        (&["--subject", "alice", "member"], "'member'"),
        (&["--subject=alice"], "--subject alice"),
        (&["alice"], "'alice'"),
        (&[], "--subject <name> is required"),
    ] {
        let out = hub.latch(&[&["hub", "pair"], bad].concat());
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {out:?}");
        assert!(stderr(&out).contains(why), "{bad:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{bad:?} printed a code");
    }
}

#[test]
fn a_hub_that_lists_nobody_pairs_anyone_and_a_bot_needs_no_member_entry() {
    let hub = Hub::start("");
    assert_eq!(hub.pair(&["--subject", "bob"])["role"], "member");
    drop(hub);

    let bot = "[[bots]]\nsubject = \"ci-bot\"\nowner = \"alice\"\nroutes = [\"dev-api\"]\n";
    let hub = Hub::start(&format!("{ALICE}{bot}"));
    assert_eq!(hub.pair(&["--subject", "ci-bot"])["role"], "member");
}

fn saved(dir: &Path) -> bool {
    dir.join("laptop/hubs/child.sealed").exists()
}

#[test]
fn grant_refuses_unknown_flags_and_invalid_values() {
    let hub = Hub::start(&format!("{ALICE}{BOB}"));
    hub.pair(&["--subject", "bob"]);
    for (bad, why) in [
        (&["--readonly"][..], "--readonly"),
        (&["--read-only=true"], "--read-only takes no value"),
        (&["--readonly=true"], "'--readonly=true'\n"),
        (&["--routes", "dev-api"], "--routes"),
        (&["dev-api"], "dev-api"),
        (&["--route"], "--route"),
        (&["--budget"], "--budget"),
        (&["--budget", "--read-only"], "--budget"),
        (&["--budget=0.50"], "--budget 0.50"),
        (&["--ttl"], "--ttl"),
        (&["--ttl", "60s"], "60s"),
        (&["--ttl", "0"], "--ttl"),
        (&["--ttl", "-5"], "--ttl"),
        (&["--holder-pk"], "--holder-pk"),
    ] {
        let mut args = vec!["grant", "--hub", "team"];
        if bad[0] != "--holder-pk" {
            args.extend(["--save-as", "child"]);
        }
        let out = hub.latch(&[&args, bad].concat());
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(why), "{bad:?}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{bad:?} printed a grant");
        assert!(!saved(&hub.dir), "{bad:?} saved a grant");
    }
}

#[test]
fn every_documented_grant_flag_is_accepted() {
    let hub = Hub::start(&format!("{ALICE}{BOB}"));
    hub.pair(&["--subject", "bob"]);
    let grant = |args: &[&str]| json(&hub.latch(&[&["grant", "--hub", "team"], args].concat()));

    let all = grant(&[
        "--route",
        "dev-api",
        "--budget",
        "0.50",
        "--read-only",
        "--ttl",
        "3600",
        "--save-as",
        "child",
    ]);
    assert_eq!(all["routes"], serde_json::json!(["dev-api"]));
    assert!(saved(&hub.dir));
    // The key a VM made. In base64url it may start with a dash.
    let pk = "-Hh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg";
    let bound = grant(&["--route", "dev-api", "--ttl", "1800", "--holder-pk", pk]);
    assert!(bound.get("holder_seed_b64").is_none(), "{bound}");
    // With no limits given, and with a time longer than the laptop's own lease.
    grant(&[]);
    grant(&["--ttl", "18446744073709551615"]);
}
