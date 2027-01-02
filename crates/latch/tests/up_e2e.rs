#![allow(clippy::unwrap_used)]
//! Real-binary checks of `latch up` starting a daemon that is slow, or that cannot start.

use std::time::{Duration, Instant};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

/// Runs latch in the test's own folder, with no variable of the caller's but `PATH`. If a
/// command here ever does more than it should, it finds no daemon, Hub, key or browser of the
/// developer's.
fn latch(env: &Env, args: &[&str]) -> std::process::Output {
    let vars = |name: &str, dir: &str| (format!("LATCH_{name}"), env.tmp.join(dir));
    std::process::Command::new(env.bin)
        .args(args)
        .current_dir(&env.tmp)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LATCH_NO_OPEN", "1")
        .env("HOME", &env.tmp)
        .env("XDG_RUNTIME_DIR", &env.tmp)
        .env("TMPDIR", &env.tmp)
        .envs([
            vars("HOME", "s"),
            vars("MASTER_KEY_FILE", "k"),
            vars("HUB_DIR", "h"),
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

/// A daemon still starting after a few seconds, as on a busy machine, is waited for.
#[test]
fn up_waits_for_a_slow_daemon() {
    let env = Env::new();
    assert!(latch(&env, &["up"]).status.success());
    assert!(latch(&env, &["up", "--stop"]).status.success());
    // The daemon waits for this lock before it answers.
    let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
    db.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .unwrap();
    let held = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        drop(db);
    });
    let start = Instant::now();
    let up = latch(&env, &["up"]);
    assert!(up.status.success(), "{up:?}");
    assert!(start.elapsed() > Duration::from_secs(2), "it never waited");
    held.join().unwrap();
}

/// One that ends at once is not waited for as long, and says why.
#[test]
fn up_says_why_a_daemon_ended() {
    let env = Env::new();
    std::fs::create_dir_all(env.state.join("state.db")).unwrap();
    let start = Instant::now();
    let up = latch(&env, &["up"]);
    assert!(!up.status.success(), "{up:?}");
    assert!(start.elapsed() < Duration::from_secs(10), "{up:?}");
    let said = String::from_utf8_lossy(&up.stderr);
    assert!(said.contains("daemon failed to start: "), "{said}");
}

/// `latch up --help` prints the usage. Before, it started the daemon.
#[test]
fn up_help_starts_nothing() {
    let env = Env::new();
    for args in [
        &["up", "--help"][..],
        &["up", "-h"],
        &["up", "--foreground", "--help"],
        &["up", "--restart", "--help"],
    ] {
        only_prints_usage(&env, args, "Use credentials. Never hold them.");
    }
}

/// Nor does any other command do anything when asked for help.
#[test]
fn help_after_any_command_does_nothing() {
    let env = Env::new();
    for args in [
        &["revoke", "--help"][..],
        &["add", "demo", "--help"],
        &["import", "mcporter", "--help"],
        &["gate", "--help"],
        &["approve", "--help"],
        &["doctor", "--help"],
        &["top", "--help"],
        &["push", "team", "--help"],
        &["pull", "team", "--help"],
        &["backup", "out.latch", "--help"],
        &["restore", "in.latch", "--help"],
        &["receive", "123-456@127.0.0.1:1", "--help"],
        &["send", "--help"],
        &["mcp", "serve", "--help"],
        &["run", "--help"],
        &["run", "--budget", "1", "-h"],
    ] {
        only_prints_usage(&env, args, "Use credentials. Never hold them.");
    }
    for args in [
        &["hub", "init", "--help"][..],
        &["hub", "serve", "--help"],
        &["hub", "stop", "--help"],
        &["hub", "revoke", "alice", "--help"],
        &["hub", "install-service", "--help"],
    ] {
        only_prints_usage(&env, args, "hub init [--state-dir <dir>]");
    }

    for args in [&["nosuch", "--help"][..], &["hub", "nosuch", "--help"]] {
        let out = latch(&env, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("unknown"));
        assert_untouched(&env, args);
    }

    // A script may read what `oidc` prints, so there it is refused, with the usage on stderr.
    let issuer = ["--issuer", "https://id.example.com", "--key", "software"];
    let out = latch(
        &env,
        &[&["oidc", "init"][..], &issuer[..], &["--help"]].concat(),
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("oidc rotate --prepare"));
    assert_untouched(&env, &["oidc", "init"]);
}

/// `latch run` leaves its command's own `--help` alone, with or without `--`.
#[test]
fn help_reaches_the_command_that_run_starts() {
    let env = Env::new();
    let child = ["/bin/sh", "-c", "echo \"child got $1\"", "sh", "--help"];
    for args in [
        [&["run", "--"][..], &child].concat(),
        [&["run"][..], &child].concat(),
    ] {
        let out = latch(&env, &args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let said = String::from_utf8_lossy(&out.stdout);
        assert_eq!(said, "child got --help\n", "{args:?}: {out:?}");
    }
}

fn only_prints_usage(env: &Env, args: &[&str], usage: &str) {
    let out = latch(env, args);
    assert_untouched(env, args);
    assert!(out.status.success(), "{args:?}: {out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains(usage), "{args:?}: {out:?}");
}

/// A daemon, a key or a database would each leave a file in the home or beside it.
fn assert_untouched(env: &Env, args: &[&str]) {
    let left: Vec<_> = std::fs::read_dir(&env.tmp)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(left.is_empty(), "{args:?} made {left:?}");
}
