#![allow(clippy::unwrap_used)]
//! Real-binary checks of `latch up` starting a daemon that is slow, or that cannot start.

use std::time::{Duration, Instant};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

/// A daemon still starting after a few seconds, as on a busy machine, is waited for.
#[test]
fn up_waits_for_a_slow_daemon() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    assert!(env.run(&["up", "--stop"]).status.success());
    // The daemon waits for this lock before it answers.
    let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
    db.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .unwrap();
    let held = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        drop(db);
    });
    let start = Instant::now();
    let up = env.run(&["up"]);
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
    let up = env.run(&["up"]);
    assert!(!up.status.success(), "{up:?}");
    assert!(start.elapsed() < Duration::from_secs(10), "{up:?}");
    let said = String::from_utf8_lossy(&up.stderr);
    assert!(said.contains("daemon failed to start: "), "{said}");
}
