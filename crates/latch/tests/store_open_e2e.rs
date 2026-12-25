#![allow(clippy::unwrap_used)]
//! The daemon and the Hub keep their store open while they run. SQLite syncs a store to disk when
//! its last connection closes, with every other opener locked out: when each request opened and
//! closed the only one, a slow disk made calls fail with "database is locked".

use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// SQLite removes the write-ahead log when the last connection closes, so between requests it is
/// there only while one is kept open.
fn stays_open(db: &Path) {
    let log = db.with_file_name("state.db-wal");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(1) {
        assert!(log.exists(), "the store was closed between requests");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_running_daemon_keeps_its_store_open() {
    let home = tempfile::Builder::new()
        .prefix("lo-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = home.path();
    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_latch"))
            .args(["up", "--foreground"])
            .env("LATCH_HOME", root)
            .env("LATCH_MASTER_KEY_FILE", root.join("key"))
            .env("LATCH_HTTP_PORT", "0")
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while !root.join("data.sock").exists() {
        assert!(start.elapsed() < Duration::from_secs(40), "never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    stays_open(&root.join("state.db"));
}

#[test]
fn a_running_hub_keeps_its_store_open() {
    let dir = tempfile::tempdir().unwrap();
    let (key, config) = (dir.path().join("master.key"), dir.path().join("hub.toml"));
    let master = latch::custody::crypto::MasterKey::generate().unwrap();
    std::fs::write(&key, master.encode_hex().as_bytes()).unwrap();
    std::fs::write(&config, "[hub]\nbind = \"127.0.0.1:0\"\n").unwrap();
    let hub = latch::hub::state::HubState::init(dir.path().join("state"), config, Some(&key));
    stays_open(&hub.unwrap().db_path);
}
