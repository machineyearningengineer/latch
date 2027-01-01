#![allow(clippy::unwrap_used, clippy::panic)]
//! A daemon that stops first stores the audit records of its last calls. The writes are counted
//! for the whole process, so this has one of its own: no other test's write can be the one that
//! the daemon waits for.

use std::path::Path;
use std::time::{Duration, Instant};

use latch::config::StatePaths;
use latch::daemon::ipc::{CtlRequest, DataRequest, send_ctl, send_data};
use latch::daemon::run_daemon;
use latch::store::Store;

#[path = "support/held_store.rs"]
mod held_store;
use held_store::Held;

const PORT: &str = "LATCH_HTTP_PORT";

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let start = Instant::now();
    while !done().await {
        assert!(start.elapsed() < Duration::from_secs(20), "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn recorded(db: &Path) -> usize {
    let events = Store::open(db).unwrap().list_recent_events(9).unwrap();
    events.len()
}

#[test]
fn a_daemon_that_stops_stores_an_audit_record_first() {
    if std::env::var(PORT).is_ok_and(|port| port == "0") {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        return runtime.block_on(stops_while_a_record_waits());
    }
    // Again, with any free port: the default one may be in use.
    let mut this = std::process::Command::new(std::env::current_exe().unwrap());
    this.args([
        "--exact",
        "a_daemon_that_stops_stores_an_audit_record_first",
    ]);
    let out = this.env(PORT, "0").output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

async fn stops_while_a_record_waits() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("s");
    let paths = StatePaths::from_root(root.clone(), Some(dir.path().join("k")));
    paths.ensure_dirs().unwrap();
    let server = include_str!("fixtures/held_server.py");
    std::fs::write(root.join("server.py"), server).unwrap();
    let at = root.display();
    let route = format!(
        "[routes.slow]\nkind = \"stdio\"\ncommand = \"python3\"\nargs = [\"{at}/server.py\", \"{at}\"]\n"
    );
    std::fs::write(&paths.config_file, route).unwrap();
    std::fs::write(root.join("hold-last"), "").unwrap();

    let daemon = tokio::spawn(run_daemon(paths.clone()));
    let ping = async || send_ctl(&paths.ctl_sock, &CtlRequest::Ping).await.is_ok();
    until("the daemon answers", ping).await;
    let sock = paths.data_sock.clone();
    let call = DataRequest::CallTool {
        selection: None,
        listed_as: None,
        acp_session: None,
        route: "slow".to_owned(),
        tool: "ping".to_owned(),
        arguments: serde_json::json!({ "name": "last" }),
    };
    let _call = tokio::spawn(async move { send_data(&sock, &call).await });
    let log = || std::fs::read_to_string(root.join("log")).unwrap_or_default();
    until("the call runs", async || log().contains("held last")).await;
    assert_eq!(recorded(&paths.db_file), 0);

    let held = Held::new(&paths.db_file);
    // Answered now, the call has a record to write.
    std::fs::remove_file(root.join("hold-last")).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ctl = paths.ctl_sock.clone();
    let _stop = tokio::spawn(async move { send_ctl(&ctl, &CtlRequest::Shutdown).await });
    // The last thing that it does before it waits for what is being written.
    until("the daemon stops", async || !paths.data_sock.exists()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!daemon.is_finished(), "it did not wait for the record");
    drop(held);
    let stopped = tokio::time::timeout(Duration::from_secs(10), daemon).await;
    stopped.unwrap().unwrap().unwrap();
    assert_eq!(recorded(&paths.db_file), 1);
}
