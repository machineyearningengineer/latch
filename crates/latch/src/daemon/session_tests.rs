#![allow(clippy::unwrap_used, clippy::panic)]
//! Event streams on a session's connection, against the real client.

use super::*;
use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::daemon::session_client::DaemonSession;

const RELAY: &str = include_str!("../../tests/fixtures/relay_events.py");

fn stream() -> DataRequest {
    DataRequest::StreamEvents {
        route: "relay".to_owned(),
        event: "browser.control".to_owned(),
        params: serde_json::json!({}),
    }
}

/// An open stream leaves the daemon idle: its updater can take the activity lock and replace
/// it. A request that runs does not.
#[tokio::test]
async fn an_open_stream_never_keeps_the_daemon_from_being_replaced() {
    // Short, for the socket's path.
    let root = std::path::PathBuf::from(format!("/tmp/lse-{}", uuid::Uuid::now_v7().simple()));
    let paths = StatePaths::from_root(root.clone(), None);
    paths.ensure_dirs().unwrap();
    std::fs::write(root.join("relay.py"), RELAY).unwrap();
    let config = format!(
        "[routes.relay]\nkind = \"stdio\"\ncommand = \"python3\"\nlifecycle = \"keep-alive\"\n\
         args = [\"{0}/relay.py\", \"{0}\"]\n",
        root.display()
    );
    std::fs::write(&paths.config_file, config).unwrap();
    let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
    let sock = root.join("s");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let lock = Arc::new(tokio::sync::RwLock::new(()));
    let activity = Arc::clone(&lock);
    let release = Arc::new(tokio::sync::Notify::new());
    let held = Arc::clone(&release);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let Ok(DataRequest::OpenSession {
            presenter, events, ..
        }) = serde_json::from_str(&line)
        else {
            panic!("{line}");
        };
        let opening = Opening {
            presenter,
            lease: None,
            routes: None,
            heartbeats: true,
            cancels: true,
            progress: true,
            returns: false,
            events,
        };
        let (_running, stop) = tokio::sync::watch::channel(false);
        let activity = Activity {
            opening: Arc::new(Arc::clone(&activity).try_read_owned().unwrap()),
            lock: activity,
            replies: Arc::default(),
            stop,
        };
        serve(reader, opening, router, activity, move |_, _| {
            let held = Arc::clone(&held);
            async move {
                held.notified().await;
                refused("done")
            }
        })
        .await;
    });
    let session = Arc::new(DaemonSession::open(sock, None).await.unwrap());
    let (notes, mut heard) = mpsc::channel(8);
    let streaming = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.stream(stream(), notes).await }
    });
    let first = tokio::time::timeout(Duration::from_secs(10), heard.recv()).await;
    assert_eq!(first.unwrap().unwrap().kind, "active");

    let calling = tokio::spawn(async move { session.request(DataRequest::ListRoutes).await });
    let busy = async {
        while lock.try_write().is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let busy = tokio::time::timeout(Duration::from_secs(5), busy).await;
    busy.expect("a running request holds the lock");
    release.notify_one();
    calling.await.unwrap().unwrap();
    let replaced = tokio::time::timeout(Duration::from_secs(5), lock.write()).await;
    assert!(replaced.is_ok(), "an open stream held the daemon's lock");
    assert!(!streaming.is_finished());
    streaming.abort();
    let _ = std::fs::remove_dir_all(root);
}

/// A waiting note the daemon has already sent names its gate, so the agent's own process,
/// which may still hold the note, drops it once the gate is decided.
#[tokio::test]
async fn a_relayed_waiting_note_is_stale_once_its_gate_is_decided() {
    use crate::pipe::mcp::progress::{self, Alive, Reporter};
    let root = std::path::PathBuf::from(format!("/tmp/lse-{}", uuid::Uuid::now_v7().simple()));
    let paths = StatePaths::from_root(root.clone(), None);
    paths.ensure_dirs().unwrap();
    let router = McpRouter::new(paths.clone(), MasterKey::generate().unwrap()).unwrap();
    let (sock, db) = (paths.data_sock.clone(), paths.db_file.clone());
    let store = crate::store::Store::open(&db).unwrap();
    store.test_lease([1; 16]).unwrap();
    let owner = store.ensure_local_owner(1).unwrap();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let daemon = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let Ok(DataRequest::OpenSession { presenter, .. }) = serde_json::from_str(&line) else {
            panic!("{line}");
        };
        let opening = Opening {
            presenter,
            lease: None,
            routes: None,
            heartbeats: true,
            cancels: true,
            progress: true,
            returns: false,
            events: false,
        };
        let lock = Arc::new(tokio::sync::RwLock::new(()));
        let (_running, stop) = tokio::sync::watch::channel(false);
        let activity = Activity {
            opening: Arc::new(Arc::clone(&lock).try_read_owned().unwrap()),
            lock,
            replies: Arc::default(),
            stop,
        };
        let gates = crate::gate::GateBroker::new(paths.db_file);
        serve(reader, opening, router, activity, move |_, _| {
            let gates = gates.clone();
            async move {
                let wait = Duration::from_secs(60);
                let _ = gates
                    .wait_for_approval([1; 16], "r", [2; 32], "x", wait)
                    .await;
                refused("decided")
            }
        })
        .await;
    });
    let session = DaemonSession::open(sock, None).await.unwrap();
    let (queue, mut queued) = mpsc::unbounded_channel::<Alive>();
    let reporter = Reporter::new(move |_, alive| queue.send(alive).unwrap());
    let calling = progress::scope(Some(reporter), session.request(DataRequest::ListRoutes));
    let deciding = async {
        let note = tokio::time::timeout(Duration::from_secs(10), queued.recv()).await;
        let note = note.unwrap().unwrap();
        assert!(note.holds());
        let gate = store.get_gate_by_lease_digest([1; 16], [2; 32]).unwrap();
        assert!(
            store
                .decide_gate(gate.unwrap().id, false, owner, 1)
                .unwrap()
        );
        assert!(!note.holds(), "a decided gate still said it waits");
    };
    let (reply, ()) = tokio::join!(calling, deciding);
    assert!(matches!(reply.unwrap(), DataResponse::Error { message, .. } if message == "decided"));
    daemon.abort();
    let _ = std::fs::remove_dir_all(root);
}

/// A daemon that predates events would close the session on a request it cannot read: it is
/// sent none, and the session's calls go on.
#[tokio::test]
async fn an_older_daemon_is_never_asked_for_events() {
    let sock = std::path::PathBuf::from(format!("/tmp/lse-{}", uuid::Uuid::now_v7().simple()));
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let daemon = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        lines.next_line().await.unwrap();
        let nonce = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let challenge = DataResponse::SessionChallenge { nonce };
        write_line(&mut write, &challenge).await.unwrap();
        lines.next_line().await.unwrap();
        let opened = r#"{"status":"session_opened","lease":"l","lease_id":"i","expires_at_ms":1,"heartbeats":true,"cancels":true,"progress":true}"#;
        write.write_all(opened.as_bytes()).await.unwrap();
        write.write_all(b"\n").await.unwrap();
        let first = lines.next_line().await.unwrap().unwrap();
        let call: SessionCall = serde_json::from_str(&first).unwrap();
        let reply = SessionReply {
            id: call.id,
            response: refused("answered"),
        };
        write_line(&mut write, &reply).await.unwrap();
        first
    });
    let session = DaemonSession::open(sock.clone(), None).await.unwrap();
    let (notes, _heard) = mpsc::channel(1);
    let reply = session.stream(stream(), notes).await.unwrap();
    assert!(
        matches!(reply, DataResponse::EventsRefused { .. }),
        "{reply:?}"
    );
    session.request(DataRequest::ListRoutes).await.unwrap();
    let first = daemon.await.unwrap();
    assert!(first.contains("list_routes"), "{first}");
    let _ = std::fs::remove_file(sock);
}
