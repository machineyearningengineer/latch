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

/// Sets its flag when dropped, as the call it stands for is.
struct Dropped(Arc<std::sync::atomic::AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A session whose client end is a plain socket. `held` answers every `ping` once told to;
/// any other request runs until it is stopped, which sets `stopped`.
struct Raw {
    client: UnixStream,
    held: Arc<tokio::sync::Notify>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
    serving: tokio::task::JoinHandle<()>,
    _running: watch::Sender<bool>,
    _root: tempfile::TempDir,
}

impl Raw {
    async fn open() -> Self {
        let root = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(root.path().to_owned(), None);
        paths.ensure_dirs().unwrap();
        let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
        let key = crate::pipe::mcp::session::SessionKey::generate().unwrap();
        let opening = Opening {
            presenter: crate::pipe::mcp::session::encode_presenter(&key.public()),
            lease: None,
            routes: None,
            heartbeats: false,
            cancels: true,
            progress: false,
            returns: false,
            events: false,
        };
        let lock = Arc::new(tokio::sync::RwLock::new(()));
        let (running, stop) = watch::channel(false);
        let activity = Activity {
            opening: Arc::new(Arc::clone(&lock).try_read_owned().unwrap()),
            lock,
            replies: Arc::default(),
            stop,
        };
        let held = Arc::new(tokio::sync::Notify::new());
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (hold, stops) = (Arc::clone(&held), Arc::clone(&stopped));
        let (mut client, far) = UnixStream::pair().unwrap();
        let serving = tokio::spawn(serve(
            BufReader::new(far),
            opening,
            router,
            activity,
            move |request, _| {
                let (hold, stops) = (Arc::clone(&hold), Arc::clone(&stops));
                async move {
                    if matches!(request, DataRequest::Ping) {
                        hold.notified().await;
                        return refused("done");
                    }
                    let _call = Dropped(stops);
                    std::future::pending().await
                }
            },
        ));
        let mut lines = BufReader::new(&mut client).lines();
        let challenge = lines.next_line().await.unwrap().unwrap();
        let Ok(DataResponse::SessionChallenge { nonce }) = serde_json::from_str(&challenge) else {
            panic!("{challenge}");
        };
        let nonce = URL_SAFE_NO_PAD.decode(nonce).unwrap().try_into().unwrap();
        let signature = key.prove(&nonce, None);
        let proof = serde_json::to_string(&SessionProof { signature }).unwrap() + "\n";
        lines.get_mut().write_all(proof.as_bytes()).await.unwrap();
        let opened = lines.next_line().await.unwrap().unwrap();
        assert!(opened.contains("session_opened"), "{opened}");
        drop(lines);
        Self {
            client,
            held,
            stopped,
            serving,
            _running: running,
            _root: root,
        }
    }

    fn stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn request(id: u64, op: &str) -> Vec<u8> {
    format!("{{\"id\":{id},\"request\":{{\"op\":\"{op}\"}}}}\n").into_bytes()
}

/// A session that sends far more than it may at once, and reads, is told so for each and stays
/// open.
#[tokio::test]
async fn a_burst_past_the_limit_is_refused_not_closed() {
    let mut raw = Raw::open().await;
    let burst: Vec<u8> = (0..400).flat_map(|id| request(id, "list_routes")).collect();
    let (read, mut write) = raw.client.split();
    let mut lines = BufReader::new(read).lines();
    let refusals = async {
        for _ in 0..400 - MAX_IN_FLIGHT {
            let line = lines.next_line().await.unwrap().unwrap();
            assert!(line.contains("too_many_requests"), "{line}");
        }
    };
    let both = async { tokio::join!(write.write_all(&burst), refusals).0 };
    let both = tokio::time::timeout(Duration::from_secs(10), both).await;
    both.expect("a refusal was lost").unwrap();
    assert!(!raw.serving.is_finished() && !raw.stopped());
}

/// A session that sends more than it may and reads none of the refusals is closed: what it had
/// running stops, and nothing waits for it to read.
#[tokio::test]
async fn a_session_that_stops_reading_is_closed_with_its_requests() {
    let mut raw = Raw::open().await;
    raw.client
        .write_all(&request(0, "list_routes"))
        .await
        .unwrap();
    // It runs before the rest arrive.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let closed = async {
        for id in 1.. {
            if raw
                .client
                .write_all(&request(id, "list_routes"))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    let closed = tokio::time::timeout(Duration::from_secs(10), closed).await;
    assert!(closed.is_ok(), "the session was not closed");
    let ended = tokio::time::timeout(Duration::from_secs(5), &mut raw.serving).await;
    assert!(ended.is_ok(), "the daemon still waits for the session");
    let stopped = async {
        while !raw.stopped() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let stopped = tokio::time::timeout(Duration::from_secs(5), stopped).await;
    assert!(stopped.is_ok(), "its requests ran on");
}

/// A cancel written just before the session hangs up is read, even when a reply finds the
/// session gone first. A call written there never runs.
#[tokio::test]
async fn a_cancel_sent_before_a_hang_up_is_read() {
    for _ in 0..20 {
        let mut raw = Raw::open().await;
        raw.client
            .write_all(&request(1, "list_routes"))
            .await
            .unwrap();
        raw.client.write_all(&request(2, "ping")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        // In one step of this runtime: the reply and the cancel are both there next time the
        // session looks.
        raw.client.try_write(b"{\"cancel\":1}\n").unwrap();
        let (gone, _) = UnixStream::pair().unwrap();
        drop(std::mem::replace(&mut raw.client, gone));
        raw.held.notify_one();
        let ended = tokio::time::timeout(Duration::from_secs(5), &mut raw.serving).await;
        assert!(ended.is_ok());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(raw.stopped(), "the cancel was lost");
    }
}
