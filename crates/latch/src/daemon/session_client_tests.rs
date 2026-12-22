use tokio::io::AsyncReadExt as _;

use super::*;

/// A request dropped while its line is written, as when the agent cancels it, leaves the
/// line whole; its cancel and later lines follow it.
#[tokio::test]
async fn a_line_dropped_while_written_is_written_whole() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let (_, write) = near.into_split();
    let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
    let writer = spawn_writer(write, pending);
    let long = vec![b'x'; 4 << 20];
    let (written, done) = oneshot::channel();
    writer.send((long.clone(), Some(written))).unwrap();
    // The caller stops waiting while the line is still being written.
    let waiting = tokio::spawn(done);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    waiting.abort();
    writer.send((b"\n{\"cancel\":1}\n".to_vec(), None)).unwrap();
    drop(writer);
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), long.len() + 14);
    assert!(got.ends_with(b"\n{\"cancel\":1}\n"));
}

/// A request dropped while its line waits for room on a full connection, not a byte of it
/// out, is never sent.
#[tokio::test]
async fn a_line_left_while_the_connection_is_full_is_never_sent() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let (_, write) = near.into_split();
    let mut filled = 0;
    let chunk = vec![b'f'; 1 << 16];
    while let Ok(n) = write.try_write(&chunk) {
        filled += n;
    }
    let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
    let writer = spawn_writer(write, pending);
    let (written, done) = oneshot::channel();
    writer.send((b"dropped\n".to_vec(), Some(written))).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    drop(done);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    writer.send((b"cancel\n".to_vec(), None)).unwrap();
    drop(writer);
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), filled + 7, "the dropped line went out");
    assert!(got.ends_with(b"fcancel\n"));
}

/// A flush answers once the lines before it are out, and leaves the connection open.
#[tokio::test]
async fn a_flush_leaves_the_connection_open() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let (_, write) = near.into_split();
    let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
    let writer = spawn_writer(write, Arc::clone(&pending));
    writer.send((b"before\n".to_vec(), None)).unwrap();
    let (written, done) = oneshot::channel();
    writer.send((Vec::new(), Some(written))).unwrap();
    assert!(done.await.unwrap().is_ok());
    writer.send((b"after\n".to_vec(), None)).unwrap();
    drop(writer);
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"before\nafter\n");
    assert!(lock(&pending).is_some(), "the flush ended the connection");
}

/// Plays the daemon for one session on `sock`: opens it, answers one request with `reply`,
/// and returns that request.
async fn answer_one(sock: &std::path::Path, reply: DataResponse) -> String {
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    lines.next_line().await.unwrap().unwrap();
    let nonce = URL_SAFE_NO_PAD.encode([0; 32]);
    let challenge = DataResponse::SessionChallenge { nonce };
    write_line(&mut write, &challenge).await.unwrap();
    lines.next_line().await.unwrap().unwrap();
    let opened = DataResponse::SessionOpened {
        lease: "lease".into(),
        lease_id: "id".into(),
        expires_at_ms: 0,
        heartbeats: true,
        cancels: true,
        progress: false,
        returns: false,
        events: false,
    };
    write_line(&mut write, &opened).await.unwrap();
    let request = lines.next_line().await.unwrap().unwrap();
    let reply = SessionReply {
        id: serde_json::from_str::<serde_json::Value>(&request).unwrap()["id"]
            .as_u64()
            .unwrap(),
        response: reply,
    };
    write_line(&mut write, &reply).await.unwrap();
    std::fs::remove_file(sock).unwrap();
    request
}

/// A request the daemon did not run, because it was restarting, goes to the next daemon,
/// however long that one takes to bind its socket.
#[tokio::test]
async fn a_request_refused_by_a_restarting_daemon_goes_to_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("data.sock");
    let at = sock.clone();
    let daemon = tokio::spawn(async move {
        let first = answer_one(&at, super::super::ipc::restarting()).await;
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let error = DataResponse::Error {
            code: "ran".into(),
            message: String::new(),
        };
        (first, answer_one(&at, error).await)
    });
    while !sock.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let session = DaemonSession::open(sock, None).await.unwrap();
    let reply = session.request(DataRequest::Ping).await.unwrap();
    assert!(matches!(reply, DataResponse::Error { code, .. } if code == "ran"));
    let (first, second) = daemon.await.unwrap();
    assert!(first.contains("ping") && second.contains("ping"));
}

/// A new session refused by a restarting daemon opens on the next one, however long the
/// first takes to stop.
#[tokio::test]
async fn a_session_opens_on_the_daemon_that_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("data.sock");
    let pid = std::process::id().to_string();
    std::fs::write(dir.path().join(crate::daemon::DAEMON_LOCK), pid).unwrap();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let at = sock.clone();
    let daemon = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        drop(listener);
        let mut stream = BufReader::new(stream);
        stream.read_line(&mut String::new()).await.unwrap();
        let refusal = super::super::ipc::restarting();
        write_line(&mut stream.into_inner().into_split().1, &refusal)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        std::fs::remove_file(&at).unwrap();
        answer_one(&at, super::super::ipc::restarting()).await
    });
    let session = DaemonSession::open(sock, None).await.unwrap();
    assert!(!session.was_told());
    daemon.abort();
}
