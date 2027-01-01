#![allow(clippy::unwrap_used)]
use super::*;
use tokio::net::UnixListener;

/// A daemon that reads the call and closes without a reply leaves its outcome unknown.
#[tokio::test]
async fn reply_lost_after_send_is_distinct_from_no_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("data.sock");
    assert!(matches!(
        send_data(&sock, &DataRequest::Ping).await,
        Err(IpcError::DaemonUnavailable)
    ));

    let listener = UnixListener::bind(&sock).unwrap();
    let daemon = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).await.unwrap();
        line
    });
    let err = send_data(&sock, &DataRequest::Ping).await.unwrap_err();
    assert!(matches!(err, IpcError::ReplyLost(_)), "{err}");
    assert!(err.after_send());
    assert!(daemon.await.unwrap().contains("\"ping\""));
    assert!(!IpcError::DaemonUnavailable.after_send());
}

/// A daemon that keeps saying it is working is waited for past the fixed limit, until it is
/// quiet; one that never says so gets only the limit.
// The simulated daemon and its timeouts must advance together even on a busy runner.
#[tokio::test(start_paused = true)]
async fn a_working_daemon_is_waited_for_past_the_fixed_limit() {
    let ms = Duration::from_millis;
    for (beats, replies) in [(true, true), (true, false), (false, true)] {
        let (near, mut far) = tokio::io::duplex(1024);
        let daemon = tokio::spawn(async move {
            for _ in 0..12 {
                tokio::time::sleep(ms(50)).await;
                if beats {
                    far.write_all(b"{\"working\":1}\n").await.unwrap();
                }
            }
            if replies {
                let _ = far.write_all(b"{\"status\":\"pong\"}\n").await;
            }
            std::future::pending::<()>().await;
        });
        let start = tokio::time::Instant::now();
        let got = reply_line(&mut BufReader::new(near), ms(300), ms(400)).await;
        let elapsed = start.elapsed();
        if beats && replies {
            assert!(elapsed >= ms(600));
            assert_eq!(got.unwrap(), "{\"status\":\"pong\"}\n");
        } else {
            assert!(matches!(got, Err(IpcError::Timeout)), "{got:?}");
            let expected = if beats { 1_000 } else { 300 };
            assert!((expected..expected + 50).contains(&elapsed.as_millis()));
        }
        daemon.abort();
    }
}

/// Requests ask for beats in a field an older daemon ignores.
#[test]
fn an_older_daemon_reads_a_request_that_asks_for_beats() {
    let req = DataRequest::ListRoutes;
    let line = serde_json::to_string(&Asked {
        beats: true,
        req: &req,
    })
    .unwrap();
    assert!(asked_for_beats(&line), "{line}");
    assert!(serde_json::from_str::<DataRequest>(&line).is_ok(), "{line}");
    assert!(!asked_for_beats(&serde_json::to_string(&req).unwrap()));
}

/// A reply cut off mid-line is lost too, not a plain decode error.
#[tokio::test]
async fn truncated_reply_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("data.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        reader
            .get_mut()
            .write_all(br#"{"status":"call_result","result":{"con"#)
            .await
            .unwrap();
    });
    let call = DataRequest::CallTool {
        listed_as: None,
        route: "demo".into(),
        tool: "write".into(),
        arguments: serde_json::json!({}),
        acp_session: None,
        selection: None,
    };
    let err = send_data(&sock, &call).await.unwrap_err();
    assert!(matches!(err, IpcError::ReplyLost(_)), "{err}");
    assert!(err.after_send());
}

/// An older daemon's result with no `content` list is no answer, whatever its `isError`.
#[tokio::test]
async fn an_unusable_relayed_result_is_lost() {
    for result in [
        r#"{}"#,
        r#"{"content":null}"#,
        r#"{"content":{},"isError":false}"#,
        r#"{"content":[null]}"#,
        r#"{"content":[{"text":"no type"}]}"#,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("data.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let reply = format!("{{\"status\":\"call_result\",\"result\":{result}}}\n");
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
        });
        let call = DataRequest::CallTool {
            listed_as: None,
            route: "demo".into(),
            tool: "write".into(),
            arguments: serde_json::json!({}),
            acp_session: None,
            selection: None,
        };
        let err = send_data(&sock, &call).await.unwrap_err();
        assert!(matches!(err, IpcError::ReplyLost(_)), "{result}: {err}");
    }
}

/// A daemon between two builds refuses connections for a while: its process lives and its
/// socket stays. Requests wait for it. One that crashed is reported missing at once.
#[tokio::test]
async fn a_request_waits_for_a_daemon_between_builds() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("data.sock");
    // Leave a stale socket without listening. A concurrently spawned child can
    // otherwise keep a listener alive after we drop it (see #108).
    tokio::net::UnixSocket::new_stream()
        .unwrap()
        .bind(&sock)
        .unwrap();
    let start = Instant::now();
    let crashed = send_data(&sock, &DataRequest::Ping).await;
    assert!(matches!(crashed, Err(IpcError::DaemonUnavailable)));
    assert!(start.elapsed() < Duration::from_millis(90));

    let lock = dir.path().join(super::super::DAEMON_LOCK);
    std::fs::write(lock, std::process::id().to_string()).unwrap();
    let at = sock.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        std::fs::remove_file(&at).unwrap();
        let listener = UnixListener::bind(&at).unwrap();
        for reply in [restarting(), DataResponse::Routes { routes: Vec::new() }] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader.read_line(&mut String::new()).await.unwrap();
            let line = serde_json::to_string(&reply).unwrap() + "\n";
            reader.get_mut().write_all(line.as_bytes()).await.unwrap();
        }
    });
    let reply = send_data(&sock, &DataRequest::Ping).await.unwrap();
    assert!(matches!(reply, DataResponse::Routes { .. }), "{reply:?}");

    // Told that it restarts, clients wait long, but not for one that died on the way.
    let mut returning = Returning::new();
    returning.told();
    returning.since -= RESTART_GAP * 2;
    assert!(returning.wait(&sock).await);
    std::fs::write(dir.path().join(super::super::DAEMON_LOCK), "").unwrap();
    let start = Instant::now();
    while returning.wait(&sock).await {}
    assert!(start.elapsed() < RESTART_GAP * 2);
}
