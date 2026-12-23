#![allow(clippy::unwrap_used)]
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;

use super::*;

const TICK: Duration = Duration::from_millis(50);

fn open_connection() -> Pending {
    Arc::new(Mutex::new(Some(HashMap::new())))
}

/// Queues `line` as a request.
async fn send(writer: &Writer, line: &[u8]) -> (oneshot::Receiver<std::io::Result<()>>, Started) {
    let started = Started::default();
    let room = writer.room(line.len()).await.ok().unwrap();
    (writer.send(line.to_vec(), room, started.clone()), started)
}

/// Fills the connection until it takes no more, as when the daemon has stopped reading.
fn fill(write: &OwnedWriteHalf) -> usize {
    let mut filled = 0;
    let chunk = vec![b'f'; 1 << 16];
    while let Ok(n) = write.try_write(&chunk) {
        filled += n;
    }
    filled
}

/// A request dropped while its line is written, as when the agent cancels it, leaves the
/// line whole; its cancel and later lines follow it.
#[tokio::test]
async fn a_line_dropped_while_written_is_written_whole() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let writer = Writer::spawn(near.into_split().1, open_connection());
    let long = vec![b'x'; 4 << 20];
    let (done, started) = send(&writer, &long).await;
    // The caller stops waiting while the line is still being written.
    tokio::time::sleep(TICK).await;
    drop(done);
    writer.control(b"\n{\"cancel\":1}\n".to_vec(), Some(started));
    drop(writer);
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), long.len() + 14);
    assert!(got.ends_with(b"\n{\"cancel\":1}\n"));
}

/// A request dropped while its line waits for room on a full connection, not a byte of it
/// out, is never sent, and neither is its cancel.
#[tokio::test]
async fn a_line_left_while_the_connection_is_full_is_never_sent() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let (_, write) = near.into_split();
    let filled = fill(&write);
    let writer = Writer::spawn(write, open_connection());
    let (done, started) = send(&writer, b"dropped\n").await;
    tokio::time::sleep(TICK).await;
    drop(done);
    writer.control(b"its cancel\n".to_vec(), Some(started));
    let (_next, _) = send(&writer, b"next\n").await;
    drop(writer);
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(
        got.len(),
        filled + 5,
        "the dropped line or its cancel went out"
    );
    assert!(got.ends_with(b"fnext\n"));
}

/// A flush answers once the lines before it are out, and leaves the connection open.
#[tokio::test]
async fn a_flush_leaves_the_connection_open() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let pending = open_connection();
    let writer = Writer::spawn(near.into_split().1, Arc::clone(&pending));
    writer.control(b"before\n".to_vec(), None);
    writer.flush().await;
    writer.control(b"after\n".to_vec(), None);
    drop(writer);
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"before\nafter\n");
    assert!(lock(&pending).is_some(), "the flush ended the connection");
}

/// While the daemon does not read, requests the agent cancels and sends again hold no more
/// than the queue's bytes. Once it reads, it gets the one that began, that one's cancel, and
/// what was sent next.
#[tokio::test]
async fn cancelled_requests_never_outgrow_the_queue() {
    const KIB: usize = 1 << 10;
    let (near, mut far) = UnixStream::pair().unwrap();
    let writer = Writer::spawn_with(
        near.into_split().1,
        open_connection(),
        1024 * KIB,
        CONTROL_BYTES,
    );
    // More than the socket takes, so it is still being written.
    let long = [vec![b'x'; 900 * KIB], b"\n".to_vec()].concat();
    let (done, started) = send(&writer, &long).await;
    tokio::time::sleep(TICK).await;
    assert!(started.get());
    drop(done);
    writer.control(b"cancel first\n".to_vec(), Some(started));
    let mut queued = 0;
    for _ in 0..128 {
        let line = [vec![b'y'; 60 * KIB], b"\n".to_vec()].concat();
        let sending = tokio::time::timeout(Duration::from_millis(5), send(&writer, &line));
        if let Ok((done, started)) = sending.await {
            queued += 1;
            drop(done);
            writer.control(b"cancel other\n".to_vec(), Some(started));
        }
    }
    assert_eq!(queued, 2, "requests held past the queue's bytes");
    let reading = tokio::spawn(async move {
        let mut got = Vec::new();
        far.read_to_end(&mut got).await.unwrap();
        got
    });
    // Room comes back as the daemon reads.
    let (done, _) = send(&writer, b"next\n").await;
    done.await.unwrap().unwrap();
    drop(writer);
    let got = reading.await.unwrap();
    let rest = &got[long.len()..];
    assert_eq!(String::from_utf8_lossy(rest), "cancel first\nnext\n");
}

/// A daemon that reads nothing while cancels pile up loses the connection: each request
/// waiting on it, for a reply or for room, learns that.
#[tokio::test]
async fn a_queue_full_of_cancels_ends_the_connection() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let (_, write) = near.into_split();
    let filled = fill(&write);
    let pending = open_connection();
    let writer = Writer::spawn_with(write, Arc::clone(&pending), 8, 32);
    let (waiting, _) = send(&writer, b"waiting\n").await;
    tokio::time::sleep(TICK).await;
    writer.control(vec![b'c'; 32], None);
    assert!(lock(&pending).is_some());
    let (room, ()) = tokio::join!(writer.room(8), async {
        writer.control(vec![b'c'; 1], None);
    });
    assert!(room.is_err() && lock(&pending).is_none());
    assert!(waiting.await.is_err(), "none of it was written");
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), filled);
}
