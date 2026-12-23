//! Writes an agent session's lines to the daemon, in the order queued, from a task that owns
//! the socket: a request dropped while its line is written never leaves half a line for the
//! next.
//!
//! The queue is bounded in bytes, so a daemon that stops reading holds later requests back
//! instead of filling this process's memory, however many the agent cancels and sends again.
//! Cancels have room of their own and never wait. When even that is full, the connection ends.

use std::sync::Arc;

use tokio::io::AsyncWriteExt as _;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use super::session_client::{Pending, lock};
use crate::pipe::mcp::stdio::io::{Started, Unsent, start_write};

/// Most bytes of requests queued at once: one of the longest the daemon reads, or many short.
const QUEUE_BYTES: usize = 16 << 20;

/// Most bytes of cancels queued at once: thousands of them.
const CONTROL_BYTES: usize = 64 << 10;

struct Frame {
    /// Empty for a flush, which is answered once every line before it is out.
    line: Vec<u8>,
    written: Option<oneshot::Sender<std::io::Result<()>>>,
    /// Set once a byte of the line went out.
    started: Started,
    /// For a cancel: written only if the request it cancels started.
    after: Option<Started>,
    _held: Option<OwnedSemaphorePermit>,
}

/// Room in the queue for one request.
pub(super) struct Room(OwnedSemaphorePermit);

/// The connection has ended.
pub(super) struct Ended;

pub(super) struct Writer {
    tx: mpsc::UnboundedSender<Frame>,
    queued: Arc<Semaphore>,
    control: Arc<Semaphore>,
    budget: usize,
    pending: Pending,
    /// True once the connection is over, whatever is still being written.
    over: Arc<watch::Sender<bool>>,
}

impl Writer {
    /// Once a line fails, the connection is over: every request in `pending` learns its reply is
    /// lost, and no later line is written.
    pub(super) fn spawn(write: OwnedWriteHalf, pending: Pending) -> Self {
        Self::spawn_with(write, pending, QUEUE_BYTES, CONTROL_BYTES)
    }

    pub(super) fn spawn_with(
        write: OwnedWriteHalf,
        pending: Pending,
        budget: usize,
        control: usize,
    ) -> Self {
        let (tx, frames) = mpsc::unbounded_channel();
        let queued = Arc::new(Semaphore::new(budget));
        let over = Arc::new(watch::Sender::new(false));
        tokio::spawn({
            let (pending, queued) = (Arc::clone(&pending), Arc::clone(&queued));
            let mut ended = over.subscribe();
            async move {
                tokio::select! {
                    biased;
                    () = async {
                        // A writer that is dropped still writes what is queued.
                        if ended.wait_for(|over| *over).await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                    () = write_frames(write, frames, &pending) => {}
                }
                // Requests waiting for room learn that there will be none.
                queued.close();
            }
        });
        Self {
            tx,
            queued,
            control: Arc::new(Semaphore::new(control)),
            budget,
            pending,
            over,
        }
    }

    /// Waits for room to queue a request of `len` bytes.
    pub(super) async fn room(&self, len: usize) -> Result<Room, Ended> {
        let bytes = u32::try_from(len.min(self.budget)).unwrap_or(u32::MAX);
        let held = Arc::clone(&self.queued).acquire_many_owned(bytes).await;
        held.map(Room).map_err(|_| Ended)
    }

    /// Queues a request. The receiver learns whether it was written, or is dropped if none of
    /// it was; a receiver dropped before a byte went out takes the request back. `started` is
    /// set once a byte is out.
    pub(super) fn send(
        &self,
        line: Vec<u8>,
        room: Room,
        started: Started,
    ) -> oneshot::Receiver<std::io::Result<()>> {
        let (written, done) = oneshot::channel();
        let _ = self.tx.send(Frame {
            line,
            written: Some(written),
            started,
            after: None,
            _held: Some(room.0),
        });
        done
    }

    /// Queues a line of the session's own without waiting for it. A cancel goes `after` the
    /// request it names, and only if that one started. Without room for it, the daemon has long
    /// stopped reading: the connection ends.
    pub(super) fn control(&self, line: Vec<u8>, after: Option<Started>) {
        let bytes = u32::try_from(line.len()).unwrap_or(u32::MAX);
        let Ok(held) = Arc::clone(&self.control).try_acquire_many_owned(bytes) else {
            lock(&self.pending).take();
            self.over.send_replace(true);
            return;
        };
        let _ = self.tx.send(Frame {
            line,
            written: None,
            started: Started::default(),
            after,
            _held: Some(held),
        });
    }

    /// Waits until every line queued so far is out or taken back.
    pub(super) async fn flush(&self) {
        let (written, done) = oneshot::channel();
        let _ = self.tx.send(Frame {
            line: Vec::new(),
            written: Some(written),
            started: Started::default(),
            after: None,
            _held: None,
        });
        let _ = done.await;
    }
}

async fn write_frames(
    mut write: OwnedWriteHalf,
    mut frames: mpsc::UnboundedReceiver<Frame>,
    pending: &Pending,
) {
    while let Some(mut frame) = frames.recv().await {
        // The connection has ended: this line and every later one are never written.
        if lock(pending).is_none() {
            return;
        }
        if frame.after.as_ref().is_some_and(|request| !request.get()) {
            continue;
        }
        if frame.line.is_empty() {
            if let Some(written) = frame.written {
                let _ = written.send(Ok(()));
            }
            continue;
        }
        let always = || Ok::<(), std::convert::Infallible>(());
        let gone = async {
            match frame.written.as_mut() {
                Some(caller) => caller.closed().await,
                None => std::future::pending().await,
            }
        };
        let first =
            match start_write(&mut write, &frame.line, gone, always, Some(&frame.started)).await {
                Ok(first) => first,
                // Its request was dropped before a byte of it went out: it is never sent.
                Err(Unsent::Left) => continue,
                Err(Unsent::Refused(never)) => match never {},
            };
        // A byte is in: the rest of the line follows, whoever still waits for it.
        let res = async {
            let n = first?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            write.write_all(&frame.line[n..]).await?;
            write.flush().await
        }
        .await;
        let failed = res.is_err();
        if let Some(written) = frame.written {
            let _ = written.send(res);
        }
        if failed {
            lock(pending).take();
            return;
        }
    }
}

#[cfg(test)]
#[path = "session_writer_tests.rs"]
mod tests;
