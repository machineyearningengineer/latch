//! A stdio child's pipes, safe to drop a caller at any await: a line is written whole or not at
//! all, and a line half read stays for the next reader.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::pipe::mcp::McpError;

/// Checks again, just before a line starts out, that its call may still be sent.
pub(super) type Recheck = Box<dyn Fn() -> Result<(), McpError> + Send + Sync>;

/// Most bytes of requests queued for one child at once. A child that stops reading holds every
/// later request at the queue, not in memory.
const QUEUE_BYTES: usize = 16 << 20;

/// How often a line waiting for room in the pipe checks again that its call may be sent.
const RECHECK_EVERY: Duration = Duration::from_secs(1);

struct Frame {
    line: Vec<u8>,
    written: Option<oneshot::Sender<Result<(), McpError>>>,
    recheck: Option<Recheck>,
    _queued: Option<OwnedSemaphorePermit>,
}

/// The child's stdin, written by a task of its own in the order lines are queued. A caller
/// dropped while its line is written leaves the line whole; one dropped before a byte of its
/// line went out sends none of it. A line queued without the process lock, as a cancel is,
/// still goes out before any line queued after it.
#[derive(Clone)]
pub(super) struct Stdin {
    tx: mpsc::UnboundedSender<Frame>,
    queued: Arc<Semaphore>,
    budget: usize,
}

impl Stdin {
    pub(super) fn spawn<W: AsyncWrite + Unpin + Send + 'static>(stdin: W) -> Self {
        Self::spawn_with(stdin, QUEUE_BYTES)
    }

    fn spawn_with<W: AsyncWrite + Unpin + Send + 'static>(mut stdin: W, budget: usize) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<Frame>();
        tokio::spawn(async move {
            while let Some(mut frame) = rx.recv().await {
                let first = match frame.written.as_mut() {
                    Some(caller) => {
                        let left = left(caller, frame.recheck.as_ref());
                        match start_write(&mut stdin, &frame.line, left).await {
                            Ok(first) => first,
                            // Its caller stopped waiting before a byte went out, as a cancelled
                            // call does: it is never sent.
                            Err(None) => continue,
                            // Its session ended while it waited: it is never sent.
                            Err(Some(refused)) => {
                                if let Some(caller) = frame.written.take() {
                                    let _ = caller.send(Err(refused));
                                }
                                continue;
                            }
                        }
                    }
                    None => match start_write(
                        &mut stdin,
                        &frame.line,
                        std::future::pending::<std::convert::Infallible>(),
                    )
                    .await
                    {
                        Ok(first) => first,
                        Err(never) => match never {},
                    },
                };
                let res = match first {
                    Ok(0) => Err(McpError::Process("stdin closed".to_owned())),
                    Ok(n) => write_rest(&mut stdin, &frame.line, n).await,
                    Err(e) => Err(McpError::Process(format!("stdin write failed: {e}"))),
                };
                let failed = res.is_err();
                if let Some(written) = frame.written {
                    let _ = written.send(res);
                }
                // Nothing after a failed line is written: those callers learn none of theirs was.
                if failed {
                    break;
                }
            }
        });
        Self {
            tx,
            queued: Arc::new(Semaphore::new(budget)),
            budget,
        }
    }

    /// Writes `line` and waits until it is written. A line that never started is `Process`, or
    /// what `recheck` returned if it refused the line before it started.
    pub(super) async fn write(
        &self,
        line: Vec<u8>,
        recheck: Option<Recheck>,
    ) -> Result<(), McpError> {
        let unsent = || McpError::Process("stdin closed".to_owned());
        let bytes = u32::try_from(line.len().min(self.budget)).unwrap_or(u32::MAX);
        let queued = Arc::clone(&self.queued)
            .acquire_many_owned(bytes)
            .await
            .map_err(|_| unsent())?;
        let (written, done) = oneshot::channel();
        self.tx
            .send(Frame {
                line,
                written: Some(written),
                recheck,
                _queued: Some(queued),
            })
            .map_err(|_| unsent())?;
        done.await.map_err(|_| unsent())?
    }

    /// Queues `line` without waiting for it.
    pub(super) fn queue(&self, line: Vec<u8>) {
        let _ = self.tx.send(Frame {
            line,
            written: None,
            recheck: None,
            _queued: None,
        });
    }
}

/// Ends once the caller stops waiting (None) or its call may no longer be sent (the refusal).
async fn left(
    caller: &mut oneshot::Sender<Result<(), McpError>>,
    recheck: Option<&Recheck>,
) -> Option<McpError> {
    let refused = || recheck.and_then(|check| check().err());
    if caller.is_closed() {
        return None;
    }
    if let Some(refused) = refused() {
        return Some(refused);
    }
    loop {
        tokio::select! {
            () = caller.closed() => return None,
            () = tokio::time::sleep(RECHECK_EVERY) => {
                if let Some(refused) = refused() {
                    return Some(refused);
                }
            }
        }
    }
}

/// Starts writing `line`, unless `gone` ends first, in which case not a byte of it went out.
/// Once this returns a count, a byte is in and the rest of the line must follow.
pub(crate) async fn start_write<W: AsyncWrite + Unpin, G>(
    w: &mut W,
    line: &[u8],
    gone: impl Future<Output = G>,
) -> Result<std::io::Result<usize>, G> {
    tokio::pin!(gone);
    loop {
        tokio::select! {
            biased;
            why = &mut gone => return Err(why),
            // A write that has not finished took nothing, so dropping it here is safe.
            res = w.write(line) => match res {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                other => return Ok(other),
            },
        }
    }
}

/// Writes a request line. Only a write that took no byte is `Process`: the server saw nothing.
/// Once any byte is in, a server decoding as it reads may have the whole request before the
/// newline, act on it and close stdin, so a later failure is `OutcomeUnknown`.
#[cfg(test)]
async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &[u8]) -> Result<(), McpError> {
    write_rest(w, line, 0).await
}

/// Writes the rest of `line`, the first `written` bytes of which are already in.
async fn write_rest<W: AsyncWrite + Unpin>(
    w: &mut W,
    line: &[u8],
    mut written: usize,
) -> Result<(), McpError> {
    let failed = |written: usize, what: String| {
        if written == 0 {
            McpError::Process(what)
        } else {
            McpError::OutcomeUnknown(what)
        }
    };
    while written < line.len() {
        match w.write(&line[written..]).await {
            Ok(0) => return Err(failed(written, "stdin closed".to_owned())),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(failed(written, format!("stdin write failed: {e}"))),
        }
    }
    w.flush()
        .await
        .map_err(|e| McpError::OutcomeUnknown(format!("stdin flush failed: {e}")))
}

/// What [`read_line`] found.
#[derive(Debug)]
pub(super) enum Line {
    /// A whole line, its newline included.
    Whole(Vec<u8>),
    /// The child closed stdout.
    Closed,
    /// Longer than `max` bytes.
    TooLong,
}

/// Reads the next line into `partial`, which keeps what was read of it if this is dropped
/// before the newline, so the next read goes on from there.
pub(super) async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    partial: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Line> {
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(Line::Closed);
        }
        let (take, whole) = match buf.iter().position(|b| *b == b'\n') {
            Some(at) => (at + 1, true),
            None => (buf.len(), false),
        };
        // No await between keeping these bytes and consuming them.
        partial.extend_from_slice(&buf[..take]);
        r.consume(take);
        if partial.len() > max {
            partial.clear();
            return Ok(Line::TooLong);
        }
        if whole {
            return Ok(Line::Whole(std::mem::take(partial)));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    fn whole(line: Line) -> Vec<u8> {
        let Line::Whole(bytes) = line else {
            return Vec::new();
        };
        bytes
    }

    /// Accepts up to `room` bytes, then fails like a pipe whose reader closed.
    struct Closing {
        room: usize,
        took: usize,
    }

    impl AsyncWrite for Closing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.room - self.took);
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            self.took += n;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The server took the whole request but not its newline: it may have acted, so the call is
    /// never sent to a new process. Only a write that took nothing may be.
    #[tokio::test]
    async fn a_request_cut_before_its_newline_is_unknown() {
        let line = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\"}\n";
        let mut cut = Closing {
            room: line.len() - 1,
            took: 0,
        };
        let res = write_line(&mut cut, line).await;
        assert!(matches!(res, Err(McpError::OutcomeUnknown(_))), "{res:?}");

        let mut closed = Closing { room: 0, took: 0 };
        let res = write_line(&mut closed, line).await;
        assert!(matches!(res, Err(McpError::Process(_))), "{res:?}");

        let mut open = Closing {
            room: line.len(),
            took: 0,
        };
        assert!(write_line(&mut open, line).await.is_ok());
    }

    /// A caller dropped while its line waits for room leaves the line whole, and a line queued
    /// after it follows it.
    #[tokio::test]
    async fn a_dropped_writer_leaves_its_line_whole() {
        let (pipe, mut far) = tokio::io::duplex(8);
        let stdin = Stdin::spawn(pipe);
        let long = format!("{}\n", "x".repeat(64));
        let writing = tokio::spawn({
            let stdin = stdin.clone();
            let long = long.clone().into_bytes();
            async move { stdin.write(long, None).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        writing.abort();
        stdin.queue(b"cancel\n".to_vec());
        let mut got = Vec::new();
        let mut reader = tokio::io::BufReader::new(&mut far);
        for _ in 0..2 {
            let mut partial = Vec::new();
            let line = whole(read_line(&mut reader, &mut partial, 1024).await.unwrap());
            got.push(String::from_utf8(line).unwrap());
        }
        assert_eq!(got, [long, "cancel\n".to_owned()]);
    }

    /// A read dropped halfway through a line, here inside a UTF-8 character, leaves the next
    /// read the rest of it.
    #[tokio::test]
    async fn a_dropped_read_keeps_its_half_line() {
        let (mut near, far) = tokio::io::duplex(64);
        let mut reader = tokio::io::BufReader::new(far);
        let mut partial = Vec::new();
        let line = "{\"m\":\"é\"}\n".as_bytes();
        let cut = line.iter().position(|b| *b == 0xC3).unwrap() + 1;
        near.write_all(&line[..cut]).await.unwrap();
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            read_line(&mut reader, &mut partial, 1024),
        )
        .await;
        assert!(first.is_err(), "the read had no newline to return");
        near.write_all(&line[cut..]).await.unwrap();
        let got = whole(read_line(&mut reader, &mut partial, 1024).await.unwrap());
        assert_eq!(got, line);
    }

    /// A line whose caller stopped waiting before any of it went out, as a cancelled call queued
    /// behind a blocked one, is never sent; the lines around it are.
    #[tokio::test]
    async fn a_line_dropped_before_it_started_is_never_sent() {
        let (pipe, mut far) = tokio::io::duplex(8);
        let stdin = Stdin::spawn(pipe);
        let first = format!("{}\n", "a".repeat(64));
        let blocked = tokio::spawn({
            let (stdin, first) = (stdin.clone(), first.clone().into_bytes());
            async move { stdin.write(first, None).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let dropped = tokio::spawn({
            let stdin = stdin.clone();
            async move { stdin.write(b"dropped\n".to_vec(), None).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        dropped.abort();
        stdin.queue(b"cancel\n".to_vec());
        drop(stdin);
        let mut got = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut far, &mut got)
            .await
            .unwrap();
        assert!(blocked.await.unwrap().is_ok());
        assert_eq!(got, format!("{first}cancel\n"));
    }

    async fn read_all(mut far: tokio::io::DuplexStream) -> String {
        let mut got = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut far, &mut got)
            .await
            .unwrap();
        got
    }

    /// A caller that stops waiting while its line waits for room in a full pipe, not a byte of
    /// it in, sends none of it.
    #[tokio::test]
    async fn a_line_left_while_the_pipe_is_full_is_never_sent() {
        let (pipe, far) = tokio::io::duplex(8);
        let stdin = Stdin::spawn(pipe);
        stdin.queue(b"1234567\n".to_vec());
        let left = tokio::spawn({
            let stdin = stdin.clone();
            async move { stdin.write(b"dropped\n".to_vec(), None).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        left.abort();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stdin.queue(b"cancel\n".to_vec());
        drop(stdin);
        assert_eq!(read_all(far).await, "1234567\ncancel\n");
    }

    /// A line whose session ended while it waited behind another is never sent, and its caller
    /// hears why.
    #[tokio::test]
    async fn a_line_refused_before_it_starts_is_never_sent() {
        let (pipe, far) = tokio::io::duplex(8);
        let stdin = Stdin::spawn(pipe);
        let first = format!("{}\n", "a".repeat(64));
        let blocked = tokio::spawn({
            let (stdin, first) = (stdin.clone(), first.clone().into_bytes());
            async move { stdin.write(first, None).await }
        });
        let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let check = Arc::clone(&revoked);
        let recheck: Recheck = Box::new(move || {
            if check.load(std::sync::atomic::Ordering::SeqCst) {
                Err(McpError::Upstream("revoked".to_owned()))
            } else {
                Ok(())
            }
        });
        let queued = tokio::spawn({
            let stdin = stdin.clone();
            async move { stdin.write(b"queued\n".to_vec(), Some(recheck)).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        revoked.store(true, std::sync::atomic::Ordering::SeqCst);
        drop(stdin);
        assert_eq!(read_all(far).await, first);
        assert!(blocked.await.unwrap().is_ok());
        let refused = queued.await.unwrap();
        assert!(
            matches!(refused, Err(McpError::Upstream(ref r)) if r == "revoked"),
            "{refused:?}"
        );
    }

    /// Lines waiting for a child that stopped reading hold at most the queue's bytes; later ones
    /// wait to be queued, and all go out in order once it reads.
    #[tokio::test]
    async fn queued_lines_are_bounded_in_bytes() {
        let (pipe, far) = tokio::io::duplex(8);
        let stdin = Stdin::spawn_with(pipe, 128);
        let mut writers = Vec::new();
        for n in 0..4 {
            let stdin = stdin.clone();
            writers.push(tokio::spawn(async move {
                stdin
                    .write(format!("{n}{}\n", "x".repeat(62)).into_bytes(), None)
                    .await
            }));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            stdin.queued.available_permits(),
            0,
            "more than the budget was queued"
        );
        let queued = Arc::clone(&stdin.queued);
        drop(stdin);
        let got = read_all(far).await;
        for writer in writers {
            assert!(writer.await.unwrap().is_ok());
        }
        let lines: Vec<_> = got.lines().map(|l| &l[..1]).collect();
        assert_eq!(lines, ["0", "1", "2", "3"]);
        assert_eq!(queued.available_permits(), 128);
    }
}
