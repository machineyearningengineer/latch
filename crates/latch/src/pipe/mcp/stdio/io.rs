//! A stdio child's pipes, safe to drop a caller at any await: a line is written whole or not at
//! all, and a line half read stays for the next reader.

use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot};

use crate::pipe::mcp::McpError;

struct Frame {
    line: Vec<u8>,
    written: Option<oneshot::Sender<Result<(), McpError>>>,
}

/// The child's stdin, written by a task of its own in the order lines are queued. A caller
/// dropped while its line is written leaves the line whole; one dropped before its line started
/// sends none of it. A line queued without the process lock, as a cancel is, still goes out
/// before any line queued after it.
#[derive(Clone)]
pub(super) struct Stdin {
    tx: mpsc::UnboundedSender<Frame>,
}

impl Stdin {
    pub(super) fn spawn<W: AsyncWrite + Unpin + Send + 'static>(mut stdin: W) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<Frame>();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                // Its caller stopped waiting before a byte of it went out, as a cancelled call
                // does: it is never sent.
                if frame
                    .written
                    .as_ref()
                    .is_some_and(oneshot::Sender::is_closed)
                {
                    continue;
                }
                let res = write_line(&mut stdin, &frame.line).await;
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
        Self { tx }
    }

    /// Writes `line` and waits until it is written. A line that never started is `Process`.
    pub(super) async fn write(&self, line: Vec<u8>) -> Result<(), McpError> {
        let (written, done) = oneshot::channel();
        let unsent = || McpError::Process("stdin closed".to_owned());
        self.tx
            .send(Frame {
                line,
                written: Some(written),
            })
            .map_err(|_| unsent())?;
        done.await.map_err(|_| unsent())?
    }

    /// Queues `line` without waiting for it.
    pub(super) fn queue(&self, line: Vec<u8>) {
        let _ = self.tx.send(Frame {
            line,
            written: None,
        });
    }
}

/// Writes a request line. Only a write that took no byte is `Process`: the server saw nothing.
/// Once any byte is in, a server decoding as it reads may have the whole request before the
/// newline, act on it and close stdin, so a later failure is `OutcomeUnknown`.
pub(super) async fn write_line<W: AsyncWrite + Unpin>(
    w: &mut W,
    line: &[u8],
) -> Result<(), McpError> {
    let mut written = 0;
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
            async move { stdin.write(long).await }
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
            async move { stdin.write(first).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let dropped = tokio::spawn({
            let stdin = stdin.clone();
            async move { stdin.write(b"dropped\n".to_vec()).await }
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
}
