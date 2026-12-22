//! The P1 driver's view of the wire: the client's raw HTTP/1.1 stream and
//! the mock upstream it reads from (see `../p1.rs`).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

/// What the upstream does next on one stream, and where it answers with
/// what became of the write.
pub(crate) type Order = (Feed, oneshot::Sender<Result<Sent, String>>);

/// What became of one of the upstream's writes to latch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    /// Latch had not closed the connection, as far as the upstream could
    /// see just before writing, and the socket accepted the frame: the bytes
    /// were on their way to latch. It does not show that latch read them.
    Written,
    /// The socket refused the write.
    Failed,
    /// Latch had closed the connection by the time the upstream checked,
    /// just before writing: the upstream read its end, or a reset. When
    /// latch closed it is not observed.
    Closed,
    /// The upstream's side of the stream had already stopped, after an
    /// earlier send on it ended other than `Written`.
    Gone,
}

/// What the upstream does next on one stream.
pub(crate) enum Feed {
    Chunk(String),
    End,
}

/// What latch wrote on a stream's connection, in order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    Data,
    End,
}

/// The payload of stream `r`'s `n`th chunk before the revoke.
pub(crate) fn chunk_payload(r: i64, n: i64) -> String {
    format!("r{r}c{n}")
}

/// One response stream over a raw socket. Bytes read from the socket are
/// what latch wrote; frames are taken off `arrived` only when the trace
/// reads them. Before each step that makes something happen, the driver
/// takes in whatever has already arrived (`drain`), so a frame or a close
/// is never credited to a later step.
pub(crate) struct ClientStream {
    /// The stream's number in the model.
    pub(crate) id: i64,
    pub(crate) status: String,
    pub(crate) fwd: i64,
    pub(crate) got: i64,
    pub(crate) sock: Option<TcpStream>,
    pub(crate) buf: Vec<u8>,
    pub(crate) arrived: VecDeque<Frame>,
    /// When the driver saw the connection end: EOF, or a reset.
    pub(crate) eof_at: Option<tokio::time::Instant>,
    pub(crate) eof: bool,
    /// Every byte latch has written after the response head, complete
    /// frames or not.
    pub(crate) wire: usize,
    /// `wire` when the lease was revoked.
    pub(crate) wire_at_revoke: Option<usize>,
    /// Latch wrote the end of the response.
    pub(crate) ended: bool,
}

impl ClientStream {
    pub(crate) fn idle(id: i64) -> Self {
        Self {
            id,
            status: "idle".to_owned(),
            fwd: 0,
            got: 0,
            sock: None,
            buf: Vec::new(),
            arrived: VecDeque::new(),
            eof_at: None,
            eof: false,
            wire: 0,
            wire_at_revoke: None,
            ended: false,
        }
    }

    /// Reads from the socket until `done` holds, the connection ends or
    /// `wait` passes; returns whether `done` holds.
    pub(crate) async fn pump(&mut self, wait: Duration, done: impl Fn(&Self) -> bool) -> bool {
        self.pump_until(tokio::time::Instant::now() + wait, done)
            .await
    }

    /// As `pump`, with a deadline shared by several streams.
    pub(crate) async fn pump_until(
        &mut self,
        deadline: tokio::time::Instant,
        done: impl Fn(&Self) -> bool,
    ) -> bool {
        while !done(self) && !self.eof {
            let Some(sock) = self.sock.as_mut() else {
                return false;
            };
            let mut chunk = [0u8; 4096];
            match tokio::time::timeout_at(deadline, sock.read(&mut chunk)).await {
                Err(_) => return false,
                Ok(read) => self.take(read.map(|n| chunk[..n].to_vec())),
            }
        }
        done(self)
    }

    /// Takes in, without waiting, whatever latch has already written. It
    /// asks the socket itself, not tokio's record of its readiness, which
    /// can lag.
    pub(crate) fn drain(&mut self) {
        use std::io::Read;
        while !self.eof {
            let Some(sock) = self.sock.as_ref() else {
                return;
            };
            let mut chunk = [0u8; 4096];
            let raw = socket2::SockRef::from(sock);
            match (&*raw).read(&mut chunk) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
                read => self.take(read.map(|n| chunk[..n].to_vec())),
            }
        }
    }

    /// One read's result: bytes, the end of the connection, or an error that
    /// ends it. Any other error fails the trace.
    pub(crate) fn take(&mut self, read: std::io::Result<Vec<u8>>) {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
        match read {
            Ok(bytes) if bytes.is_empty() => self.close(),
            Ok(bytes) => {
                self.wire += bytes.len();
                self.buf.extend_from_slice(&bytes);
                self.parse();
            }
            Err(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted | BrokenPipe) => {
                self.close();
            }
            Err(e) => panic!("reading latch's response: {e}"),
        }
    }

    pub(crate) fn close(&mut self) {
        self.eof = true;
        self.eof_at = Some(tokio::time::Instant::now());
    }

    /// Moves every complete chunked-encoding frame from `buf` to `arrived`.
    /// The upstream sends only `data` chunks before the revoke, so any other
    /// payload, a second end, or a byte after the end fails the trace.
    pub(crate) fn parse(&mut self) {
        loop {
            if self.buf.is_empty() {
                return;
            }
            assert!(!self.ended, "latch wrote nothing after the response's end");
            let Some(line) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                return;
            };
            let head = &self.buf[..line];
            assert!(
                !head.is_empty() && head.iter().all(u8::is_ascii_hexdigit),
                "a chunk size line is hex digits only"
            );
            let size = std::str::from_utf8(head)
                .ok()
                .and_then(|h| usize::from_str_radix(h, 16).ok())
                .expect("a chunk size line");
            if self.buf.len() < line + 2 + size + 2 {
                return;
            }
            let payload = &self.buf[line + 2..line + 2 + size];
            assert_eq!(
                &self.buf[line + 2 + size..line + 4 + size],
                b"\r\n",
                "a chunk ends with CRLF"
            );
            if size == 0 {
                self.arrived.push_back(Frame::End);
                self.ended = true;
            } else {
                // Each chunk the upstream sends before the revoke names its
                // stream and its place, so a duplicate, a reorder or a chunk
                // from another stream fails here.
                assert_eq!(
                    payload,
                    chunk_payload(self.id, self.fwd + 1).as_bytes(),
                    "latch wrote stream {}'s next chunk unchanged",
                    self.id
                );
                self.arrived.push_back(Frame::Data);
                self.fwd += 1;
            }
            self.buf.drain(..line + 4 + size);
        }
    }
}

pub(crate) type Feeds = Arc<Mutex<HashMap<i64, mpsc::UnboundedSender<Order>>>>;

/// An upstream that answers `GET /s<r>` with a chunked response and then
/// sends what the driver feeds it for stream `r`. It counts every request
/// that reaches it.
pub(crate) async fn upstream() -> (SocketAddr, Feeds, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let feeds: Feeds = Arc::default();
    let hits = Arc::new(AtomicUsize::new(0));
    let registry = Arc::clone(&feeds);
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let registry = Arc::clone(&registry);
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(m) = sock.read(&mut buf[n..]).await else {
                        return;
                    };
                    if m == 0 {
                        return;
                    }
                    n += m;
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or_default();
                let Some(r) = path.strip_prefix("/s").and_then(|r| r.parse::<i64>().ok()) else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                // Registered before the head goes out, so the driver can feed
                // the stream as soon as the client has the head.
                let (tx, mut rx) = mpsc::unbounded_channel();
                registry.lock().unwrap().insert(r, tx);
                let header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if sock.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                while let Some((feed, ack)) = rx.recv().await {
                    let frame = match feed {
                        Feed::Chunk(data) => format!("{:x}\r\n{data}\r\n", data.len()),
                        Feed::End => "0\r\n\r\n".to_owned(),
                    };
                    // Whether latch has closed its side: the request is all
                    // latch sends, so anything readable now is its end.
                    let mut probe = [0u8; 1];
                    // Asked of the socket itself: tokio's readiness can lag.
                    let probed = {
                        use std::io::Read;
                        (&*socket2::SockRef::from(&sock)).read(&mut probe)
                    };
                    let sent = match probed {
                        Ok(0) => Ok(Sent::Closed),
                        Ok(_) => Err("latch sent bytes after the request".to_owned()),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if sock.write_all(frame.as_bytes()).await.is_ok()
                                && sock.flush().await.is_ok()
                            {
                                Ok(Sent::Written)
                            } else {
                                Ok(Sent::Failed)
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::BrokenPipe
                            ) =>
                        {
                            Ok(Sent::Closed)
                        }
                        Err(e) => Err(format!("the upstream's probe of latch's connection: {e}")),
                    };
                    // The driver fails the trace on an error; the upstream
                    // stops after anything but a write.
                    let stop = sent != Ok(Sent::Written);
                    if stop {
                        // Closed before the answer, so the driver finds it
                        // closed on any later send.
                        rx.close();
                    }
                    let _ = ack.send(sent);
                    if stop {
                        return;
                    }
                }
            });
        }
    });
    (addr, feeds, hits)
}
