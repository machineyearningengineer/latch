//! An agent session's persistent connection to the daemon (PLAN L3, SEAM C0).
//!
//! The session key is generated here and never leaves this process, which may switch to a new
//! build of latch and keep the session. The connection opens with
//! a proof that this process holds the key; requests then share it, each numbered, so many can
//! wait at once. If the daemon restarts, the next request reconnects and presents the lease
//! again. A request written before the connection dropped is never resent: its reply is lost.
//! One the daemon answered with `daemon_restarting` never ran, and is sent to the next daemon.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{mpsc, oneshot};

use super::ipc::{
    DataRequest, DataResponse, IPC_TIMEOUT, IpcError, RESTART_WAIT, Returning, is_restarting,
    send_data,
};
use super::session::{
    HEARTBEAT, SessionCancel, SessionEvent, SessionProgress, SessionProof, SessionReply,
    SessionReturning, Working,
};
use crate::pipe::mcp::events::{EventNote, Refused};
use crate::pipe::mcp::progress::{self, Reporter};
use crate::pipe::mcp::session::{SessionKey, encode_presenter};
use crate::pipe::mcp::stdio::io::{Unsent, start_write};

/// How long a request waits hearing nothing from the daemon, not even that it is still
/// working, before its reply counts as lost.
const SILENCE: std::time::Duration = HEARTBEAT.saturating_mul(6);

/// A line the daemon writes on a session.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Incoming {
    Reply(SessionReply),
    Progress(SessionProgress),
    Event(SessionEvent),
    Working(#[allow(dead_code)] Working),
}

/// When the daemon was last heard from on a connection.
type Heard = Arc<Mutex<std::time::Instant>>;

/// Requests waiting for their reply; `None` once the connection has ended.
type Pending = Arc<Mutex<Option<HashMap<u64, Waiter>>>>;

/// A request waiting for its reply, and where its progress goes if its agent asked for it.
struct Waiter {
    reply: oneshot::Sender<DataResponse>,
    progress: Option<Arc<Reporter>>,
    /// Where a stream's events go.
    events: Option<mpsc::Sender<EventNote>>,
}

/// A line for the connection's writer, and who waits to learn it was written.
type Frame = (Vec<u8>, Option<oneshot::Sender<std::io::Result<()>>>);

struct Conn {
    /// Lines go out whole, in the order queued, from a task that owns the socket: a request
    /// dropped while its line is written never leaves half a line for the next.
    writer: mpsc::UnboundedSender<Frame>,
    pending: Pending,
    heard: Heard,
    /// The daemon sends heartbeats; one that does not gets the fixed `IPC_TIMEOUT` per request.
    heartbeats: bool,
    /// The daemon reads cancels.
    cancels: bool,
    /// The daemon sends progress for requests that ask for it.
    progress: bool,
    /// The daemon keeps what the session uses upstream while it reconnects.
    returns: bool,
    /// The daemon answers `*_events` requests.
    events: bool,
}

/// Tells the daemon to stop a request this session no longer waits for, unless its reply came.
struct CancelOnDrop {
    conn: Arc<Conn>,
    id: u64,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if !self.armed || !self.conn.cancels || self.conn.closed() {
            return;
        }
        // Queued behind the request itself, so the daemon never reads a cancel first.
        if let Ok(line) = frame(&SessionCancel { cancel: self.id }) {
            let _ = self.conn.writer.send((line, None));
        }
    }
}

impl Conn {
    /// How much longer a request sent at `sent` may wait without hearing from the daemon.
    fn patience(&self, sent: std::time::Instant) -> std::time::Duration {
        if !self.heartbeats {
            return IPC_TIMEOUT.saturating_sub(sent.elapsed());
        }
        let quiet = lock(&self.heard).elapsed().min(sent.elapsed());
        SILENCE.saturating_sub(quiet)
    }

    fn closed(&self) -> bool {
        lock(&self.pending).is_none()
    }
}

/// Removes its request from the waiting set when the request finishes or is dropped.
struct Waiting<'a> {
    conn: &'a Conn,
    id: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(map) = lock(&self.conn.pending).as_mut() {
            map.remove(&self.id);
        }
    }
}

#[derive(Serialize)]
struct CallRef<'a> {
    id: u64,
    request: &'a DataRequest,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    progress: bool,
}

/// The lease a session holds, as the daemon issued it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct HeldLease {
    pub token: String,
    pub lease_id: String,
    pub expires_at_ms: u64,
}

/// A session as its process hands it to the build it switches to.
#[derive(Serialize, serde::Deserialize)]
pub(crate) struct HeldSession {
    /// The session key, in base64.
    key: zeroize::Zeroizing<String>,
    lease: HeldLease,
}

/// An agent session's connection to the daemon.
pub struct DaemonSession {
    sock: PathBuf,
    key: SessionKey,
    routes: Option<Vec<String>>,
    lease: Mutex<Option<HeldLease>>,
    /// The daemon predates sessions: each request opens its own connection, as before.
    legacy: AtomicBool,
    conn: tokio::sync::Mutex<Option<Arc<Conn>>>,
    /// When the daemon said that it is restarting, until the session is open again.
    restarting: Mutex<Option<std::time::Instant>>,
    next_id: AtomicU64,
}

impl DaemonSession {
    /// Opens a session limited to `routes` (all if `None`) on the daemon at `sock`.
    pub async fn open(sock: PathBuf, routes: Option<Vec<String>>) -> Result<Self, IpcError> {
        let key = SessionKey::generate().map_err(|e| IpcError::Io(std::io::Error::other(e)))?;
        let session = Self::with(sock, routes, key, None);
        let mut returning = Returning::new();
        loop {
            match session.live().await {
                Err(IpcError::DaemonUnavailable | IpcError::Io(_))
                    if (session.was_told() || returning.may_be_back(&session.sock))
                        && session.away(&mut returning).await => {}
                opened => return opened.map(|_| session),
            }
        }
    }

    fn with(
        sock: PathBuf,
        routes: Option<Vec<String>>,
        key: SessionKey,
        lease: Option<HeldLease>,
    ) -> Self {
        Self {
            sock,
            key,
            routes,
            lease: Mutex::new(lease),
            legacy: AtomicBool::new(false),
            conn: tokio::sync::Mutex::default(),
            restarting: Mutex::default(),
            next_id: AtomicU64::new(1),
        }
    }

    /// Readies the session to go on in the build this process switches to. `None` with a daemon
    /// that predates sessions. An error means that switching now would lose what the session
    /// has open upstream.
    pub(crate) async fn hand_over(
        &self,
        wait: std::time::Duration,
    ) -> Result<Option<HeldSession>, String> {
        let Some(lease) = self.lease() else {
            return Ok(None);
        };
        let conn = self.conn.lock().await.clone();
        if let Some(conn) = conn.filter(|conn| !conn.closed()) {
            if !conn.returns {
                return Err("the running daemon is older and would end the session".to_owned());
            }
            let line = frame(&SessionReturning { returning: true }).map_err(|e| e.to_string())?;
            let _ = conn.writer.send((line, None));
            self.flush(wait).await;
        }
        let key = self.key.to_base64();
        Ok(Some(HeldSession { key, lease }))
    }

    /// Goes on with the session the last build handed over. Its lease is kept whatever happens:
    /// one that was revoked or has expired is refused, never replaced.
    pub(crate) async fn resume(
        sock: PathBuf,
        routes: Option<Vec<String>>,
        held: HeldSession,
    ) -> Result<Self, String> {
        let key = SessionKey::from_base64(&held.key).ok_or("its key is not valid")?;
        let session = Self::with(sock, routes, key, Some(held.lease));
        // At once, while the daemon keeps what the session has open upstream. If it is away,
        // the first request looks for it again.
        let _ = session.live().await;
        Ok(session)
    }

    /// The lease this session holds, unless the daemon predates sessions.
    pub fn lease(&self) -> Option<HeldLease> {
        self.lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Sends `req` on the session and waits for its reply.
    pub async fn request(&self, req: DataRequest) -> Result<DataResponse, IpcError> {
        self.exchange(req, None).await
    }

    /// Opens an event stream (`StreamEvents`) and waits for the reply that ends it; its events
    /// go to `events` meanwhile. One whose events are not taken in time is ended as lost.
    pub async fn stream(
        &self,
        req: DataRequest,
        events: mpsc::Sender<EventNote>,
    ) -> Result<DataResponse, IpcError> {
        self.exchange(req, Some(events)).await
    }

    async fn exchange(
        &self,
        req: DataRequest,
        events: Option<mpsc::Sender<EventNote>>,
    ) -> Result<DataResponse, IpcError> {
        let about_events = matches!(
            req,
            DataRequest::ListEvents { .. }
                | DataRequest::PollEvents { .. }
                | DataRequest::StreamEvents { .. }
        );
        // An older daemon would close the session on a request it does not know.
        let too_old = || DataResponse::EventsRefused {
            error: Refused::no_events(),
        };
        let mut returning = Returning::new();
        // A connection found ended before the request was written is replaced once.
        let mut replaced = 0;
        while replaced < 2 {
            // Nothing of `req` is sent while reconnecting, so no failure there is after sending.
            let live = match self.live().await {
                Ok(live) => live,
                // The daemon this session was open on may be switching to a new build.
                Err(IpcError::DaemonUnavailable | IpcError::Io(_))
                    if self.lease().is_some() && self.away(&mut returning).await =>
                {
                    continue;
                }
                Err(e @ (IpcError::Timeout | IpcError::ReplyLost(_))) => {
                    return Err(IpcError::Io(std::io::Error::other(e)));
                }
                Err(e) => return Err(e),
            };
            if about_events && !live.as_ref().is_some_and(|conn| conn.events) {
                return Ok(too_old());
            }
            let Some(conn) = live else {
                return send_data(&self.sock, &req).await;
            };
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            // The request's agent asked for progress, and the daemon sends it.
            let progress = progress::current().filter(|_| conn.progress);
            let asks = progress.is_some();
            let waiter = Waiter {
                reply: tx,
                progress,
                events: events.clone(),
            };
            match lock(&conn.pending).as_mut() {
                Some(map) => map.insert(id, waiter),
                None => {
                    replaced += 1;
                    continue;
                }
            };
            let _waiting = Waiting { conn: &conn, id };
            let call = CallRef {
                id,
                request: &req,
                progress: asks,
            };
            let line = frame(&call).map_err(IpcError::Io)?;
            // Dropped before its reply, as when the agent cancels the call, the request is
            // stopped in the daemon too, even if it is dropped while its line is written.
            let mut cancel = CancelOnDrop {
                conn: Arc::clone(&conn),
                id,
                armed: true,
            };
            let (written, done) = oneshot::channel();
            if conn.writer.send((line, Some(written))).is_err() {
                cancel.armed = false;
                replaced += 1;
                continue;
            }
            match done.await {
                Ok(Ok(())) => {}
                // Some of the request may have reached the daemon.
                Ok(Err(e)) => {
                    cancel.armed = false;
                    return Err(IpcError::ReplyLost(e.to_string()));
                }
                // The connection ended before the line was written: none of it was.
                Err(_) => {
                    cancel.armed = false;
                    replaced += 1;
                    continue;
                }
            }
            // No deadline on the request itself: it waits as long as the daemon says it is
            // still working, as a call waiting for a person or a long upstream does.
            let (mut rx, sent) = (rx, std::time::Instant::now());
            let answered = loop {
                let patience = conn.patience(sent);
                if patience.is_zero() {
                    break Err(IpcError::Timeout);
                }
                match tokio::time::timeout(patience, &mut rx).await {
                    Ok(Ok(reply)) => break Ok(reply),
                    Ok(Err(_)) => {
                        break Err(IpcError::ReplyLost("daemon closed the session".to_owned()));
                    }
                    Err(_) => {}
                }
            };
            // A stream dropped here for falling behind still runs in the daemon.
            cancel.armed = events.is_some() && answered.is_err();
            // The daemon did not run it, so the next one can.
            if answered.as_ref().is_ok_and(is_restarting) {
                self.leave(&conn).await;
                returning.told();
                if self.away(&mut returning).await {
                    continue;
                }
            }
            return answered;
        }
        Err(IpcError::DaemonUnavailable)
    }

    /// Waits, up to `wait`, for every line already queued on the connection to be written, as
    /// the cancels of requests just dropped are before the process exits.
    pub async fn flush(&self, wait: std::time::Duration) {
        let Some(conn) = self.conn.lock().await.clone() else {
            return;
        };
        let (written, done) = oneshot::channel();
        if conn.writer.send((Vec::new(), Some(written))).is_ok() {
            let _ = tokio::time::timeout(wait, done).await;
        }
    }

    /// Makes the next request reconnect. Requests still waiting on `conn` keep it.
    async fn leave(&self, conn: &Arc<Conn>) {
        let mut slot = self.conn.lock().await;
        // Another request may have reconnected already.
        if slot.as_ref().is_none_or(|open| Arc::ptr_eq(open, conn)) {
            *slot = None;
            *lock(&self.restarting) = Some(std::time::Instant::now());
        }
    }

    /// Whether the daemon said, lately, that it is restarting.
    fn was_told(&self) -> bool {
        lock(&self.restarting).is_some_and(|told| told.elapsed() < RESTART_WAIT)
    }

    /// Pauses before looking for the daemon again. One that told any of the session's requests
    /// that it is restarting is given longer. False once it should have been back.
    async fn away(&self, returning: &mut Returning) -> bool {
        if self.was_told() {
            returning.told();
        }
        returning.wait(&self.sock).await
    }

    /// The open connection, reconnecting if the last one dropped. `None` for an old daemon.
    async fn live(&self) -> Result<Option<Arc<Conn>>, IpcError> {
        if self.legacy.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut slot = self.conn.lock().await;
        if let Some(conn) = slot.as_ref()
            && !conn.closed()
        {
            return Ok(Some(Arc::clone(conn)));
        }
        *slot = None;
        let conn = match self.connect().await? {
            Some(conn) => Arc::new(conn),
            None => {
                self.legacy.store(true, Ordering::Release);
                return Ok(None);
            }
        };
        *slot = Some(Arc::clone(&conn));
        *lock(&self.restarting) = None;
        Ok(Some(conn))
    }

    async fn connect(&self) -> Result<Option<Conn>, IpcError> {
        let stream = UnixStream::connect(&self.sock)
            .await
            .map_err(|_| IpcError::DaemonUnavailable)?;
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        let held = self.lease();
        let token = held.as_ref().map(|h| h.token.clone());
        let open = DataRequest::OpenSession {
            presenter: encode_presenter(&self.key.public()),
            lease: token.clone(),
            routes: self.routes.clone(),
            heartbeats: true,
            cancels: true,
            progress: true,
            returns: true,
            events: true,
        };
        write_line(&mut write, &open).await?;
        let nonce = match read_reply(&mut read).await? {
            DataResponse::SessionChallenge { nonce } => URL_SAFE_NO_PAD
                .decode(nonce)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| refused("the daemon's session challenge is not valid"))?,
            // A daemon that predates sessions cannot read the request.
            DataResponse::Error { code, .. } if code == "bad_request" && held.is_none() => {
                return Ok(None);
            }
            reply if is_restarting(&reply) => {
                *lock(&self.restarting) = Some(std::time::Instant::now());
                return Err(IpcError::DaemonUnavailable);
            }
            DataResponse::Error { message, .. } => return Err(refused(&message)),
            _ => return Err(refused("unexpected daemon response")),
        };
        let signature = self.key.prove(&nonce, token.as_deref());
        write_line(&mut write, &SessionProof { signature }).await?;
        let (lease, heartbeats, cancels, progress, returns, events) =
            match read_reply(&mut read).await? {
                DataResponse::SessionOpened {
                    lease,
                    lease_id,
                    expires_at_ms,
                    heartbeats,
                    cancels,
                    progress,
                    returns,
                    events,
                } => (
                    HeldLease {
                        token: lease,
                        lease_id,
                        expires_at_ms,
                    },
                    heartbeats,
                    cancels,
                    progress,
                    returns,
                    events,
                ),
                DataResponse::Error { message, .. } => return Err(refused(&message)),
                _ => return Err(refused("unexpected daemon response")),
            };
        *self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lease);

        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let heard: Heard = Arc::new(Mutex::new(std::time::Instant::now()));
        tokio::spawn(read_replies(read, Arc::clone(&pending), Arc::clone(&heard)));
        let writer = spawn_writer(write, Arc::clone(&pending));
        Ok(Some(Conn {
            writer,
            pending,
            heard,
            heartbeats,
            cancels,
            progress,
            returns,
            events,
        }))
    }
}

/// Routes each reply to its request. When the connection ends, every request still waiting
/// learns its reply is lost.
async fn read_replies(
    mut read: BufReader<tokio::net::unix::OwnedReadHalf>,
    pending: Pending,
    heard: Heard,
) {
    let mut line = String::new();
    loop {
        line.clear();
        match read.read_line(&mut line).await {
            Ok(n) if n > 0 => {}
            _ => break,
        }
        let reply = match serde_json::from_str::<Incoming>(line.trim()) {
            Ok(Incoming::Reply(reply)) => reply,
            Ok(Incoming::Progress(report)) => {
                *lock(&heard) = std::time::Instant::now();
                let to = lock(&pending)
                    .as_ref()
                    .and_then(|map| map.get(&report.progress))
                    .and_then(|w| w.progress.clone());
                if let Some(to) = to {
                    to.relay(&report.params);
                }
                continue;
            }
            Ok(Incoming::Event(SessionEvent { event, note })) => {
                *lock(&heard) = std::time::Instant::now();
                let mut pending = lock(&pending);
                if let Some(map) = pending.as_mut()
                    && let Some(to) = map.get(&event).and_then(|w| w.events.as_ref())
                    && to.try_send(note).is_err()
                {
                    // Behind: this connection carries calls too, so it never waits.
                    map.remove(&event);
                }
                continue;
            }
            Ok(Incoming::Working(_)) => {
                *lock(&heard) = std::time::Instant::now();
                continue;
            }
            Err(_) => break,
        };
        *lock(&heard) = std::time::Instant::now();
        let waiter = lock(&pending)
            .as_mut()
            .and_then(|map| map.remove(&reply.id));
        if let Some(waiter) = waiter {
            let _ = waiter.reply.send(reply.response);
        }
    }
    lock(&pending).take();
}

/// Writes the connection's lines in order. Once one fails, the connection is over: every
/// request still waiting learns its reply is lost, and no later line is written.
fn spawn_writer(mut write: OwnedWriteHalf, pending: Pending) -> mpsc::UnboundedSender<Frame> {
    let (writer, mut frames) = mpsc::unbounded_channel::<Frame>();
    tokio::spawn(async move {
        while let Some((line, mut written)) = frames.recv().await {
            // The connection has ended: this line and every later one are never written.
            if lock(&pending).is_none() {
                break;
            }
            // An empty frame is a flush: every line before it is out.
            if line.is_empty() {
                if let Some(written) = written {
                    let _ = written.send(Ok(()));
                }
                continue;
            }
            let always = || Ok::<(), std::convert::Infallible>(());
            let first = match written.as_mut() {
                // Its request was dropped before a byte of it went out: it is never sent.
                Some(caller) => {
                    match start_write(&mut write, &line, caller.closed(), always, None).await {
                        Ok(first) => first,
                        Err(Unsent::Left) => continue,
                        Err(Unsent::Refused(never)) => match never {},
                    }
                }
                None => {
                    match start_write(&mut write, &line, std::future::pending(), always, None).await
                    {
                        Ok(first) => first,
                        Err(Unsent::Left) => continue,
                        Err(Unsent::Refused(never)) => match never {},
                    }
                }
            };
            // A byte is in: the rest of the line follows, whoever still waits for it.
            let res = async {
                let n = first?;
                if n == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                write.write_all(&line[n..]).await?;
                write.flush().await
            }
            .await;
            let failed = res.is_err();
            if let Some(written) = written {
                let _ = written.send(res);
            }
            if failed {
                lock(&pending).take();
                break;
            }
        }
    });
    writer
}

fn frame<T: Serialize>(msg: &T) -> std::io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn refused(message: &str) -> IpcError {
    IpcError::LeaseRefused(message.to_owned())
}

async fn write_line<T: Serialize>(w: &mut OwnedWriteHalf, msg: &T) -> Result<(), IpcError> {
    let mut out = serde_json::to_string(msg)?;
    out.push('\n');
    w.write_all(out.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn read_reply(
    read: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
) -> Result<DataResponse, IpcError> {
    let mut line = String::new();
    let n = tokio::time::timeout(IPC_TIMEOUT, read.read_line(&mut line))
        .await
        .map_err(|_| IpcError::Timeout)??;
    if n == 0 {
        return Err(IpcError::DaemonUnavailable);
    }
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(test)]
mod tests {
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
}
