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
use super::remote::for_own;
use super::session::{
    HEARTBEAT, Opening, SessionCancel, SessionEvent, SessionProgress, SessionProof, SessionReply,
    SessionReturning, Working,
};
use super::session_writer::Writer;
use crate::config::StatePaths;
use crate::pipe::mcp::events::{EventNote, Refused};
use crate::pipe::mcp::progress::{self, Reporter, WaitingGate};
use crate::pipe::mcp::session::{SessionKey, encode_presenter};
use crate::pipe::mcp::stdio::io::Started;

/// How long a request waits hearing nothing from the daemon, not even that it is still
/// working, before its reply counts as lost.
pub(super) const SILENCE: std::time::Duration = HEARTBEAT.saturating_mul(6);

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
pub(super) type Pending = Arc<Mutex<Option<HashMap<u64, Waiter>>>>;

/// A request waiting for its reply, and where its progress goes if its agent asked for it.
pub(super) struct Waiter {
    reply: oneshot::Sender<DataResponse>,
    progress: Option<Arc<Reporter>>,
    /// Where a stream's events go.
    events: Option<mpsc::Sender<EventNote>>,
}

struct Conn {
    writer: Writer,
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
    /// Whether the daemon got any of the request.
    started: Started,
    armed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if !self.armed || !self.conn.cancels || self.conn.closed() {
            return;
        }
        // Queued behind the request itself, so the daemon never reads a cancel first.
        if let Ok(line) = frame(&SessionCancel { cancel: self.id }) {
            let request = self.started.clone();
            self.conn.writer.control(line, Some(request));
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
    /// The agent this session is for.
    agent: Option<String>,
    /// It is for this machine's own routes, as its home is another one.
    own: bool,
    /// It has said that the daemon does not know the agent.
    told_unnamed: AtomicBool,
    lease: Mutex<Option<HeldLease>>,
    /// The daemon predates sessions: each request opens its own connection, as before.
    legacy: AtomicBool,
    conn: tokio::sync::Mutex<Option<Arc<Conn>>>,
    /// When the daemon said that it is restarting, until the session is open again.
    restarting: Mutex<Option<std::time::Instant>>,
    next_id: AtomicU64,
}

impl DaemonSession {
    /// Opens a session for `agent`, limited to `routes` (all if `None`), on the daemon at `sock`.
    pub async fn open(
        sock: PathBuf,
        routes: Option<Vec<String>>,
        agent: Option<String>,
    ) -> Result<Self, IpcError> {
        let key = SessionKey::generate().map_err(|e| IpcError::Io(std::io::Error::other(e)))?;
        let session = Self::with(sock, routes, agent, key, None);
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

    /// A session that its first request opens: what stands in the way is that request's error.
    /// `own` is for this machine's own routes, as its home is another one.
    pub(crate) fn later(
        sock: PathBuf,
        routes: Option<Vec<String>>,
        agent: Option<String>,
        own: bool,
    ) -> Result<Self, String> {
        let key = SessionKey::generate().map_err(|e| e.to_string())?;
        let mut session = Self::with(sock, routes, agent, key, None);
        session.own = own;
        Ok(session)
    }

    fn with(
        sock: PathBuf,
        routes: Option<Vec<String>>,
        agent: Option<String>,
        key: SessionKey,
        lease: Option<HeldLease>,
    ) -> Self {
        Self {
            sock,
            key,
            routes,
            agent,
            own: false,
            told_unnamed: AtomicBool::new(false),
            lease: Mutex::new(lease),
            legacy: AtomicBool::new(false),
            conn: tokio::sync::Mutex::default(),
            restarting: Mutex::default(),
            next_id: AtomicU64::new(1),
        }
    }

    /// Whether [`Self::hand_over`] would keep what the session has open upstream.
    pub(crate) async fn may_hand_over(&self) -> Result<(), String> {
        match self.conn.lock().await.as_ref() {
            Some(conn) if !conn.closed() && !conn.returns => {
                Err("the running daemon is older and would end the session".to_owned())
            }
            _ => Ok(()),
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
        self.may_hand_over().await?;
        let conn = self.conn.lock().await.clone();
        if let Some(conn) = conn.filter(|conn| !conn.closed()) {
            let line = frame(&SessionReturning { returning: true }).map_err(|e| e.to_string())?;
            conn.writer.control(line, None);
            self.flush(wait).await;
        }
        let key = self.key.to_base64();
        Ok(Some(HeldSession { key, lease }))
    }

    /// Goes on with the session the last build handed over. Its lease is kept whatever happens:
    /// the daemon renews one that lapsed, and refuses one that was revoked, never replacing it.
    pub(crate) async fn resume(
        sock: PathBuf,
        routes: Option<Vec<String>>,
        agent: Option<String>,
        held: HeldSession,
    ) -> Result<Self, String> {
        let key = SessionKey::from_base64(&held.key).ok_or("its key is not valid")?;
        let session = Self::with(sock, routes, agent, key, Some(held.lease));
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
            let Ok(room) = conn.writer.room(line.len()).await else {
                replaced += 1;
                continue;
            };
            // Dropped before its reply, as when the agent cancels the call, the request is
            // stopped in the daemon too, even if it is dropped while its line is written.
            let mut cancel = CancelOnDrop {
                conn: Arc::clone(&conn),
                id,
                started: Started::default(),
                armed: true,
            };
            match conn.writer.send(line, room, cancel.started.clone()).await {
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
            return answered.map(|said| if self.own { for_own(said) } else { said });
        }
        Err(IpcError::DaemonUnavailable)
    }

    /// Waits, up to `wait`, for every line already queued on the connection to be written, as
    /// the cancels of requests just dropped are before the process exits.
    pub async fn flush(&self, wait: std::time::Duration) {
        let Some(conn) = self.conn.lock().await.clone() else {
            return;
        };
        let _ = tokio::time::timeout(wait, conn.writer.flush()).await;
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

    /// Says once if the daemon opened the session without its agent, as one from before agent
    /// names does: tools work, but it is given no browser.
    fn check_named(&self, agent: Option<&str>) {
        let Some(name) = &self.agent else { return };
        if agent != Some(name) && !self.told_unnamed.swap(true, Ordering::Relaxed) {
            eprintln!(
                "latch: the running daemon does not know this session as agent '{name}', so it gets no browser. Update the daemon, then reconnect."
            );
        }
    }

    async fn connect(&self) -> Result<Option<Conn>, IpcError> {
        let stream = UnixStream::connect(&self.sock)
            .await
            .map_err(|_| IpcError::DaemonUnavailable)?;
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        let held = self.lease();
        let token = held.as_ref().map(|h| h.token.clone());
        let open = DataRequest::OpenSession(Opening {
            presenter: encode_presenter(&self.key.public()),
            lease: token.clone(),
            routes: self.routes.clone(),
            agent: self.agent.clone(),
            heartbeats: true,
            cancels: true,
            progress: true,
            returns: true,
            events: true,
            own: self.own,
        });
        write_line(&mut write, &open).await?;
        let nonce = match read_reply(&mut read).await? {
            DataResponse::SessionChallenge { nonce } => URL_SAFE_NO_PAD
                .decode(nonce)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| refused("the daemon's session challenge is not valid"))?,
            // A daemon that predates sessions cannot read the request.
            DataResponse::Error { code, .. } if code == "bad_request" && held.is_none() => {
                self.check_named(None);
                return Ok(None);
            }
            reply if is_restarting(&reply) => {
                *lock(&self.restarting) = Some(std::time::Instant::now());
                return Err(IpcError::DaemonUnavailable);
            }
            DataResponse::Error { code, message } if code == crate::store::home::CODE => {
                return Err(IpcError::Home(message));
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
                    agent,
                    heartbeats,
                    cancels,
                    progress,
                    returns,
                    events,
                } => {
                    self.check_named(agent.as_deref());
                    (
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
                    )
                }
                DataResponse::Error { message, .. } => return Err(refused(&message)),
                _ => return Err(refused("unexpected daemon response")),
            };
        *self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lease);

        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let heard: Heard = Arc::new(Mutex::new(std::time::Instant::now()));
        // The daemon's store is beside its socket.
        // Home's gates are not here to look up: its notes are passed on as they come.
        let db = (!crate::store::home::leads_away(&self.sock))
            .then(|| StatePaths::from_root(self.sock.with_file_name(""), None).db_file);
        tokio::spawn(read_replies(
            read,
            Arc::clone(&pending),
            Arc::clone(&heard),
            db,
        ));
        let writer = Writer::spawn(write, Arc::clone(&pending));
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
    db: Option<PathBuf>,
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
                    let gate = report
                        .gate
                        .zip(db.as_ref())
                        .and_then(|(id, db)| WaitingGate::parse(db, &id));
                    to.relay(&report.params, gate);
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

fn frame<T: Serialize>(msg: &T) -> std::io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}

pub(super) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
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
#[path = "session_client_tests.rs"]
mod tests;
