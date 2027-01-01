//! The daemon's end of an agent session's persistent connection (PLAN L3, SEAM C0).
//!
//! A session opens with `DataRequest::OpenSession`, naming its public key and, after a
//! reconnect, the lease it already holds. The daemon answers with a fresh nonce; the session
//! signs it (`SessionProof`), and only then does the daemon mint or take back the lease. After
//! that the connection carries numbered requests (`SessionCall`) whose replies (`SessionReply`)
//! come back in the order they finish, so a call waiting on a person holds up no other.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch_kernel::{RouteKey, RouteScope};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, mpsc, watch};

use super::ipc::{DataRequest, DataResponse, restarting};
use crate::pipe::http_proxy::Share;
use crate::pipe::mcp::McpRouter;
use crate::pipe::mcp::events::{EventNote, MAX_STREAMS, Refused};
use crate::pipe::mcp::progress::{self, Alive, Reporter};
use crate::pipe::mcp::session::{Attachment, SessionGrant, parse_presenter, proof_holds};

/// Most requests one session runs at once, as `latch mcp serve` admits.
const MAX_IN_FLIGHT: usize = 64;

/// Longest request line a session may send.
const MAX_LINE: usize = 16 * 1024 * 1024;

/// What a request holds while it runs and its reply is written, so the daemon is not replaced
/// under it.
pub(super) struct Activity {
    /// The daemon's updater takes it whole to replace the daemon. Asking for it whole makes new
    /// requests wait.
    pub lock: Arc<tokio::sync::RwLock<()>>,
    /// The share this connection was admitted with.
    pub opening: Share,
    /// Taken whole once the daemon stops, so replies already due are written first.
    pub replies: Arc<tokio::sync::RwLock<()>>,
    /// The daemon is stopping: a request not yet running is refused.
    pub stop: watch::Receiver<bool>,
}

/// What a line holds until it is written.
type Held = (
    Option<tokio::sync::OwnedRwLockReadGuard<()>>,
    Option<tokio::sync::OwnedRwLockReadGuard<()>>,
);

/// How long a session has to answer the daemon's challenge.
const PROOF_WAIT: Duration = Duration::from_secs(10);

/// `DataResponse::Error` code for a session the daemon will not open or take back.
pub const SESSION_REFUSED_CODE: &str = "session_refused";

/// The session's answer to the daemon's challenge.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionProof {
    pub signature: String,
}

/// A request on an open session.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionCall {
    pub id: u64,
    pub request: DataRequest,
    /// The request's agent asked for progress, on a session that negotiated it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub progress: bool,
}

/// Progress on the request `progress`, as `notifications/progress` params without the token.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionProgress {
    pub progress: u64,
    pub params: serde_json::Value,
    /// The gate a waiting note is about: once it is decided, the note is stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
}

/// A notification for the open stream `event`, in order and ahead of the reply that ends it.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionEvent {
    pub event: u64,
    #[serde(flatten)]
    pub note: EventNote,
}

/// How often the daemon tells a session it is still working on its requests.
pub const HEARTBEAT: Duration = Duration::from_secs(2);

/// Sent every [`HEARTBEAT`] while any of the session's requests runs: the daemon is alive and
/// working, however long a call waits for a person or a slow upstream.
#[derive(Debug, Serialize, Deserialize)]
pub struct Working {
    pub working: usize,
}

/// Answers a request on a connection of its own with `work`, telling its client every
/// [`HEARTBEAT`] that the daemon is still working on it. Returns the connection for the reply,
/// after the last whole beat.
pub(super) async fn beating<T>(
    mut stream: UnixStream,
    work: impl Future<Output = T>,
) -> (T, Option<UnixStream>) {
    let (working, mut done) = tokio::sync::oneshot::channel::<()>();
    let beats = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut done => return stream,
                () = tokio::time::sleep(HEARTBEAT) => {}
            }
            // The client may be gone: what it asked for still runs to its end.
            let _ = write_line(&mut stream, &Working { working: 1 }).await;
        }
    });
    let answer = work.await;
    drop(working);
    (answer, beats.await.ok())
}

/// A line the daemon writes on a session.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Outgoing {
    Reply(SessionReply),
    Working(Working),
    Progress(SessionProgress),
    Event(SessionEvent),
}

/// The reply to the `SessionCall` with the same `id`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionReply {
    pub id: u64,
    pub response: DataResponse,
}

/// What a session asks for when it opens.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Opening {
    pub presenter: String,
    /// The lease the session already holds, after a reconnect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<String>,
    /// Limits a new session's lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes: Option<Vec<String>>,
    /// The agent the session's host named (`latch mcp serve --agent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The session reads `{"working": n}` heartbeats while its requests run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub heartbeats: bool,
    /// The session may send `{"cancel": id}` to stop a request it gave up on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cancels: bool,
    /// The session reads `{"progress": id, "params": ...}` for requests that ask for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub progress: bool,
    /// The session may say that it is about to reconnect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub returns: bool,
    /// The session reads `{"event": id, ...}` for streams it opens, and sends the
    /// `*_events` requests only to a daemon that says it answers them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub events: bool,
    /// The session is for this machine's own routes, as its home is another one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own: bool,
}

/// Stops the request with this id: it gets no reply. Whatever it waited on is let go, and a
/// call already sent upstream is cancelled there too, its outcome unknown.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionCancel {
    pub cancel: u64,
}

/// The session is about to reconnect, as when its process switches to a new build: what it uses
/// upstream is kept for [`RETURN_WAIT`].
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionReturning {
    pub returning: bool,
}

/// How long a full session has to read a reply before the daemon closes it.
const OVERLOAD_WAIT: Duration = Duration::from_secs(1);

/// How long the daemon looks for lines a session sent before it hung up.
const HANG_UP_READ: Duration = Duration::from_secs(1);

/// How long a session that said it is coming back has to do so.
const RETURN_WAIT: Duration = Duration::from_secs(15);

/// A line a session writes once open.
#[derive(Deserialize)]
#[serde(untagged)]
enum Incoming {
    Call(SessionCall),
    Cancel(SessionCancel),
    Returning(SessionReturning),
}

/// The requests running on a connection, by id, so a cancel can stop one.
type Work = Arc<std::sync::Mutex<std::collections::HashMap<u64, tokio::task::AbortHandle>>>;

fn lock_work(
    work: &Work,
) -> std::sync::MutexGuard<'_, std::collections::HashMap<u64, tokio::task::AbortHandle>> {
    work.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Counts a request as running until it is dropped, however it ends.
struct Running(Arc<std::sync::atomic::AtomicUsize>);

impl Running {
    fn start(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn refused(message: &str) -> DataResponse {
    DataResponse::Error {
        code: SESSION_REFUSED_CODE.to_owned(),
        message: message.to_owned(),
    }
}

async fn write_line<T: Serialize>(
    w: &mut (impl AsyncWriteExt + Unpin),
    msg: &T,
) -> std::io::Result<()> {
    let mut out = serde_json::to_string(msg).map_err(std::io::Error::other)?;
    out.push('\n');
    w.write_all(out.as_bytes()).await?;
    w.flush().await
}

/// Proves and opens the session, then answers its requests with `answer` until it hangs up.
pub(super) async fn serve<F, Fut>(
    reader: BufReader<UnixStream>,
    opening: Opening,
    router: Arc<McpRouter>,
    activity: Activity,
    answer: F,
) where
    F: Fn(DataRequest, Arc<SessionGrant>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = DataResponse> + Send + 'static,
{
    let Activity {
        lock,
        opening: held,
        replies,
        stop,
    } = activity;
    let (read, mut write) = reader.into_inner().into_split();
    let mut read = BufReader::new(read);
    let heartbeats = opening.heartbeats;
    let progress = opening.progress;
    let Some(grant) = open(&mut read, &mut write, opening, &router).await else {
        return;
    };
    // The session's upstream processes and sessions are let go once no connection holds it.
    // Each request holds it too, so one still running after a hang-up keeps them.
    let attached = Arc::new(router.attach_session(grant.lease_id()).await);
    let grant = Arc::new(grant);
    // An idle session holds nothing that keeps the daemon from being replaced; each request
    // holds its own share while it runs and its reply is written.
    drop(held);

    let (tx, mut rx) = mpsc::channel::<(Outgoing, Held)>(MAX_IN_FLIGHT);
    // Progress waits in a queue of its own and is written only once no reply waits, and only
    // while what it reports on is still under way.
    let (notes_tx, mut notes_rx) = mpsc::channel::<(SessionProgress, Alive)>(MAX_IN_FLIGHT);
    // A request that panicked has no reply, and the call may have run: the connection ends,
    // so every request still waiting on it learns its reply is lost.
    let broken = Arc::new(tokio::sync::Notify::new());
    let writer = {
        let broken = Arc::clone(&broken);
        tokio::spawn(async move {
            loop {
                let next = tokio::select! {
                    biased;
                    () = broken.notified() => None,
                    next = rx.recv() => next,
                    Some((note, alive)) = notes_rx.recv() => {
                        if !alive.holds() {
                            continue;
                        }
                        Some((Outgoing::Progress(note), (None, None)))
                    }
                };
                let Some((reply, _held)) = next else { break };
                if write_line(&mut write, &reply).await.is_err() {
                    break;
                }
            }
        })
    };
    let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Beats while any request runs, until the last reply is written: it holds no sender, so
    // it never keeps the connection open itself.
    if heartbeats {
        let (tx, running) = (tx.downgrade(), Arc::clone(&running));
        tokio::spawn(async move {
            let mut every = tokio::time::interval(HEARTBEAT);
            every.tick().await;
            loop {
                every.tick().await;
                let Some(tx) = tx.upgrade() else { break };
                let working = running.load(std::sync::atomic::Ordering::SeqCst);
                if working > 0 {
                    let _ = tx.try_send((Outgoing::Working(Working { working }), (None, None)));
                }
            }
        });
    }
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let work: Work = Arc::default();
    let stream_slots = Arc::new(Semaphore::new(MAX_STREAMS));
    // Stopped, and so cancelled upstream, once the session hangs up.
    let mut streams = tokio::task::JoinSet::new();
    // Holds the session for one that said it is coming back.
    let mut keeping: Option<tokio::task::AbortHandle> = None;
    let mut line = String::new();
    let mut overloaded = false;
    loop {
        line.clear();
        // Only a whole line, no longer than a message may be, is a request: one cut off by a
        // hang-up never runs.
        let mut limited = (&mut read).take(MAX_LINE as u64 + 1);
        let mut reading = std::pin::pin!(limited.read_line(&mut line));
        // A session that hung up gets no more replies, but what it sent just before, as a
        // cancel, is still read.
        let read_one = tokio::select! {
            biased;
            n = &mut reading => Some(n),
            () = tx.closed() => tokio::time::timeout(HANG_UP_READ, reading).await.ok(),
        };
        let ended = !matches!(read_one, Some(Ok(n)) if n > 0 && line.ends_with('\n'));
        if ended {
            break;
        }
        let call = match serde_json::from_str::<Incoming>(line.trim()) {
            // Nothing could take its reply, so it never runs.
            Ok(Incoming::Call(_)) if tx.is_closed() => continue,
            Ok(Incoming::Call(call)) => call,
            Ok(Incoming::Cancel(SessionCancel { cancel })) => {
                if let Some(work) = lock_work(&work).remove(&cancel) {
                    work.abort();
                }
                continue;
            }
            Ok(Incoming::Returning(SessionReturning { returning })) => {
                // The last line counts, so a connection never has more than one of these.
                if let Some(earlier) = keeping.take() {
                    earlier.abort();
                }
                if returning {
                    let kept = Arc::clone(&attached);
                    let wait = tokio::spawn(async move {
                        tokio::time::sleep(RETURN_WAIT).await;
                        drop(kept);
                    });
                    keeping = Some(wait.abort_handle());
                }
                continue;
            }
            Err(_) => break,
        };
        while streams.try_join_next().is_some() {}
        if let DataRequest::StreamEvents {
            route,
            event,
            params,
        } = call.request
        {
            let stream = Stream {
                id: call.id,
                slot: Arc::clone(&stream_slots).try_acquire_owned().ok(),
                tx: tx.clone(),
                broken: Arc::clone(&broken),
                _running: Running::start(&running),
                _attached: Arc::clone(&attached),
            };
            let (router, grant, work) = (Arc::clone(&router), Arc::clone(&grant), work.clone());
            let id = call.id;
            let (lock, mut stop) = (Arc::clone(&lock), stop.clone());
            let replying = Arc::clone(&replies).try_read_owned().ok();
            let mut started = lock_work(&work);
            let task = streams.spawn({
                let work = Arc::clone(&work);
                async move {
                    // It opens as any request runs, held back by an updater. Open, it holds no
                    // share of the lock, so it never keeps the daemon from being replaced.
                    let opening = tokio::select! {
                        biased;
                        _ = stop.wait_for(|stop| *stop) => None,
                        active = lock.read_owned() => Some(active),
                    };
                    if let Some(opening) = opening {
                        drop(replying);
                        stream
                            .answer(&router, &grant, &route, &event, &params, opening)
                            .await;
                    } else {
                        stream.reply(restarting(), (None, replying)).await;
                    }
                    lock_work(&work).remove(&id);
                }
            });
            started.insert(id, task);
            continue;
        }
        // At most `MAX_IN_FLIGHT` requests run at once. One past that is refused at once, so
        // the session is always read and a cancel never waits behind a full session.
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            let refused = SessionReply {
                id: call.id,
                response: DataResponse::Error {
                    code: "too_many_requests".to_owned(),
                    message: "too many requests in flight; the request did not run".to_owned(),
                },
            };
            // A session that has stopped reading its replies is closed, not queued for.
            if tx
                .send_timeout((Outgoing::Reply(refused), (None, None)), OVERLOAD_WAIT)
                .await
                .is_err()
            {
                overloaded = true;
                break;
            }
            continue;
        };
        let replying = Arc::clone(&replies).try_read_owned().ok();
        let (answer, grant, tx) = (answer.clone(), Arc::clone(&grant), tx.clone());
        let attached = Arc::clone(&attached);
        let running = Running::start(&running);
        let broken = Arc::clone(&broken);
        // A report the writer has no room for is dropped; it holds no sender either.
        let reporter = (progress && call.progress).then(|| {
            let (notes, id) = (notes_tx.downgrade(), call.id);
            Reporter::new(move |params, alive| {
                if let Some(notes) = notes.upgrade() {
                    let report = SessionProgress {
                        progress: id,
                        params,
                        gate: alive.gate().map(crate::gate::format_gate_id),
                    };
                    let _ = notes.try_send((report, alive));
                }
            })
        });
        // Answered or cancelled, the request reports nothing more, queued reports included.
        let ending = reporter.as_ref().map(Reporter::ending);
        let (lock, mut stop) = (Arc::clone(&lock), stop.clone());
        let answering = tokio::spawn(progress::scope(reporter, async move {
            let _ending = ending;
            // An updater waiting for the running requests holds this one back. If the daemon is
            // then replaced, it never ran, and the session sends it to the next daemon.
            let active = tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return (restarting(), None),
                active = lock.read_owned() => active,
            };
            (answer(call.request, grant).await, Some(active))
        }));
        lock_work(&work).insert(call.id, answering.abort_handle());
        let work = Arc::clone(&work);
        tokio::spawn(async move {
            let _attached = attached;
            let answered = answering.await;
            lock_work(&work).remove(&call.id);
            let (response, active) = match answered {
                Ok(answered) => answered,
                // Cancelled by the session, which waits for no reply.
                Err(e) if e.is_cancelled() => return,
                Err(_) => {
                    broken.notify_one();
                    return;
                }
            };
            let reply = SessionReply {
                id: call.id,
                response,
            };
            let _ = tx.send((Outgoing::Reply(reply), (active, replying))).await;
            drop(running);
            drop(slot);
        });
    }
    drop(streams);
    if overloaded {
        // Its requests are stopped as if it had cancelled each: a gate is withdrawn, and a call
        // already sent is cancelled upstream, its outcome unknown. The connection closes now,
        // whatever the writer waits on, so the session learns that their replies are lost.
        for (_, request) in lock_work(&work).drain() {
            request.abort();
        }
        writer.abort();
        return;
    }
    // Calls already running finish; their replies go out while the session still reads.
    drop(tx);
    let _ = writer.await;
}

/// One open event stream of a session.
struct Stream {
    id: u64,
    slot: Option<tokio::sync::OwnedSemaphorePermit>,
    tx: mpsc::Sender<(Outgoing, Held)>,
    broken: Arc<tokio::sync::Notify>,
    _running: Running,
    _attached: Arc<Attachment>,
}

impl Stream {
    /// Sends the stream's events and then the reply that ends it. A session that reads slowly
    /// slows this down, until the upstream's side has too many waiting and ends the stream.
    /// `opening` is held until the upstream has been asked.
    async fn answer(
        &self,
        router: &McpRouter,
        grant: &SessionGrant,
        route: &str,
        event: &str,
        params: &serde_json::Value,
        opening: tokio::sync::OwnedRwLockReadGuard<()>,
    ) {
        let ended = if self.slot.is_none() {
            Err(Refused::too_many_streams())
        } else {
            let (notes, mut heard) = mpsc::channel(1);
            let passing = async {
                while let Some(note) = heard.recv().await {
                    let event = Outgoing::Event(SessionEvent {
                        event: self.id,
                        note,
                    });
                    if self.tx.send((event, (None, None))).await.is_err() {
                        break;
                    }
                }
            };
            let streaming = router.stream_events(route, event, params, grant, notes, opening);
            tokio::join!(streaming, passing).0
        };
        let response = match ended {
            Ok(()) => DataResponse::Events {
                result: serde_json::json!({}),
            },
            Err(error) => DataResponse::EventsRefused { error },
        };
        self.reply(response, (None, None)).await;
    }

    async fn reply(&self, response: DataResponse, held: Held) {
        let reply = SessionReply {
            id: self.id,
            response,
        };
        let _ = self.tx.send((Outgoing::Reply(reply), held)).await;
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // As for any request that panicked: the session must not wait for its reply.
        if std::thread::panicking() {
            self.broken.notify_one();
        }
    }
}

async fn open(
    read: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write: &mut tokio::net::unix::OwnedWriteHalf,
    opening: Opening,
    router: &McpRouter,
) -> Option<SessionGrant> {
    let Some(presenter) = parse_presenter(&opening.presenter) else {
        let _ = write_line(write, &refused("session key is not valid")).await;
        return None;
    };
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).ok()?;
    let challenge = DataResponse::SessionChallenge {
        nonce: URL_SAFE_NO_PAD.encode(nonce),
    };
    write_line(write, &challenge).await.ok()?;
    let mut line = String::new();
    tokio::time::timeout(PROOF_WAIT, read.read_line(&mut line))
        .await
        .ok()?
        .ok()?;
    let proof: SessionProof = serde_json::from_str(line.trim()).ok()?;
    if !proof_holds(
        &presenter,
        &nonce,
        opening.lease.as_deref(),
        &proof.signature,
    ) {
        let _ = write_line(write, &refused("session proof is not valid")).await;
        return None;
    }
    let asked = opening.agent.as_deref();
    let grant = match &opening.lease {
        Some(token) => router.resume_session(token, presenter),
        None => router.open_session(presenter, scope(opening.routes), asked),
    };
    let named = grant.and_then(|grant| Ok((router.session_agent(&grant)?, grant)));
    let (agent, mut grant) = match named {
        // A session keeps the agent it was opened for: another's would bring another's browsers.
        Ok((Some(agent), _)) if asked.is_some_and(|asked| asked != agent) => {
            let _ = write_line(write, &refused("the session is another agent's")).await;
            return None;
        }
        Ok(named) => named,
        Err(e) => {
            let _ = write_line(write, &refused(&e.to_string())).await;
            return None;
        }
    };
    grant.own = opening.own;
    let opened = DataResponse::SessionOpened {
        lease: grant.token(),
        lease_id: uuid::Uuid::from_bytes(grant.lease_id()).to_string(),
        expires_at_ms: grant.expires_at_ms(),
        agent,
        heartbeats: opening.heartbeats,
        cancels: opening.cancels,
        returns: opening.returns,
        progress: opening.progress,
        events: opening.events,
    };
    write_line(write, &opened).await.ok()?;
    Some(grant)
}

/// The routes a new session's lease covers: the ones it asked for, or all.
fn scope(routes: Option<Vec<String>>) -> RouteScope {
    match routes {
        Some(routes) => RouteScope::Only(
            routes
                .iter()
                .filter_map(|r| RouteKey::parse(r).ok())
                .collect(),
        ),
        None => RouteScope::All,
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
