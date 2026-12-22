//! An agent session's persistent connection to the daemon (PLAN L3, SEAM C0).
//!
//! The session key is generated here and never leaves this process. The connection opens with
//! a proof that this process holds the key; requests then share it, each numbered, so many can
//! wait at once. If the daemon restarts, the next request reconnects and presents the lease
//! again. A request written before the connection dropped is never resent: its reply is lost.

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
use tokio::sync::oneshot;

use super::ipc::{DataRequest, DataResponse, IPC_TIMEOUT, IpcError, send_data};
use super::session::{SessionCall, SessionProof, SessionReply};
use crate::pipe::mcp::session::{SessionKey, encode_presenter};

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<DataResponse>>>>;

struct Conn {
    write: tokio::sync::Mutex<OwnedWriteHalf>,
    pending: Pending,
    closed: Arc<AtomicBool>,
}

/// The lease a session holds, as the daemon issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldLease {
    pub token: String,
    pub lease_id: String,
    pub expires_at_ms: u64,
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
    next_id: AtomicU64,
}

impl DaemonSession {
    /// Opens a session limited to `routes` (all if `None`) on the daemon at `sock`.
    pub async fn open(sock: PathBuf, routes: Option<Vec<String>>) -> Result<Self, IpcError> {
        let key = SessionKey::generate().map_err(|e| IpcError::Io(std::io::Error::other(e)))?;
        let session = Self {
            sock,
            key,
            routes,
            lease: Mutex::default(),
            legacy: AtomicBool::new(false),
            conn: tokio::sync::Mutex::default(),
            next_id: AtomicU64::new(1),
        };
        session.live().await?;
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
        // Nothing of `req` is sent while reconnecting, so no failure there is after sending.
        let live = self.live().await.map_err(|e| match e {
            IpcError::Timeout | IpcError::ReplyLost(_) => IpcError::Io(std::io::Error::other(e)),
            other => other,
        })?;
        let Some(conn) = live else {
            return send_data(&self.sock, &req).await;
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&conn.pending).insert(id, tx);
        let sent = {
            let mut write = conn.write.lock().await;
            write_line(&mut write, &SessionCall { id, request: req }).await
        };
        if let Err(e) = sent {
            // Some of the request may have reached the daemon.
            conn.closed.store(true, Ordering::Release);
            lock(&conn.pending).remove(&id);
            return Err(IpcError::ReplyLost(e.to_string()));
        }
        match tokio::time::timeout(IPC_TIMEOUT, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(IpcError::ReplyLost("daemon closed the session".to_owned())),
            Err(_) => {
                lock(&conn.pending).remove(&id);
                Err(IpcError::Timeout)
            }
        }
    }

    /// The open connection, reconnecting if the last one dropped. `None` for an old daemon.
    async fn live(&self) -> Result<Option<Arc<Conn>>, IpcError> {
        if self.legacy.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut slot = self.conn.lock().await;
        if let Some(conn) = slot.as_ref()
            && !conn.closed.load(Ordering::Acquire)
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
            DataResponse::Error { message, .. } => return Err(refused(&message)),
            _ => return Err(refused("unexpected daemon response")),
        };
        let signature = self.key.prove(&nonce, token.as_deref());
        write_line(&mut write, &SessionProof { signature }).await?;
        let lease = match read_reply(&mut read).await? {
            DataResponse::SessionOpened {
                lease,
                lease_id,
                expires_at_ms,
            } => HeldLease {
                token: lease,
                lease_id,
                expires_at_ms,
            },
            DataResponse::Error { message, .. } => return Err(refused(&message)),
            _ => return Err(refused("unexpected daemon response")),
        };
        *self
            .lease
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lease);

        let pending: Pending = Arc::default();
        let closed = Arc::new(AtomicBool::new(false));
        tokio::spawn(read_replies(
            read,
            Arc::clone(&pending),
            Arc::clone(&closed),
        ));
        Ok(Some(Conn {
            write: tokio::sync::Mutex::new(write),
            pending,
            closed,
        }))
    }
}

/// Routes each reply to its request. When the connection ends, every request still waiting
/// learns its reply is lost.
async fn read_replies(
    mut read: BufReader<tokio::net::unix::OwnedReadHalf>,
    pending: Pending,
    closed: Arc<AtomicBool>,
) {
    let mut line = String::new();
    loop {
        line.clear();
        match read.read_line(&mut line).await {
            Ok(n) if n > 0 => {}
            _ => break,
        }
        let Ok(reply) = serde_json::from_str::<SessionReply>(line.trim()) else {
            break;
        };
        if let Some(tx) = lock(&pending).remove(&reply.id) {
            let _ = tx.send(reply.response);
        }
    }
    closed.store(true, Ordering::Release);
    lock(&pending).clear();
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
