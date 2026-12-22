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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use super::ipc::{DataRequest, DataResponse};
use crate::pipe::mcp::McpRouter;
use crate::pipe::mcp::session::{SessionGrant, parse_presenter, proof_holds};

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
}

/// The reply to the `SessionCall` with the same `id`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionReply {
    pub id: u64,
    pub response: DataResponse,
}

/// What a session asked for when it opened.
pub(super) struct Opening {
    pub presenter: String,
    pub lease: Option<String>,
    pub routes: Option<Vec<String>>,
}

fn refused(message: &str) -> DataResponse {
    DataResponse::Error {
        code: SESSION_REFUSED_CODE.to_owned(),
        message: message.to_owned(),
    }
}

async fn write_line<T: Serialize>(
    w: &mut tokio::net::unix::OwnedWriteHalf,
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
    answer: F,
) where
    F: Fn(DataRequest, Arc<SessionGrant>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = DataResponse> + Send + 'static,
{
    let (read, mut write) = reader.into_inner().into_split();
    let mut read = BufReader::new(read);
    let Some(grant) = open(&mut read, &mut write, opening, &router).await else {
        return;
    };
    let grant = Arc::new(grant);

    let (tx, mut rx) = mpsc::unbounded_channel::<SessionReply>();
    let writer = tokio::spawn(async move {
        while let Some(reply) = rx.recv().await {
            if write_line(&mut write, &reply).await.is_err() {
                break;
            }
        }
    });
    let mut line = String::new();
    loop {
        line.clear();
        // Only a whole line is a request: one cut off by a hang-up never runs.
        match read.read_line(&mut line).await {
            Ok(n) if n > 0 && line.ends_with('\n') => {}
            _ => break,
        }
        let Ok(call) = serde_json::from_str::<SessionCall>(line.trim()) else {
            break;
        };
        let (answer, grant, tx) = (answer.clone(), Arc::clone(&grant), tx.clone());
        tokio::spawn(async move {
            let response = answer(call.request, grant).await;
            let _ = tx.send(SessionReply {
                id: call.id,
                response,
            });
        });
    }
    // Calls already running finish; their replies go out while the session still reads.
    drop(tx);
    let _ = writer.await;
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
    let grant = match &opening.lease {
        Some(token) => router.resume_session(token, presenter),
        None => router.open_session(presenter, scope(opening.routes)),
    };
    let grant = match grant {
        Ok(grant) => grant,
        Err(e) => {
            let _ = write_line(write, &refused(&e.to_string())).await;
            return None;
        }
    };
    let opened = DataResponse::SessionOpened {
        lease: grant.token(),
        lease_id: uuid::Uuid::from_bytes(grant.lease_id()).to_string(),
        expires_at_ms: grant.expires_at_ms(),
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
