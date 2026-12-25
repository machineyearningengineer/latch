//! The event streams a Hub keeps open for a lease, webhook events and revocations. Each ends
//! with its lease, or once its reader has gone.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use hyper::body::{Frame, Incoming};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::hub::proxy::{authenticate_dpop_request, hub_body, json_error, wait_hub_revoked};
use crate::hub::state::HubState;
use crate::pipe::http_proxy::ProxyBody;
use crate::pipe::http_proxy::helpers::{expired, wait_ended};

/// How long a revocation stream has to deliver the notice of its own lease.
const LAST_NOTICE: Duration = Duration::from_secs(1);

/// Handles `GET /v1/events/stream`: verified webhook events, on one topic or on all.
pub(super) async fn events(
    req: Request<Incoming>,
    state: Arc<HubState>,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(&state, req.headers(), "GET", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let topic_filter = req.uri().query().and_then(|q| {
        q.split('&')
            .find_map(|kv| kv.strip_prefix("topic=").map(str::to_owned))
    });

    let root_id = caller.lease.root_lease_id().0;
    let open = match state.open_streams.admit(root_id) {
        Ok(open) => open,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let (tx, rx) = mpsc::channel(32);
    let mut sub = state.events.subscribe();
    let expires = caller.lease.expires_at_ms();
    let lineage = caller.lineage;
    let body = hub_body(&state, root_id, lineage.clone(), expires, rx).holding(open);

    tokio::spawn(async move {
        let relay = async {
            let mut open = send(&tx, ": connected\n\n".to_owned()).await;
            while open {
                let ev = match sub.recv().await {
                    Ok(ev) => ev,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                if topic_filter.as_deref().is_some_and(|t| t != ev.topic) {
                    continue;
                }
                if let Ok(json) = serde_json::to_string(&ev) {
                    let text = format!("id: {}\nevent: {}\ndata: {json}\n\n", ev.id, ev.topic);
                    open = send(&tx, text).await;
                }
            }
        };
        let mut epoch = state.revoke_epoch_tx.subscribe();
        let revoked = wait_hub_revoked(&state, &mut epoch, root_id, &lineage);
        tokio::select! {
            biased;
            _ = wait_ended(revoked, expires) => {}
            () = tx.closed() => {}
            () = relay => {}
        }
    });

    sse_response(body)
}

/// Handles `GET /v1/leases/revocations`: a notice of each lease this Hub revokes. The last
/// one a reader gets is for its own lease.
pub(super) async fn revocations(
    req: Request<Incoming>,
    state: Arc<HubState>,
    request_url: &str,
) -> Response<ProxyBody> {
    let caller = match authenticate_dpop_request(&state, req.headers(), "GET", request_url) {
        Ok(c) => c,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let root_id = caller.lease.root_lease_id().0;
    let open = match state.open_streams.admit(root_id) {
        Ok(open) => open,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let (tx, rx) = mpsc::channel(32);
    let mut sub = state.revocation_bus.subscribe();
    let expires = caller.lease.expires_at_ms();
    let lineage = caller.lineage;
    // Not cut at the revoke, as other bodies are: the reader is owed the notice of it.
    let over = Box::new(move || expired(expires));
    let wait = told_or_expired(Arc::clone(&state), root_id, lineage.clone(), expires);
    let body = ProxyBody::stream_until_revoked(rx, over, wait).holding(open);

    tokio::spawn(async move {
        let own: Vec<String> = lineage
            .iter()
            .map(|id| Uuid::from_bytes(*id).to_string())
            .collect();
        let relay = async {
            let mut open = send(&tx, ": revocations\n\n".to_owned()).await;
            while open && let Ok(notice) = sub.recv().await {
                if let Ok(json) = serde_json::to_string(&notice) {
                    open = send(&tx, format!("event: revoke\ndata: {json}\n\n")).await;
                }
                if own.contains(&notice.root_lease_id) {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            () = told_or_expired(state, root_id, lineage, expires) => {}
            () = tx.closed() => {}
            () = relay => {}
        }
    });

    sse_response(body)
}

/// Resolves [`LAST_NOTICE`] after a lease is revoked, or when it expires.
async fn told_or_expired(
    state: Arc<HubState>,
    root_id: [u8; 16],
    lineage: Vec<[u8; 16]>,
    expires: u64,
) {
    let mut epoch = state.revoke_epoch_tx.subscribe();
    let told = async {
        wait_hub_revoked(&state, &mut epoch, root_id, &lineage).await;
        tokio::time::sleep(LAST_NOTICE).await;
    };
    wait_ended(told, expires).await;
}

/// Whether the stream still has a reader.
async fn send(tx: &mpsc::Sender<Result<Frame<Bytes>, std::io::Error>>, text: String) -> bool {
    tx.send(Ok(Frame::data(text.into()))).await.is_ok()
}

fn sse_response(body: ProxyBody) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(body)
        .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "sse build failed"))
}
