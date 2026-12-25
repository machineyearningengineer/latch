//! When a Hub lease is revoked, for streams and their response bodies.

use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use hyper::body::{Frame, Incoming};
use tokio::sync::{mpsc, watch};

use super::AuthenticatedHubCaller;
use crate::hub::state::HubState;
use crate::open_limit::Permit;
use crate::pipe::http_proxy::helpers::{expired, wait_ended};
use crate::pipe::http_proxy::{ProxyBody, RevokeCheck};

pub(crate) async fn wait_hub_revoked(
    state: &HubState,
    rx: &mut watch::Receiver<u64>,
    root_id: [u8; 16],
    lineage: &[[u8; 16]],
) {
    loop {
        if lineage
            .iter()
            .any(|id| state.is_lease_revoked(root_id, *id))
        {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Counts a request against its lease's limit and reads its body, for as long as the lease
/// lasts.
pub(super) async fn admit(
    body: Incoming,
    state: &HubState,
    caller: &AuthenticatedHubCaller,
) -> Result<(Arc<Permit>, Bytes), (StatusCode, String)> {
    let root_id = caller.lease.root_lease_id().0;
    let open = state.open_requests.admit(root_id)?;
    let mut epoch = state.revoke_epoch_tx.subscribe();
    let revoked = wait_hub_revoked(state, &mut epoch, root_id, &caller.lineage);
    // The body first: one that is already here needs no look at the store.
    tokio::select! {
        biased;
        read = crate::body::read(body, "body", crate::body::PROXIED) => Ok((open, read?)),
        why = wait_ended(revoked, caller.lease.expires_at_ms()) => {
            Err((StatusCode::FORBIDDEN, why.to_owned()))
        }
    }
}

/// A stream body for a Hub lease, cut at its revoke or at `expires` (Unix
/// ms), whether or not the client is reading.
pub(crate) fn hub_body(
    state: &Arc<HubState>,
    root_id: [u8; 16],
    lineage: Vec<[u8; 16]>,
    expires: u64,
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
) -> ProxyBody {
    let mut revoked = hub_revoke_check(state, root_id, lineage.clone());
    let check = Box::new(move || revoked() || expired(expires));
    let (state, mut epoch) = (Arc::clone(state), state.revoke_epoch_tx.subscribe());
    let wait = async move {
        let revoked = wait_hub_revoked(&state, &mut epoch, root_id, &lineage);
        wait_ended(revoked, expires).await;
    };
    ProxyBody::stream_until_revoked(rx, check, wait)
}

/// A body's revoke check for a Hub lease. Each frame reads the in-memory
/// revoked set, where `broadcast_revocations` marks a lease before anything
/// else; the store is read once, then again each time the revoke epoch
/// moves, so a frame never opens SQLite.
fn hub_revoke_check(
    state: &Arc<HubState>,
    root_id: [u8; 16],
    lineage: Vec<[u8; 16]>,
) -> RevokeCheck {
    let state = Arc::clone(state);
    let mut epoch = state.revoke_epoch_tx.subscribe();
    let mut revoked: Option<bool> = None;
    Box::new(move || {
        if revoked == Some(true) {
            return true;
        }
        if marked(&state, root_id, &lineage) {
            revoked = Some(true);
        } else if revoked.is_none() || epoch.has_changed().unwrap_or(false) {
            epoch.borrow_and_update();
            revoked = Some(
                lineage
                    .iter()
                    .any(|id| state.is_lease_revoked(root_id, *id)),
            );
        }
        revoked == Some(true)
    })
}

/// Whether `broadcast_revocations` has marked the root or any lease in the
/// lineage. It marks before purging or moving the epoch.
fn marked(state: &HubState, root_id: [u8; 16], lineage: &[[u8; 16]]) -> bool {
    let set = state
        .revoked_roots
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    set.contains(&root_id) || lineage.iter().any(|id| set.contains(id))
}

/// Whether the audit records a Hub stream as cut by a revoke: the worker
/// saw the revoke (`aborted`), or the lease is revoked when the stream ends,
/// by the in-memory mark or in the store. The body cuts on either before the
/// worker need see it (#111, #116); a revoke racing the end of a stream is
/// therefore recorded as the revoke. This reads SQLite, once per stream. Only the audit reads this:
/// usage and settlement keep what the worker saw, so a mark landing after a
/// completed stream never erases its charge.
pub(super) fn audit_as_revoked(
    state: &HubState,
    root_id: [u8; 16],
    lineage: &[[u8; 16]],
    aborted: bool,
) -> bool {
    aborted
        || lineage
            .iter()
            .any(|id| state.is_lease_revoked(root_id, *id))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::custody::crypto::MasterKey;
    use crate::custody::oauth::now_unix_ms;

    #[test]
    fn a_body_stops_once_any_lease_above_it_is_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let master = MasterKey::generate().unwrap();
        let key_file = dir.path().join("master.key");
        std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
        let config = dir.path().join("hub.toml");
        std::fs::write(&config, "[hub]\nbind = \"127.0.0.1:0\"\n").unwrap();
        let state = HubState::init(dir.path().join("state"), config, Some(&key_file)).unwrap();

        let (root, child) = ([0xAA; 16], [0xBB; 16]);
        let mut revoked = hub_revoke_check(&state, root, vec![root, child]);
        let mut other = hub_revoke_check(&state, [0xCC; 16], vec![[0xCC; 16]]);
        assert!(!revoked());
        assert!(!revoked());
        // Marked but the epoch not yet moved: the body already stops.
        let mut early = hub_revoke_check(&state, root, vec![root, child]);
        assert!(!early());
        state.revoked_roots.write().unwrap().insert(child);
        assert!(early());
        state.revoked_roots.write().unwrap().remove(&child);
        state.broadcast_revocations(&[root], now_unix_ms());
        assert!(revoked());
        assert!(revoked());
        assert!(!other());
    }

    #[test]
    fn a_stream_the_body_cut_is_audited_as_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let master = MasterKey::generate().unwrap();
        let key_file = dir.path().join("master.key");
        std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
        let config = dir.path().join("hub.toml");
        std::fs::write(&config, "[hub]\nbind = \"127.0.0.1:0\"\n").unwrap();
        let state = HubState::init(dir.path().join("state"), config, Some(&key_file)).unwrap();
        let (root, child) = ([0xAA; 16], [0xBB; 16]);
        let lineage = [root, child];
        // Nothing marked: a stream that ended, or a client that left.
        assert!(!audit_as_revoked(&state, root, &lineage, false));
        // The worker saw the revoke itself.
        assert!(audit_as_revoked(&state, root, &lineage, true));
        // Marked, the epoch not yet moved: the body may already have cut it.
        state.revoked_roots.write().unwrap().insert(child);
        assert!(audit_as_revoked(&state, root, &lineage, false));
        // Another lease's mark changes nothing.
        assert!(!audit_as_revoked(&state, [0xCC; 16], &[[0xCC; 16]], false));
        // Revoked in the store only, as another process does: a new body
        // stops on it, so the audit records it too (#116).
        let (id, now) = ([0xCC; 16], now_unix_ms());
        let store = crate::store::Store::open(&state.db_path).unwrap();
        assert!(store.insert_revoked_jti(id, now).unwrap());
        assert!(hub_revoke_check(&state, id, vec![id])());
        assert!(!marked(&state, id, &[id]));
        assert!(audit_as_revoked(&state, id, &[id], false));
    }
}
