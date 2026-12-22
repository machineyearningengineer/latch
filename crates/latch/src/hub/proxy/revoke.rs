//! When a Hub lease is revoked, for streams and their response bodies.

use std::sync::Arc;

use tokio::sync::watch;

use crate::hub::state::HubState;
use crate::pipe::http_proxy::RevokeCheck;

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

/// A body's revoke check for a Hub lease. Each frame reads the in-memory
/// revoked set, where `broadcast_revocations` marks a lease before anything
/// else; the store is read once, then again each time the revoke epoch
/// moves, so a frame never opens SQLite.
pub(super) fn hub_revoke_check(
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

/// Whether a Hub stream ended because of a revoke: the worker saw it
/// (`aborted`), its last frame gave way to it (`!sent`), or the body cut the
/// stream on the revoke mark before the epoch moved, closing `body_closed`
/// while the worker still waited (#111). A client that simply went away
/// closes the body too, but leaves nothing marked.
pub(super) fn ended_by_revoke(
    state: &HubState,
    root_id: [u8; 16],
    lineage: &[[u8; 16]],
    (aborted, sent, body_closed): (bool, bool, bool),
) -> bool {
    aborted || !sent || (body_closed && marked(state, root_id, lineage))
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
    fn a_stream_the_body_cut_on_the_mark_is_audited_as_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let master = MasterKey::generate().unwrap();
        let key_file = dir.path().join("master.key");
        std::fs::write(&key_file, master.encode_hex().as_bytes()).unwrap();
        let config = dir.path().join("hub.toml");
        std::fs::write(&config, "[hub]\nbind = \"127.0.0.1:0\"\n").unwrap();
        let state = HubState::init(dir.path().join("state"), config, Some(&key_file)).unwrap();
        let (root, child) = ([0xAA; 16], [0xBB; 16]);
        let lineage = [root, child];
        // A client that went away: the body is closed, nothing is marked.
        assert!(!ended_by_revoke(
            &state,
            root,
            &lineage,
            (false, true, true)
        ));
        assert!(!ended_by_revoke(
            &state,
            root,
            &lineage,
            (false, true, false)
        ));
        // Marked, the epoch not yet moved: the body cut the stream first.
        state.revoked_roots.write().unwrap().insert(child);
        assert!(ended_by_revoke(&state, root, &lineage, (false, true, true)));
        // The worker or its last frame saw the revoke itself.
        assert!(ended_by_revoke(&state, root, &lineage, (true, true, false)));
        assert!(ended_by_revoke(
            &state,
            root,
            &lineage,
            (false, false, false)
        ));
    }
}
