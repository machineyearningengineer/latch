#![allow(clippy::unwrap_used)]
use std::sync::Arc;

use super::*;
use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;

fn router(root: &std::path::Path, key: MasterKey) -> Arc<McpRouter> {
    let paths = StatePaths::from_root(root.to_path_buf(), None);
    paths.ensure_dirs().unwrap();
    McpRouter::new(paths, key).unwrap()
}

/// A session's lease is delegated to its key, survives a router restart, and dies alone.
#[tokio::test]
async fn a_session_lease_is_its_own() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let master = MasterKey::generate().unwrap();
    let first = router(&root, master.clone());
    let (a, b) = (
        SessionKey::generate().unwrap(),
        SessionKey::generate().unwrap(),
    );
    let lease_a = first
        .open_session(a.public(), RouteScope::All, None)
        .unwrap();
    let lease_b = first
        .open_session(b.public(), RouteScope::All, None)
        .unwrap();
    assert_ne!(lease_a.lease_id(), lease_b.lease_id());
    let verified = first.verify_session(&lease_a).unwrap();
    assert_eq!(verified.holder_pk(), a.public());
    assert_eq!(verified.root_lease_id().0, lease_a.lease_id());

    // Another key cannot present the lease, even on the router that minted it.
    assert!(first.resume_session(&lease_a.token(), b.public()).is_err());

    // A restarted router (same master key) takes the lease back from its holder.
    drop(first);
    let second = router(&root, master);
    let again = second.resume_session(&lease_a.token(), a.public()).unwrap();
    assert_eq!(again.token(), lease_a.token());

    // Revoking one session by its lease ID leaves the other.
    let store = Store::open(&second.paths.db_file).unwrap();
    assert_eq!(
        store
            .revoke_lease_by_root(lease_a.lease_id(), now_unix_ms())
            .unwrap(),
        2
    );
    assert!(second.verify_session(&lease_a).is_err());
    assert!(second.resume_session(&lease_a.token(), a.public()).is_err());
    assert!(second.verify_session(&lease_b).is_ok());

    // A router with another key trusts none of them.
    let stranger = router(
        &std::env::temp_dir().join(uuid::Uuid::now_v7().to_string()),
        MasterKey::generate().unwrap(),
    );
    assert!(
        stranger
            .resume_session(&lease_b.token(), b.public())
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A lease that has already lapsed, and the token its session holds.
async fn lapsed(router: &McpRouter, key: &SessionKey, routes: RouteScope) -> SessionGrant {
    let lease = router
        .open_session_for(key.public(), routes, None, 1)
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    lease
}

fn now() -> u64 {
    u64::try_from(now_unix_ms()).unwrap()
}

/// A session open for days: its lease is renewed as it is used, under the same ID, for calls
/// that began before the renewal too, and in the store.
#[tokio::test]
async fn a_session_in_use_outlives_its_first_lease() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let master = MasterKey::generate().unwrap();
    let first = router(&root, master.clone());
    let key = SessionKey::generate().unwrap();
    let route = latch_kernel::RouteKey::parse("only").unwrap();
    let scope = RouteScope::Only([route].into());
    let lease = lapsed(&first, &key, scope.clone()).await;
    let (id, link, stale) = (lease.lease_id(), lease.jti(), lease.token());
    let running = lease.clone();

    let verified = first.verify_session(&lease).unwrap();
    assert!(verified.expires_at_ms() > now() + RENEW_WITHIN_MS);
    assert_eq!(verified.routes(), &scope);
    assert_eq!(verified.holder_pk(), key.public());
    assert_eq!((lease.lease_id(), lease.jti()), (id, link));
    assert_eq!(running.expires_at_ms(), lease.expires_at_ms());
    let store = Store::open(&first.paths.db_file).unwrap();
    for link in [id, link] {
        let row = store.get_lease(link).unwrap().unwrap();
        assert_eq!(row.expires_at_ms as u64, lease.expires_at_ms());
    }
    // One with plenty left is not signed again.
    let token = lease.token();
    first.verify_session(&lease).unwrap();
    assert_eq!(lease.token(), token);

    // After a restart, the session presents whichever version it last got.
    drop(first);
    let second = router(&root, master);
    for held in [stale, token] {
        let again = second.resume_session(&held, key.public()).unwrap();
        assert_eq!(again.lease_id(), id);
        assert!(again.expires_at_ms() > now() + RENEW_WITHIN_MS);
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Nothing renews a revoked session: not its use, not a reconnect with any version of its
/// lease, not a revoke that lands while a renewal is under way.
#[tokio::test]
async fn a_revoke_outlives_every_renewal() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let router = router(&root, MasterKey::generate().unwrap());
    let store = Store::open(&router.paths.db_file).unwrap();
    let key = SessionKey::generate().unwrap();

    // Revoked once lapsed, before any renewal.
    let idle = lapsed(&router, &key, RouteScope::All).await;
    let before = idle.token();
    assert_eq!(store.revoke_lease_by_root(idle.lease_id(), 1).unwrap(), 2);
    assert!(router.verify_session(&idle).is_err());
    assert!(router.resume_session(&before, key.public()).is_err());
    assert_eq!(idle.token(), before);

    // Revoked after one: the first version is as dead as the renewed one.
    let used = lapsed(&router, &key, RouteScope::All).await;
    let stale = used.token();
    router.verify_session(&used).unwrap();
    assert_eq!(store.revoke_lease_by_root(used.lease_id(), 1).unwrap(), 2);
    assert!(router.verify_session(&used).is_err());
    for token in [stale, used.token()] {
        assert!(router.resume_session(&token, key.public()).is_err());
    }

    // The store's own step refuses a revoked link, whatever was read before it.
    for id in [used.lease_id(), used.jti()] {
        let row = store.get_lease(id).unwrap().unwrap();
        assert_eq!(row.revoked_at_ms, Some(1));
    }
    let far = i64::MAX;
    let (id, link) = (used.lease_id(), used.jti());
    assert!(!store.renew_session_lease(id, link, far).unwrap());
    assert_ne!(store.get_lease(id).unwrap().unwrap().expires_at_ms, far);
    let _ = std::fs::remove_dir_all(&root);
}

/// Only the holder's key renews a lapsed lease, and only one this router signed.
#[tokio::test]
async fn a_lapsed_lease_is_renewed_for_its_holder_alone() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let router = router(&root, MasterKey::generate().unwrap());
    let (key, thief) = (
        SessionKey::generate().unwrap(),
        SessionKey::generate().unwrap(),
    );
    let token = lapsed(&router, &key, RouteScope::All).await.token();
    assert!(router.resume_session(&token, thief.public()).is_err());
    let mut forged = decode_lease_chain(&URL_SAFE_NO_PAD.decode(&token).unwrap()).unwrap();
    forged.root.expires_at_ms += 1;
    let forged = URL_SAFE_NO_PAD.encode(encode_lease_chain(&forged));
    assert!(router.resume_session(&forged, key.public()).is_err());
    assert!(router.resume_session(&token, key.public()).is_ok());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_proof_binds_the_key_the_nonce_and_the_lease() {
    let key = SessionKey::generate().unwrap();
    let other = SessionKey::generate().unwrap();
    let nonce = [7u8; 32];
    let sig = key.prove(&nonce, Some("lease"));
    assert!(proof_holds(&key.public(), &nonce, Some("lease"), &sig));
    assert!(!proof_holds(&other.public(), &nonce, Some("lease"), &sig));
    assert!(!proof_holds(&key.public(), &[8u8; 32], Some("lease"), &sig));
    assert!(!proof_holds(&key.public(), &nonce, Some("other"), &sig));
    assert!(!proof_holds(&key.public(), &nonce, None, &sig));
    assert!(!proof_holds(
        &key.public(),
        &nonce,
        Some("lease"),
        "not base64!"
    ));
    let pk = encode_presenter(&key.public());
    assert_eq!(parse_presenter(&pk), Some(key.public()));
    assert_eq!(parse_presenter("short"), None);
}

/// A lease the session could not present again after a reconnect is never issued.
#[tokio::test]
async fn a_lease_too_large_to_present_again_is_refused() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let router = router(&root, MasterKey::generate().unwrap());
    let key = SessionKey::generate().unwrap();
    let routes = |n: usize| {
        RouteScope::Only(
            (0..n)
                .map(|i| latch_kernel::RouteKey::parse(&format!("r{i}")).unwrap())
                .collect(),
        )
    };
    let fits = router
        .open_session(key.public(), routes(256), None)
        .unwrap();
    assert!(router.resume_session(&fits.token(), key.public()).is_ok());
    assert!(
        router
            .open_session(key.public(), routes(257), None)
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&root);
}
