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
    let lease_a = first.open_session(a.public(), RouteScope::All).unwrap();
    let lease_b = first.open_session(b.public(), RouteScope::All).unwrap();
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
    assert_eq!(again, lease_a);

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

#[tokio::test]
async fn an_expired_session_lease_is_refused() {
    let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let router = router(&root, MasterKey::generate().unwrap());
    let key = SessionKey::generate().unwrap();
    let lease = router
        .open_session_for(key.public(), RouteScope::All, 1)
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert!(router.verify_session(&lease).is_err());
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
    let fits = router.open_session(key.public(), routes(256)).unwrap();
    assert!(router.resume_session(&fits.token(), key.public()).is_ok());
    assert!(router.open_session(key.public(), routes(257)).is_err());
    let _ = std::fs::remove_dir_all(&root);
}
