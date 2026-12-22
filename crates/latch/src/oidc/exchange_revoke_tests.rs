//! A revoke racing the provider call itself (#78): the call never starts
//! after a revoke it can see, and one in flight is abandoned.
#![allow(clippy::unwrap_used)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::tests::{aws, client, issuer_home, lease};
use super::*;
use crate::oidc::mock_sts::{MockSts, aws_reply};

const T0_MS: u64 = 1_800_000_000_000;

#[tokio::test]
async fn a_revoke_between_the_last_check_and_the_call_sends_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let flag = AtomicBool::new(false);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    // The third check (on entry, after signing, before STS) passes, and the
    // revoke lands right after it: the lease is marked, then purged, as
    // `revoke_lease` and `broadcast_revocations` do (#78).
    let revoked = || {
        if flag.load(Ordering::SeqCst) {
            return true;
        }
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            flag.store(true, Ordering::SeqCst);
            ex.purge(&[[0xAA; 16]]);
        }
        false
    };
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(13, "*"),
            &aws(&sts.url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Revoked), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(sts.calls(), 0, "the provider was called after the revoke");
    assert_eq!(ex.cached(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_purge_waiting_on_the_cache_lock_still_stops_the_call() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Arc::new(Exchanger::new(home.path().to_path_buf()));
    let flag = Arc::new(AtomicBool::new(false));
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let threads = Mutex::new(Vec::new());
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(Some(released));
    // After the third check passes, another thread holds the cache lock
    // while the revoke marks the lease and purges: the purge waits on that
    // lock, but its wake-up must not. The holder keeps the lock until the
    // call has returned.
    let revoked = || {
        if flag.load(Ordering::SeqCst) {
            return true;
        }
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            let (held, ready) = std::sync::mpsc::channel();
            let holder = Arc::clone(&ex);
            let released = released.lock().unwrap().take().unwrap();
            let mut t = threads.lock().unwrap();
            t.push(std::thread::spawn(move || {
                let _cache = holder.cache.lock().unwrap();
                held.send(()).unwrap();
                let _ = released.recv_timeout(std::time::Duration::from_secs(10));
            }));
            ready.recv().unwrap();
            flag.store(true, Ordering::SeqCst);
            let woken = ex.purged.subscribe();
            let purger = Arc::clone(&ex);
            t.push(std::thread::spawn(move || purger.purge(&[[0xAA; 16]])));
            // Return only once the purge has sent its wake-up.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !woken.has_changed().unwrap() {
                assert!(std::time::Instant::now() < deadline, "the purge never woke");
                std::thread::yield_now();
            }
        }
        false
    };
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(15, "*"),
            &aws(&sts.url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    release.send(()).unwrap();
    for t in threads.lock().unwrap().drain(..) {
        t.join().unwrap();
    }
    assert!(matches!(err, OidcError::Revoked), "{err}");
    assert_eq!(sts.calls(), 0, "the provider was called after the revoke");
}

#[tokio::test]
async fn a_revoke_during_the_call_abandons_it() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    // A provider that takes the request and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let (arrived_tx, arrived) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (held, _) = listener.accept().await.unwrap();
        let _ = arrived_tx.send(());
        std::future::pending::<()>().await;
        drop(held);
    });
    let ex = Arc::new(Exchanger::new(home.path().to_path_buf()));
    let flag = Arc::new(AtomicBool::new(false));
    let (ex2, flag2) = (Arc::clone(&ex), Arc::clone(&flag));
    tokio::spawn(async move {
        arrived.await.unwrap();
        flag2.store(true, Ordering::SeqCst);
        ex2.purge(&[[0xAA; 16]]);
    });
    let revoked = || flag.load(Ordering::SeqCst);
    let started = std::time::Instant::now();
    let err = ex
        .credentials(
            &master,
            &client(),
            &lease(14, "*"),
            &aws(&url),
            &revoked,
            T0_MS,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OidcError::Revoked), "{err}");
    // Well before the client's 5 s timeout.
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(ex.cached(), 0);
}
