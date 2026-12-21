//! Exchange timing: revokes and expiry that land while an exchange runs,
//! and per-route cache entries.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, Ordering};

use super::tests::{aws, client, issuer_home, lease, never};
use super::*;
use crate::oidc::mock_sts::{MockSts, aws_reply};

const T0_MS: u64 = 1_800_000_000_000;

#[tokio::test]
async fn two_routes_never_share_credentials() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let other = Target {
        route: "s3-archive",
        ..aws(&sts.url)
    };
    for target in [aws(&sts.url), other] {
        let l = lease(1, "*");
        ex.credentials(&master, &client(), &l, &target, &never(), T0_MS)
            .await
            .unwrap();
    }
    assert_eq!((sts.calls(), ex.cached()), (2, 2));
}

#[tokio::test]
async fn a_role_sts_would_refuse_reserves_no_grant_name() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    for role in [
        "arn:aws:iam::123456789012:role//r",
        "arn:aws-cn:iam::123456789012:role/r",
    ] {
        let target = Target {
            role_arn: Some(role),
            ..aws(&sts.url)
        };
        let l = lease(2, "*");
        assert!(
            ex.credentials(&master, &client(), &l, &target, &never(), T0_MS)
                .await
                .is_err(),
            "{role}"
        );
    }
    assert_eq!((sts.calls(), ex.cached()), (0, 0));
    let issuer = Issuer::load(home.path()).unwrap().unwrap();
    assert_eq!(issuer.grants().count(), 0);
}

#[tokio::test]
async fn a_lease_that_expires_while_waiting_to_sign_reserves_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Arc::new(Exchanger::new(home.path().to_path_buf()));
    let held = Issuer::lock(home.path()).unwrap();
    let task = {
        let (ex, master, url) = (Arc::clone(&ex), master.clone(), sts.url.clone());
        tokio::spawn(async move {
            let mut short = lease(7, "*");
            short.expires_at_ms = T0_MS + 300;
            ex.credentials(&master, &client(), &short, &aws(&url), &never(), T0_MS)
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(650)).await;
    drop(held);
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(err.to_string(), "the lease has expired");
    assert_eq!((sts.calls(), ex.cached()), (0, 0));
    let issuer = Issuer::load(home.path()).unwrap().unwrap();
    assert_eq!(issuer.grants().count(), 0);
}

#[tokio::test]
async fn a_grant_retired_while_the_provider_answers_gets_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let dir = home.path().to_path_buf();
    // `oidc retire-grant` lands while STS is answering.
    let sts = MockSts::start("/", move |_, n| {
        let lock = Issuer::lock(&dir).unwrap();
        let mut issuer = lock.load().unwrap().unwrap();
        issuer.retire_grant("s3-reports", T0_MS / 1_000).unwrap();
        lock.save(&issuer).unwrap();
        (200, aws_reply(n))
    })
    .await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let l = lease(8, "*");
    let err = ex
        .credentials(&master, &client(), &l, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("retired"), "{err}");
    assert_eq!((sts.calls(), ex.cached()), (1, 0));
}

#[tokio::test]
async fn a_revoke_during_the_grant_check_of_a_hit_wins() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let l = lease(9, "*");
    ex.credentials(&master, &client(), &l, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap();
    // Not revoked on entry; revoked by the time the grant check is done.
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let revoked = || calls.fetch_add(1, Ordering::SeqCst) >= 1;
    // Holding the issuer lock proves this is the hit: a fresh exchange
    // would wait on it to sign, and the hit only reads the state.
    let held = Issuer::lock(home.path()).unwrap();
    let (http, target) = (client(), aws(&sts.url));
    let call = ex.credentials(&master, &http, &l, &target, &revoked, T0_MS);
    let err = tokio::time::timeout(std::time::Duration::from_secs(5), call)
        .await
        .expect("a hit never waits on the issuer lock")
        .unwrap_err();
    drop(held);
    assert_eq!(err.to_string(), "the lease was revoked");
    assert_eq!(sts.calls(), 1, "the hit was found, not re-exchanged");
}

#[tokio::test]
async fn a_revoke_while_waiting_to_sign_sends_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Arc::new(Exchanger::new(home.path().to_path_buf()));
    let flag = Arc::new(AtomicBool::new(false));
    // Another command holds the issuer lock, so signing waits.
    let held = Issuer::lock(home.path()).unwrap();
    let task = {
        let (ex, master, flag, url) = (
            Arc::clone(&ex),
            master.clone(),
            Arc::clone(&flag),
            sts.url.clone(),
        );
        tokio::spawn(async move {
            let revoked = move || flag.load(Ordering::SeqCst);
            let l = lease(5, "*");
            ex.credentials(&master, &client(), &l, &aws(&url), &revoked, T0_MS)
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    flag.store(true, Ordering::SeqCst);
    drop(held);
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(err.to_string(), "the lease was revoked");
    assert_eq!((sts.calls(), ex.cached()), (0, 0));
    let issuer = Issuer::load(home.path()).unwrap().unwrap();
    assert_eq!(
        issuer.grants().count(),
        0,
        "a revoked lease reserved a name"
    );
}

#[tokio::test]
async fn a_lease_that_expires_during_the_exchange_gets_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| {
        std::thread::sleep(std::time::Duration::from_millis(700));
        (200, aws_reply(n))
    })
    .await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let mut short = lease(6, "*");
    short.expires_at_ms = T0_MS + 400;
    let err = ex
        .credentials(&master, &client(), &short, &aws(&sts.url), &never(), T0_MS)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "the lease has expired");
    assert_eq!((sts.calls(), ex.cached()), (1, 0));
}

#[tokio::test]
async fn a_lease_that_expires_during_a_slow_revoke_check_gets_nothing() {
    let master = MasterKey::generate().unwrap();
    let (home, _) = issuer_home(&master);
    let sts = MockSts::start("/", |_, n| (200, aws_reply(n))).await;
    let ex = Exchanger::new(home.path().to_path_buf());
    let mut short = lease(8, "*");
    short.expires_at_ms = T0_MS + 150;
    // The proxies' revoke checks read the store; one that is slow on the
    // last call (under the cache lock) outlives the lease.
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let slow = || {
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        false
    };
    let err = ex
        .credentials(&master, &client(), &short, &aws(&sts.url), &slow, T0_MS)
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "the lease has expired");
    assert_eq!(ex.cached(), 0);
}
