//! How long a Hub keeps an event stream open, and how many requests one lease has open.
#![allow(clippy::unwrap_used)]

#[path = "support/paired.rs"]
mod support;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use latch::pipe::http_proxy::ProxyBody;
use support::{Laptop, Lease, Paired, Rest, ask, unfinished, within};
use tokio::task::JoinSet;

const EVENTS: &str = "/v1/events/stream";
const REVOCATIONS: &str = "/v1/leases/revocations";

/// Opens a stream and reads its greeting.
async fn watch(
    client: &mut SendRequest<ProxyBody>,
    paired: &Paired,
    lease: &Lease,
    path: &str,
) -> Incoming {
    let request = paired.signed(lease, "GET", path, ProxyBody::full(""));
    let response = within(8, client.send_request(request)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let mut body = response.into_body();
    let greeting = within(8, body.frame()).await.unwrap().unwrap();
    assert!(greeting.into_data().unwrap().starts_with(b": "));
    body
}

/// The rest of a stream, however it ends.
async fn rest(mut body: Incoming) -> String {
    let mut text = String::new();
    while let Some(Ok(frame)) = body.frame().await {
        text += std::str::from_utf8(&frame.into_data().unwrap_or_default()).unwrap();
    }
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_stream_ends_when_its_lease_expires() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    for path in [EVENTS, REVOCATIONS] {
        let start = Instant::now();
        let short = watch(&mut client, &paired, &paired.child(2_000), path).await;
        let mut other = watch(&mut client, &paired, &paired.lease, path).await;
        assert_eq!(within(8, rest(short)).await, "", "{path}");
        assert!(start.elapsed() > Duration::from_millis(1_500), "{path}");
        // The device's own lease goes on, and so does its stream.
        let more = tokio::time::timeout(Duration::from_secs(1), other.frame()).await;
        assert!(more.is_err(), "{path} ended: {more:?}");
    }
}

/// The reader hears of its own lease last, whichever other leases are revoked with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_lease_gets_the_notice_and_then_its_streams_end() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    let (first, own) = (paired.child(600_000), paired.child(600_000));
    let events = watch(&mut client, &paired, &own, EVENTS).await;
    let notices = watch(&mut client, &paired, &own, REVOCATIONS).await;

    paired
        .hub
        .state
        .broadcast_revocations(&[first.id, own.id], 1);
    let text = within(8, rest(notices)).await;
    let id = |lease: &Lease| uuid::Uuid::from_bytes(lease.id).to_string();
    let at = |lease| text.find(&id(lease));
    assert!(at(&first).is_some() && at(&first) < at(&own), "{text}");
    assert_eq!(within(8, rest(events)).await, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_whose_reader_has_gone_is_dropped() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    let state = &paired.hub.state;
    let events = watch(&mut client, &paired, &paired.lease, EVENTS).await;
    let notices = watch(&mut client, &paired, &paired.lease, REVOCATIONS).await;
    assert_eq!(state.revocation_bus.receiver_count(), 1);
    drop((events, notices));
    let gone = async {
        while state.revocation_bus.receiver_count() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    within(8, gone).await;
}

/// Asks again until the answer is `status`.
async fn until(
    status: StatusCode,
    client: &mut SendRequest<ProxyBody>,
    request: impl Fn() -> Request<ProxyBody>,
) -> String {
    let asked = async {
        loop {
            let (got, text) = ask(client, request()).await;
            if got == status {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    within(30, asked).await
}

/// Which request it was, and its answer.
type Answer = (usize, StatusCode, String);

/// Sends 257 requests that do not end, over connections that take 128 each, and waits until
/// one is refused. The other 256 are then open, and can be ended one by one.
async fn open_256(
    mut clients: [SendRequest<ProxyBody>; 3],
    request: impl Fn(usize, ProxyBody) -> Request<ProxyBody>,
) -> (BTreeMap<usize, Rest>, JoinSet<Answer>) {
    let (mut open, mut answers) = (BTreeMap::new(), JoinSet::new());
    for n in 0..257 {
        let client = &mut clients[n / 128];
        let (body, rest) = unfinished(b"four".to_vec());
        client.ready().await.unwrap();
        let response = client.send_request(request(n, body));
        answers.spawn(async move {
            let response = response.await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (n, status, String::from_utf8_lossy(&body).into_owned())
        });
        open.insert(n, rest);
    }
    let (refused, status, text) = within(60, answers.join_next()).await.unwrap().unwrap();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
    assert!(text.contains("256 requests"), "{text}");
    open.remove(&refused);
    (open, answers)
}

/// The next `count` answers, which must all be the upstream's.
async fn answered(answers: &mut JoinSet<Answer>, count: usize) {
    for _ in 0..count {
        let (n, status, text) = within(60, answers.join_next()).await.unwrap().unwrap();
        assert_eq!((status, &*text), (StatusCode::OK, "4"), "request {n}");
    }
}

/// Ends the open requests 32 at a time. Each connects to the upstream as it ends, and macOS refuses
/// connections once 128 wait to be accepted.
async fn end_all(mut open: BTreeMap<usize, Rest>, answers: &mut JoinSet<Answer>) {
    while !open.is_empty() {
        let ended: Vec<_> = std::iter::from_fn(|| open.pop_first()).take(32).collect();
        let count = ended.len();
        drop(ended);
        answered(answers, count).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_lease_may_have_256_requests_open() {
    let paired = Paired::start("").await;
    // Passed on leases count with the one they come from.
    let child = paired.child(600_000);
    let path = "/v1/up/api/x";
    let clients = [
        paired.dial().await,
        paired.dial().await,
        paired.dial().await,
    ];
    let (mut open, mut answers) = open_256(clients, |n, body| {
        let lease = [&paired.lease, &child][n % 2];
        paired.signed(lease, "POST", path, body)
    })
    .await;
    drop(open.pop_first());
    answered(&mut answers, 1).await;
    let mut client = paired.dial().await;
    let one_more = || paired.signed(&paired.lease, "POST", path, ProxyBody::full("four"));
    let text = until(StatusCode::OK, &mut client, one_more).await;
    assert_eq!(text, "4");
    assert_eq!(open.len(), 255);
    end_all(open, &mut answers).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_laptop_lease_may_have_256_requests_open() {
    let laptop = Laptop::start().await;
    let lease = laptop.lease(600_000);
    let clients = [
        laptop.dial().await,
        laptop.dial().await,
        laptop.dial().await,
    ];
    let (mut open, mut answers) = open_256(clients, |_, body| {
        laptop.request(&lease, "POST", "/x", body)
    })
    .await;
    let mut client = laptop.dial().await;
    let other = laptop.lease(600_000);
    let request = laptop.request(&other, "POST", "/x", ProxyBody::full("four"));
    assert_eq!(ask(&mut client, request).await.0, StatusCode::OK);
    drop(open.pop_first());
    answered(&mut answers, 1).await;
    let one_more = || laptop.request(&lease, "POST", "/x", ProxyBody::full("four"));
    let text = until(StatusCode::OK, &mut client, one_more).await;
    assert_eq!(text, "4");
    assert_eq!(open.len(), 255);
    end_all(open, &mut answers).await;
}

/// A response counts for as long as it is being sent, and no longer than its reader stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_may_have_32_event_streams_open() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    let mut open = Vec::new();
    for n in 0..32 {
        let path = [EVENTS, REVOCATIONS][n % 2];
        open.push(watch(&mut client, &paired, &paired.lease, path).await);
    }
    let one_more = paired.signed(&paired.lease, "GET", EVENTS, ProxyBody::full(""));
    let (status, text) = ask(&mut client, one_more).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{text}");
    assert!(text.contains("32 event streams"), "{text}");

    // They hold up no request.
    let body = ProxyBody::full("four");
    let request = paired.signed(&paired.lease, "POST", "/v1/up/api/x", body);
    assert_eq!(
        ask(&mut client, request).await,
        (StatusCode::OK, "4".to_owned())
    );

    drop(open.pop());
    let opened = async {
        loop {
            let request = paired.signed(&paired.lease, "GET", EVENTS, ProxyBody::full(""));
            let response = client.send_request(request).await.unwrap();
            if response.status() == StatusCode::OK {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    within(20, opened).await;
}
