//! How long a Hub keeps an event stream open, and how many requests one lease has open.
#![allow(clippy::unwrap_used)]

#[path = "support/paired.rs"]
mod support;

use std::time::{Duration, Instant};

use http::StatusCode;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use latch::pipe::http_proxy::ProxyBody;
use support::{Lease, Paired, within};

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

/// A Hub that stops caring for a reader that has gone lets go of its state.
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
