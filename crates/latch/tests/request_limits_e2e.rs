//! How much a Hub and a laptop read of a request, and for how long.
#![allow(clippy::unwrap_used)]

#[path = "support/paired.rs"]
mod support;

use http::{Request, StatusCode};
use latch::hub::webhooks::sign_webhook_body;
use latch::pipe::http_proxy::ProxyBody;
use support::{Laptop, Paired, ask, unfinished};

const KIB: usize = 1024;

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_reads_64_kib_of_a_pairing_or_exchange_request() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    for path in ["/v1/pair/start", "/v1/pair/finish", "/v1/oidc/exchange"] {
        let post = |body| Request::post(paired.url(path)).body(body).unwrap();
        let whole = post(ProxyBody::full(vec![b'x'; 64 * KIB]));
        let (status, text) = ask(&mut client, whole).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {text}");
        assert!(text.contains("JSON"), "{path}: {text}");

        // It answers at the limit, not once the body is over.
        let (body, _rest) = unfinished(vec![b'x'; 64 * KIB + 1]);
        let (status, text) = ask(&mut client, post(body)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}: {text}");
        assert!(text.contains("body exceeds 64 KiB"), "{path}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_may_be_1_mib() {
    let hook = r#"
[[webhooks]]
name = "deploy"
event_topic = "ci.deploy"
signature_header = "x-hub-signature-256"
secret_inline = "whsec_limits"
"#;
    let paired = Paired::start(hook).await;
    let mut client = paired.dial().await;
    let post = |signed: &[u8], body| {
        Request::post(paired.url("/v1/webhooks/deploy"))
            .header(
                "x-hub-signature-256",
                sign_webhook_body(b"whsec_limits", signed),
            )
            .body(body)
            .unwrap()
    };
    let whole = vec![b'x'; KIB * KIB];
    let (status, text) = ask(&mut client, post(&whole, ProxyBody::full(whole.clone()))).await;
    assert_eq!(status, StatusCode::OK, "{text}");

    let (body, _rest) = unfinished(vec![b'x'; KIB * KIB + 1]);
    let (status, text) = ask(&mut client, post(&whole, body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert!(text.contains("webhook body exceeds 1 MiB"), "{text}");
}

/// A push of keys has its own, larger limit.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_custody_push_is_still_read() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    let body = ProxyBody::full(vec![b'x'; 3 * KIB * KIB / 2]);
    let push = paired.signed(&paired.lease, "POST", "/v1/custody/push", body);
    let (status, text) = ask(&mut client, push).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(text.contains("invalid push JSON"), "{text}");
}

/// Refused at the limit: the rest of the body is never waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_hub_proxy_reads_16_mib_of_a_request() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    let post = |body| paired.signed(&paired.lease, "POST", "/v1/up/api/size", body);
    let whole = post(ProxyBody::full(vec![b'x'; 16 * KIB * KIB]));
    let (status, text) = ask(&mut client, whole).await;
    assert_eq!((status, &*text), (StatusCode::OK, "16777216"));

    let (body, _rest) = unfinished(vec![b'x'; 16 * KIB * KIB + 1]);
    let (status, text) = ask(&mut client, post(body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert!(text.contains("body exceeds 16 MiB"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_laptop_proxy_reads_16_mib_of_a_request() {
    let laptop = Laptop::start().await;
    let lease = laptop.lease(600_000);
    let mut client = laptop.dial().await;
    let post = |body| laptop.request(&lease, "POST", "/size", body);
    let whole = post(ProxyBody::full(vec![b'x'; 16 * KIB * KIB]));
    let (status, text) = ask(&mut client, whole).await;
    assert_eq!((status, &*text), (StatusCode::OK, "16777216"));

    let (body, _rest) = unfinished(vec![b'x'; 16 * KIB * KIB + 1]);
    let (status, text) = ask(&mut client, post(body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert!(text.contains("request body exceeds 16 MiB"), "{text}");
}
