//! How much a Hub and a laptop read of a request, and for how long.
#![allow(clippy::unwrap_used)]

#[path = "support/paired.rs"]
mod support;

use std::time::Duration;

use http::{Request, StatusCode};
use latch::hub::server::send_hub_ctl;
use latch::hub::state::{HubCtlRequest, HubCtlResponse};
use latch::hub::webhooks::sign_webhook_body;
use latch::pipe::http_proxy::ProxyBody;
use support::{Laptop, Paired, ask, unfinished, within};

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

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_waits_10_s_for_a_pairing_request() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    let (body, _rest) = unfinished(b"{".to_vec());
    let post = Request::post(paired.url("/v1/pair/start"))
        .body(body)
        .unwrap();
    let (status, text) = ask(&mut client, post).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{text}");
    assert!(text.contains("body took too long"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_waits_10_s_for_an_inbox_or_passkey_request() {
    let paired = Paired::start("").await;
    let origin = "https://hub.example.com";
    let path = &paired.hub.state.config_path;
    let public = format!("[hub]\npublic_url = \"{origin}\"\n");
    let config = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, config.replace("[hub]\n", &public)).unwrap();
    let reloaded = send_hub_ctl(&paired.hub.ctl_sock, &HubCtlRequest::Reload).await;
    assert!(matches!(reloaded, Ok(HubCtlResponse::Ok { .. })));

    let slow = async |path: &str| {
        let mut client = paired.dial().await;
        let (body, _rest) = unfinished(b"{".to_vec());
        let post = Request::post(paired.url(path))
            .header("origin", origin)
            .header("content-type", "application/json")
            .header("x-latch-ticket", "ticket")
            .body(body)
            .unwrap();
        ask(&mut client, post).await.0
    };
    let (inbox, passkey) = tokio::join!(slow("/v1/inbox/api"), slow("/v1/passkey"));
    assert_eq!(inbox, StatusCode::REQUEST_TIMEOUT);
    // The passkey page gets one answer for every refusal.
    assert_eq!(passkey, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_stops_reading_a_request_when_its_lease_ends() {
    let paired = Paired::start("").await;
    let mut client = paired.dial().await;
    for (ttl_ms, revoke, why) in [
        (2_000, false, "lease expired"),
        (600_000, true, "lease revoked"),
    ] {
        let lease = paired.child(ttl_ms);
        let (body, _rest) = unfinished(b"half".to_vec());
        let request = paired.signed(&lease, "POST", "/v1/up/api/size", body);
        let end = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if revoke {
                let id = uuid::Uuid::from_bytes(lease.id).to_string();
                paired.hub.state.revoke_target(&id).unwrap();
            }
        };
        let (answer, ()) = tokio::join!(within(8, ask(&mut client, request)), end);
        assert_eq!(answer.0, StatusCode::FORBIDDEN, "{}", answer.1);
        assert!(answer.1.contains(why), "{}", answer.1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_laptop_stops_reading_a_request_when_its_lease_ends() {
    let laptop = Laptop::start().await;
    let mut client = laptop.dial().await;
    for (ttl_ms, revoke, why) in [
        (2_000, false, "lease expired"),
        (600_000, true, "lease revoked"),
    ] {
        let lease = laptop.lease(ttl_ms);
        let (body, _rest) = unfinished(b"half".to_vec());
        let request = laptop.request(&lease, "POST", "/size", body);
        let end = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if revoke {
                assert!(laptop.state.revoke_lease(lease.lease_id).await.unwrap());
            }
        };
        let (answer, ()) = tokio::join!(within(8, ask(&mut client, request)), end);
        assert_eq!(answer.0, StatusCode::FORBIDDEN, "{}", answer.1);
        assert!(answer.1.contains(why), "{}", answer.1);
    }
}
