//! Pairing a device with a Hub, one round at a time.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/paired.rs"]
mod support;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Request, StatusCode};
use hyper::client::conn::http2::SendRequest;
use latch::hub::server::send_hub_ctl;
use latch::hub::spake2::{SpakeClient, pairing_context, pairing_slot_id};
use latch::hub::state::{HubCtlRequest, HubCtlResponse};
use latch::pipe::http_proxy::ProxyBody;
use serde_json::{Value, json};
use support::{Paired, ask};

/// A code from `latch hub pair` for `bob`. With no `role`, the one in `hub.toml` is meant.
async fn code(paired: &Paired, role: Option<&str>) -> String {
    let pair = HubCtlRequest::Pair {
        subject: "bob".to_owned(),
        role: role.unwrap_or("member").to_owned(),
        role_from_config: role.is_none(),
        code: None,
    };
    match send_hub_ctl(&paired.hub.ctl_sock, &pair).await.unwrap() {
        HubCtlResponse::PairedSlot { code, .. } => code,
        other => panic!("no pairing code: {other:?}"),
    }
}

async fn post(
    paired: &Paired,
    client: &mut SendRequest<ProxyBody>,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::post(paired.url(path))
        .body(ProxyBody::full(body.to_string()))
        .unwrap();
    let (status, text) = ask(client, request).await;
    (status, serde_json::from_str(&text).unwrap())
}

/// Round 1 with `code`: what round 2 needs, or how the Hub refused.
async fn start(
    paired: &Paired,
    client: &mut SendRequest<ProxyBody>,
    code: &str,
) -> Result<Value, (StatusCode, Value)> {
    let hub_pk = paired.hub.state.hub_pk();
    let (device, share_a) = SpakeClient::start(code, &pairing_context(&hub_pk)).unwrap();
    let pair_id = pairing_slot_id(code, &hub_pk);
    let body = json!({ "pair_id": pair_id, "share_a_b64": URL_SAFE_NO_PAD.encode(share_a) });
    let (status, answer) = post(paired, client, "/v1/pair/start", body).await;
    if status != StatusCode::OK {
        return Err((status, answer));
    }
    let bytes = |name: &str| -> [u8; 32] {
        let text = answer[name].as_str().unwrap();
        URL_SAFE_NO_PAD.decode(text).unwrap().try_into().unwrap()
    };
    let session = device
        .finish(&bytes("share_b_b64"), &bytes("confirm_b_b64"))
        .unwrap();
    Ok(json!({
        "pair_id": pair_id,
        "confirm_a_b64": URL_SAFE_NO_PAD.encode(session.confirm_a),
        "device_pk_b64": URL_SAFE_NO_PAD.encode([7u8; 32]),
    }))
}

/// What `latch hub status` reads.
async fn status(paired: &Paired) -> Value {
    let answer = send_hub_ctl(&paired.hub.ctl_sock, &HubCtlRequest::Status).await;
    serde_json::to_value(answer.unwrap()).unwrap()
}

const BOB: &str = "[[members]]\nsubject = \"bob\"\nrole = \"admin\"\nroutes = [\"api\"]\n";

#[tokio::test(flavor = "multi_thread")]
async fn a_hub_says_that_pairing_stopped_until_there_is_a_new_code() {
    let paired = Paired::start(BOB).await;
    let mut client = paired.dial().await;
    let old = code(&paired, None).await;
    assert_eq!(status(&paired).await["pairing_stopped"], false);
    let wrong = json!({ "pair_id": "wrong", "share_a_b64": URL_SAFE_NO_PAD.encode([0u8; 32]) });
    for _ in 0..1_000 {
        let (refused, _) = post(&paired, &mut client, "/v1/pair/start", wrong.clone()).await;
        assert_eq!(refused, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(status(&paired).await["pairing_stopped"], true);
    let (refused, _) = start(&paired, &mut client, &old).await.unwrap_err();
    assert_eq!(refused, StatusCode::UNAUTHORIZED);

    let new = code(&paired, None).await;
    assert_eq!(status(&paired).await["pairing_stopped"], false);
    let round_2 = start(&paired, &mut client, &new).await.unwrap();
    let (paired_now, _) = post(&paired, &mut client, "/v1/pair/finish", round_2).await;
    assert_eq!(paired_now, StatusCode::OK);
}

/// A Hub from before this was added says nothing of it.
#[test]
fn the_status_of_an_older_hub_is_still_read() {
    let old = r#"{"kind":"status","hub_pk_b64":"x","routes":[],"active_revocations":0}"#;
    let read: HubCtlResponse = serde_json::from_str(old).unwrap();
    assert_eq!(
        serde_json::to_value(read).unwrap()["pairing_stopped"],
        false
    );
}
