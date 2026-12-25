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

/// Pairs `bob` with `role`, writing `now` over their entry in `hub.toml` between the rounds.
async fn pair_after(role: Option<&str>, now: &str) -> (StatusCode, Value) {
    let paired = Paired::start(BOB).await;
    let mut client = paired.dial().await;
    let code = code(&paired, role).await;
    let round_2 = start(&paired, &mut client, &code).await.unwrap();
    let path = &paired.hub.state.config_path;
    let old = std::fs::read_to_string(path).unwrap();
    assert!(old.contains(BOB));
    std::fs::write(path, old.replace(BOB, now)).unwrap();
    post(&paired, &mut client, "/v1/pair/finish", round_2).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_pairs_by_what_hub_toml_says_when_it_finishes() {
    let (status, unchanged) = pair_after(None, BOB).await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    assert_eq!(unchanged["role"], "admin");

    let member = BOB.replace("admin", "member").replace("[\"api\"]", "[]");
    let (status, changed) = pair_after(None, &member).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["role"], "member");
    assert_eq!(changed["routes"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_that_was_given_holds_until_hub_toml_lists_another() {
    let no_routes = BOB.replace("[\"api\"]", "[]");
    let relisted = BOB.replace("admin", "member");
    for (given, now, role) in [
        ("member", BOB, "member"),
        ("member", no_routes.as_str(), "member"),
        ("admin", relisted.as_str(), "member"),
    ] {
        let (status, paired) = pair_after(Some(given), now).await;
        assert_eq!(status, StatusCode::OK, "{paired}");
        assert_eq!(paired["role"], role, "{given}, then {now}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_gets_no_lease_when_its_role_cannot_be_stored() {
    let paired = Paired::start(BOB).await;
    let mut client = paired.dial().await;
    let code = code(&paired, None).await;
    let round_2 = start(&paired, &mut client, &code).await.unwrap();
    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON principals
        BEGIN SELECT RAISE(ABORT, 'the disk said no'); END";
    let db = rusqlite::Connection::open(&paired.hub.state.db_path).unwrap();
    db.execute_batch(refuse).unwrap();
    let (status, refused) = post(&paired, &mut client, "/v1/pair/finish", round_2).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{refused}");
    assert!(refused.get("lease_chain_b64").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_taken_out_of_hub_toml_does_not_pair() {
    for role in [None, Some("member")] {
        let (status, refused) = pair_after(role, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    }
    let (status, refused) = pair_after(None, "[[members]]\nsubject = \n").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert!(refused.to_string().contains("ask for a new pairing code"));
}
