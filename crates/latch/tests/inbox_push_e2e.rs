//! Web Push end to end: a paired device subscribes, a mock push service on loopback receives
//! what the Hub sends, and the test decrypts it as the browser would.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/inbox.rs"]
mod support;
use support::*;

#[path = "support/push.rs"]
mod push;
use push::*;

fn browser_gate(n: &str) -> latch::store::BrowserGate {
    let now = now_unix_ms();
    latch::store::BrowserGate {
        request_id: n.repeat(32),
        decision_id: format!("d{n}"),
        operation_id: format!("op{n}"),
        lease_id: "lease".into(),
        agent: "agent-a".into(),
        identity: "mac-chrome".into(),
        origin: "https://shop.example".into(),
        class: "login".into(),
        epoch: 1,
        ticket: format!("t{n}"),
        evidence: None,
        kind: "human_step".into(),
        grants_standing: false,
        created_at_ms: now,
        expires_at_ms: now + 600_000 + n.parse::<i64>().unwrap(),
        outcome: None,
        approval_id: None,
        decided_at_ms: None,
    }
}

#[tokio::test]
async fn push_wakes_a_device_with_only_the_item_id_and_approves_nothing() {
    use aws_lc_rs::{agreement, signature};
    let mut hub = start_hub("inbox_push_allow_loopback = true\n").await;
    let home = hub.home.clone();
    let statuses = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (service, mut pushes) = push_service(std::sync::Arc::clone(&statuses)).await;
    let device = paired(&mut hub, [2; 32]).await;

    // The browser's subscription: a P-256 key and an auth secret.
    let ua = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    let auth = [4u8; 16];
    let p256dh = B64.encode(ua.compute_public_key().unwrap().as_ref());
    let subscribe = |endpoint: &str| json!({"type": "subscribe", "endpoint": endpoint, "p256dh": p256dh, "auth": B64.encode(auth)});
    // Only browser push services are accepted (loopback is this test's stand-in).
    for endpoint in [
        "https://example.com/push",
        "http://10.0.0.1/push",
        "not a url",
    ] {
        let (status, _) = api(&mut hub, &device, subscribe(endpoint)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{endpoint}");
    }
    let (status, _) = api(&mut hub, &device, subscribe(&format!("{service}/sub/1"))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, listed) = api(&mut hub, &device, json!({"type": "list"})).await;
    assert_eq!(listed["push"], true);
    let vapid = listed["vapid"].as_str().unwrap().to_owned();

    // A new waiting item sends one push: the item ID, encrypted to the device, nothing else.
    let store = Store::open(&home.join("state.db")).unwrap();
    let gate = pending(&store, 31, 600_000);
    let pushed = next_push(&mut pushes).await;
    assert!(pushed.head.starts_with("post /sub/1 "), "{}", pushed.head);
    assert_eq!(header(&pushed, "content-encoding"), "aes128gcm");
    assert_eq!(header(&pushed, "ttl"), "600");
    // The Topic header lets the service collapse repeats; it is opaque, not the item ID.
    let topic = header(&pushed, "topic");
    assert_eq!(topic.len(), 32, "{topic}");
    assert!(
        topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert!(
        !topic.contains(&gate_id(&gate).replace('-', "")[..8]),
        "{topic}"
    );
    let plain = open_push(&ua, &auth, &pushed.body);
    assert_eq!(
        serde_json::from_slice::<Value>(&plain).unwrap(),
        json!({"item": gate_id(&gate)})
    );
    assert!(!String::from_utf8_lossy(&plain).contains("Place order"));
    assert!(!String::from_utf8_lossy(&pushed.body).contains("Place order"));

    // The VAPID token names this push service, is current, and is signed by the listed key.
    // The mock lowercases its copy of the head, so read the token from the original.
    let raw = pushed
        .original_head
        .lines()
        .find_map(|l| l.strip_prefix("authorization: vapid t="))
        .unwrap();
    let (token, k) = raw.trim().split_once(", k=").unwrap();
    assert_eq!(k, vapid);
    let (input, sig) = token.rsplit_once('.').unwrap();
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, B64.decode(k).unwrap())
        .verify(input.as_bytes(), &B64.decode(sig).unwrap())
        .expect("VAPID signature");
    let claims = input.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&B64.decode(claims).unwrap()).unwrap();
    assert_eq!(claims["aud"], service);
    let exp = claims["exp"].as_i64().unwrap();
    assert!(exp > now_unix_ms() / 1000 && exp <= now_unix_ms() / 1000 + 24 * 3600);

    // The push approved nothing, and the same item is never pushed twice.
    let row = store.get_gate_by_id(gate.id).unwrap().unwrap();
    assert_eq!((row.status, row.decided_at_ms), (gate.status, None));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(pushes.try_recv().is_err(), "no repeat push");

    // A browser request is announced the same way; the agent repeating it is not.
    store.ensure_browser_tables().unwrap();
    let first = browser_gate("1");
    store.insert_browser_gate(&first).unwrap();
    store.insert_browser_gate(&browser_gate("2")).unwrap();
    let pushed = next_push(&mut pushes).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&open_push(&ua, &auth, &pushed.body)).unwrap(),
        json!({"item": first.request_id})
    );
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        pushes.try_recv().is_err(),
        "one push for a repeated request"
    );

    // A failing push service blocks nothing: the item is listed and can be decided.
    statuses.lock().unwrap().push(500);
    let failed = pending(&store, 32, 600_000);
    next_push(&mut pushes).await;
    let (_, listed) = api(&mut hub, &device, json!({"type": "list"})).await;
    assert!(
        listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == gate_id(&failed))
    );
    let (status, _) = api(
        &mut hub,
        &device,
        json!({"type": "deny", "gate": gate_id(&failed)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A subscription the push service calls gone is forgotten.
    statuses.lock().unwrap().push(410);
    pending(&store, 33, 600_000);
    next_push(&mut pushes).await;
    let mut gone = false;
    for _ in 0..50 {
        let (_, listed) = api(&mut hub, &device, json!({"type": "list"})).await;
        if listed["push"] == false {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "a 410 removes the subscription");

    // Unpairing a device forgets its subscription: nothing more is pushed to it.
    let (status, _) = api(&mut hub, &device, subscribe(&format!("{service}/sub/2"))).await;
    assert_eq!(status, StatusCode::OK);
    let (ok, text) = cli(&home, &["unpair", &device.kid]);
    assert!(ok, "{text}");
    pending(&store, 34, 600_000);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(pushes.try_recv().is_err(), "no push after unpair");
    let stored = store.get_push_subscription(&device.kid).unwrap();
    assert!(stored.is_none(), "unpair deletes the subscription");
}
