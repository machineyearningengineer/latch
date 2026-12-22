//! The approval inbox end to end: pairing, signed requests, one passkey ceremony per
//! approval, standing grants.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/inbox.rs"]
mod support;
use support::*;

#[tokio::test]
async fn pairing_burns_a_code_on_any_failure_and_pins_one_key() {
    let mut hub = start_hub("").await;
    let home = hub.home.clone();
    let phone = SigningKey::from_bytes(&[1; 32]);

    // A wrong code: the page sees the Hub's confirmation fail and gives up, which burns the
    // code, so the right code no longer works either.
    let code = open_pairing(&home);
    let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    assert!(
        pair(&mut hub, &wrong, &phone, Finish::Honest)
            .await
            .is_err()
    );
    let burned = pair(&mut hub, &code, &phone, Finish::Honest).await;
    assert_eq!(burned.unwrap_err()["tag"], "meaning.unknown_operation");

    // A forged confirmation, and a malformed frame, burn the code too.
    let code = open_pairing(&home);
    let forged = pair(&mut hub, &code, &phone, Finish::Forge).await;
    assert_eq!(forged.unwrap_err()["tag"], "auth.bad_confirmation");
    assert!(pair(&mut hub, &code, &phone, Finish::Honest).await.is_err());
    let code = open_pairing(&home);
    let (_, hello) = pair_step(&mut hub, json!({"start": true})).await;
    let junk = json!({"type": "pair_share", "pairing_id": hello["pairing_id"], "extra": 1});
    assert_eq!(pair_step(&mut hub, junk).await.1["tag"], "schema.invalid");
    assert!(pair(&mut hub, &code, &phone, Finish::Honest).await.is_err());

    // A new code replaces an open one, so the page never has to choose between two.
    let stale = open_pairing(&home);
    let code = open_pairing(&home);
    assert!(
        pair(&mut hub, &stale, &phone, Finish::Honest)
            .await
            .is_err()
    );
    let code_again = open_pairing(&home);
    assert_ne!(code, code_again);

    // The right code pairs, once.
    let kid = pair(&mut hub, &code_again, &phone, Finish::Honest)
        .await
        .unwrap();
    assert_eq!(
        kid,
        B64.encode(Sha256::digest(phone.verifying_key().to_bytes()))
    );
    assert!(
        pair(&mut hub, &code_again, &phone, Finish::Honest)
            .await
            .is_err()
    );
    let (ok, text) = cli(&home, &["devices"]);
    assert!(ok && text.contains("test phone"), "{text}");

    // A device ID may start with `-`; the CLI still unpairs it, and only that device learns
    // it was unpaired.
    let seed = (0u8..=255)
        .map(|n| [n; 32])
        .find(|s| {
            let key = SigningKey::from_bytes(s).verifying_key().to_bytes();
            B64.encode(Sha256::digest(key)).starts_with('-')
        })
        .unwrap();
    let dash = paired(&mut hub, seed).await;
    assert!(dash.kid.starts_with('-'));
    let (ok, text) = cli(&home, &["unpair", &dash.kid]);
    assert!(ok, "{text}");
    assert_eq!(
        api(&mut hub, &dash, json!({"type": "list"})).await.0,
        StatusCode::GONE
    );
    let impostor = Device {
        key: SigningKey::from_bytes(&[200; 32]),
        kid: dash.kid.clone(),
    };
    assert_eq!(
        api(&mut hub, &impostor, json!({"type": "list"})).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn paired_device_lists_and_approves_with_one_passkey_ceremony() {
    let mut hub = start_hub("").await;
    let home = hub.home.clone();
    let device = paired(&mut hub, [1; 32]).await;

    // Every request is signed, fresh, same-origin and from a paired key.
    let nonce = B64.encode([5u8; 16]);
    let list_op = json!({"type": "list"});
    let (body, headers) = signed(&hub, &device, list_op.clone(), &nonce, now_unix_ms());
    let sent = post(&mut hub, "/v1/inbox/api", &body, headers.clone()).await;
    assert_eq!(sent.0, StatusCode::OK);
    let replayed = post(&mut hub, "/v1/inbox/api", &body, headers).await;
    assert_eq!(replayed.0, StatusCode::UNAUTHORIZED);
    let old = now_unix_ms() - 600_000;
    let (stale, stale_headers) =
        signed(&hub, &device, list_op.clone(), &B64.encode([6u8; 16]), old);
    let sent = post(&mut hub, "/v1/inbox/api", &stale, stale_headers).await;
    assert_eq!(sent.0, StatusCode::UNAUTHORIZED);
    let stranger = Device {
        key: SigningKey::from_bytes(&[2; 32]),
        kid: device.kid.clone(),
    };
    assert_eq!(
        api(&mut hub, &stranger, list_op.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    // A changed body under a fresh nonce: only the signature can refuse it.
    let fresh = B64.encode([7u8; 16]);
    let (mut tampered, headers) = signed(&hub, &device, list_op.clone(), &fresh, now_unix_ms());
    tampered.extend_from_slice(b" ");
    let sent = post(&mut hub, "/v1/inbox/api", &tampered, headers).await;
    assert_eq!(sent.0, StatusCode::UNAUTHORIZED);
    let mut cross = HeaderMap::new();
    cross.insert("origin", "https://evil.test".parse().unwrap());
    cross.insert("content-type", "application/json".parse().unwrap());
    let (status, _) = hub
        .client
        .send_json(Method::POST, "/v1/inbox/api", Some(body.into()), cross)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);

    // No passkey yet: the paired device enrolls the operator's passkey, once.
    let (status, list) = api(&mut hub, &device, list_op.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["passkey"], false);
    assert!(list["items"].as_array().unwrap().is_empty());
    enroll(&mut hub, &device).await;
    let again = api(&mut hub, &device, json!({"type": "enroll_start"})).await;
    assert_eq!(again.0, StatusCode::CONFLICT);

    // Two permission requests wait in one list; one offers a standing grant, fixed once made.
    let store = Store::open(&home.join("state.db")).unwrap();
    let order = pending(&store, 1, 60_000);
    let other = pending(&store, 2, 60_000);
    let scope = shop_scope("https://shop.example");
    let offer = latch::hub::inbox::offer_standing_grant;
    assert!(offer(&store, order.id, &scope).unwrap());
    assert!(offer(&store, order.id, &scope).unwrap());
    assert!(!offer(&store, order.id, &shop_scope("https://work.example")).unwrap());
    let (_, list) = api(&mut hub, &device, list_op.clone()).await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let shown = items.iter().find(|i| i["id"] == gate_id(&order)).unwrap();
    assert_eq!(shown["kind"], "permission");
    assert_eq!(shown["headline"], "Place order");
    assert_eq!(shown["digest"], "01".repeat(32));
    assert_eq!(shown["offer"]["origin"], "https://shop.example");

    // Remembering a scope other than the one offered is refused before any ceremony.
    let other_scope = shop_scope("https://work.example");
    let refused = approve_start(&mut hub, &device, &order, Some(&other_scope)).await;
    assert_eq!(refused.0, StatusCode::CONFLICT);

    // An assertion binds the request it was started for: another gate's ceremony refuses it,
    // and the failed ticket is spent.
    let (_, a) = approve_start(&mut hub, &device, &order, Some(&scope)).await;
    let (_, b) = approve_start(&mut hub, &device, &other, None).await;
    let crossed = approve_finish(&mut hub, &device, &a, &b).await;
    assert_eq!(crossed.0, StatusCode::FORBIDDEN);
    let spent = approve_finish(&mut hub, &device, &a, &a).await;
    assert_eq!(spent.0, StatusCode::GONE);
    assert!(!consume(&store, &order));

    // A ceremony belongs to the device that started it.
    let laptop = paired(&mut hub, [9; 32]).await;
    let (_, a) = approve_start(&mut hub, &device, &order, Some(&scope)).await;
    let theirs = approve_finish(&mut hub, &laptop, &a, &a).await;
    assert_eq!(theirs.0, StatusCode::GONE);

    // One ceremony approves exactly one use and creates exactly the offered grant; its
    // ticket cannot be used again.
    let (status, done) = approve_finish(&mut hub, &device, &a, &a).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert!(consume(&store, &order));
    assert!(!consume(&store, &order));
    let grant = store
        .find_standing_grant(&scope, now_unix_ms())
        .unwrap()
        .unwrap();
    assert_eq!(grant.source_gate, Some(order.id));
    assert_eq!(done["grant"], Uuid::from_bytes(grant.id).to_string());
    let reused = approve_finish(&mut hub, &device, &a, &a).await;
    assert_eq!(reused.0, StatusCode::GONE);

    // Deny needs no passkey, and a denied request is never approved afterwards.
    let deny = json!({"type": "deny", "gate": gate_id(&other)});
    assert_eq!(api(&mut hub, &device, deny).await.0, StatusCode::OK);
    let late = approve_finish(&mut hub, &device, &b, &b).await;
    assert_eq!(late.0, StatusCode::CONFLICT);
    assert!(!consume(&store, &other));

    // Approving without ticking the offer creates no grant.
    let plain = pending(&store, 4, 60_000);
    let plain_scope = shop_scope("https://plain.example");
    assert!(offer(&store, plain.id, &plain_scope).unwrap());
    let (_, p) = approve_start(&mut hub, &device, &plain, None).await;
    let (status, done) = approve_finish(&mut hub, &device, &p, &p).await;
    assert_eq!(
        (status, done["grant"].clone()),
        (StatusCode::OK, Value::Null)
    );
    let none = store.find_standing_grant(&plain_scope, now_unix_ms());
    assert!(none.unwrap().is_none());

    // An expired request cannot be approved, before or during the ceremony; no grant is left.
    let gone = pending(&store, 3, 300);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let before = approve_start(&mut hub, &device, &gone, None).await;
    assert_eq!(before.0, StatusCode::CONFLICT);
    let expiring = pending(&store, 5, 1_500);
    let expiring_scope = shop_scope("https://expiring.example");
    assert!(offer(&store, expiring.id, &expiring_scope).unwrap());
    let (_, e) = approve_start(&mut hub, &device, &expiring, Some(&expiring_scope)).await;
    tokio::time::sleep(Duration::from_millis(1_700)).await;
    let during = approve_finish(&mut hub, &device, &e, &e).await;
    assert_ne!(during.0, StatusCode::OK);
    assert!(!consume(&store, &expiring));
    let left = store.find_standing_grant(&expiring_scope, now_unix_ms());
    assert!(left.unwrap().is_none());

    // Standing grants are listed, every one of them, and revoked at once.
    for n in 0..120 {
        let s = shop_scope(&format!("https://site{n}.example"));
        store
            .insert_standing_grant(&s, now_unix_ms(), now_unix_ms() + 86_400_000, None)
            .unwrap();
    }
    let (_, list) = api(&mut hub, &device, list_op.clone()).await;
    let mut grants = list["grants"].as_array().unwrap().clone();
    let mut next = list["next"]["grants"].clone();
    while let Some(after) = next.as_str() {
        let op = json!({"type": "more", "of": "grants", "after": after});
        let (_, page) = api(&mut hub, &device, op).await;
        grants.extend(page["entries"].as_array().unwrap().iter().cloned());
        next = page["next"].clone();
    }
    assert_eq!(grants.len(), 121);
    let ids: std::collections::HashSet<_> = grants.iter().map(|g| g["id"].clone()).collect();
    assert_eq!(ids.len(), 121);
    let (ok, text) = cli(&home, &["grants"]);
    assert!(ok && text.lines().count() == 121, "{text}");
    assert!(text.contains("jobs on mac-chrome at https://shop.example: submit"));
    let shop = grants
        .iter()
        .find(|g| g["origin"] == "https://shop.example")
        .unwrap();
    let revoke = json!({"type": "revoke_grant", "id": shop["id"]});
    assert_eq!(
        api(&mut hub, &device, revoke.clone()).await.0,
        StatusCode::OK
    );
    assert!(
        store
            .find_standing_grant(&scope, now_unix_ms())
            .unwrap()
            .is_none()
    );
    assert_eq!(api(&mut hub, &device, revoke).await.0, StatusCode::CONFLICT);

    // Unpairing from the CLI cuts the device off at once.
    let (ok, text) = cli(&home, &["unpair", &device.kid]);
    assert!(ok, "{text}");
    assert_eq!(api(&mut hub, &device, list_op).await.0, StatusCode::GONE);
}
