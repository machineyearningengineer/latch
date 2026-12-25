//! The approval inbox end to end: pairing, signed requests, one passkey ceremony per
//! approval, single use.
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

    // A share for another pairing attempt aborts the open one (SEAM's reject fixture
    // pairing-share-other-pairing).
    let code = open_pairing(&home);
    let (_, hello) = pair_step(&mut hub, json!({"start": true})).await;
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../seam/v1/fixtures/reject/pairing-share-other-pairing.json"
    ))
    .unwrap();
    let fixture: Value = serde_json::from_str(&fixture).unwrap();
    let mut other: Value = serde_json::from_str(fixture["input"].as_str().unwrap()).unwrap();
    assert_ne!(other["pairing_id"], hello["pairing_id"]);
    other["tool"]["name"] = "browser-relay".into();
    let (status, refused) = pair_step(&mut hub, other).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refused["tag"], fixture["expect"]["error"]);
    assert!(pair(&mut hub, &code, &phone, Finish::Honest).await.is_err());

    // SEAM's error frame may carry a message; it ends the open pairing.
    let code = open_pairing(&home);
    pair_step(&mut hub, json!({"start": true})).await;
    let quit = json!({"type": "error", "tag": "auth.bad_confirmation", "message": "wrong code"});
    assert_eq!(pair_step(&mut hub, quit).await.0, StatusCode::OK);
    assert!(pair(&mut hub, &code, &phone, Finish::Honest).await.is_err());

    // Frames SEAM refuses burn the code too: an unknown tag, a null message, a body too
    // large to read, and a refused start.
    let oversized =
        json!({"type": "error", "tag": "auth.bad_confirmation", "message": "x".repeat(70_000)});
    for frame in [
        json!({"type": "error", "tag": "made.up"}),
        json!({"type": "error", "tag": "auth.bad_confirmation", "message": null}),
        oversized,
        json!({"start": false}),
        json!({"start": true, "pairing_id": "another"}),
    ] {
        let code = open_pairing(&home);
        pair_step(&mut hub, json!({"start": true})).await;
        assert_ne!(pair_step(&mut hub, frame).await.0, StatusCode::OK);
        assert!(pair(&mut hub, &code, &phone, Finish::Honest).await.is_err());
    }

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
    let (status, gone) = api(&mut hub, &dash, json!({"type": "list"})).await;
    assert_eq!(
        (status, gone["unpaired"].clone()),
        (StatusCode::GONE, json!(true))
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

    // Two permission requests wait in one list.
    let store = Store::open(&home.join("state.db")).unwrap();
    let order = pending(&store, 1, 600_000);
    let other = pending(&store, 2, 600_000);
    let (_, list) = api(&mut hub, &device, list_op.clone()).await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let shown = items.iter().find(|i| i["id"] == gate_id(&order)).unwrap();
    assert_eq!(shown["kind"], "permission");
    assert_eq!(shown["headline"], "Place order");
    assert_eq!(shown["digest"], "01".repeat(32));

    // An assertion binds the request it was started for: another gate's ceremony refuses it,
    // and the failed ticket is spent.
    let (_, a) = approve_start(&mut hub, &device, &order).await;
    let (_, b) = approve_start(&mut hub, &device, &other).await;
    let crossed = approve_finish(&mut hub, &device, &a, &b).await;
    assert_eq!(crossed.0, StatusCode::FORBIDDEN);
    let spent = approve_finish(&mut hub, &device, &a, &a).await;
    assert_eq!(spent.0, StatusCode::GONE);
    assert!(!consume(&store, &order));

    // A ceremony belongs to the device that started it.
    let laptop = paired(&mut hub, [9; 32]).await;
    let (_, a) = approve_start(&mut hub, &device, &order).await;
    let theirs = approve_finish(&mut hub, &laptop, &a, &a).await;
    assert_eq!(theirs.0, StatusCode::GONE);

    // One ceremony approves exactly one use; its ticket cannot be used again.
    let (status, done) = approve_finish(&mut hub, &device, &a, &a).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert!(consume(&store, &order));
    assert!(!consume(&store, &order));
    assert_eq!(done["approved"], gate_id(&order));
    let reused = approve_finish(&mut hub, &device, &a, &a).await;
    assert_eq!(reused.0, StatusCode::GONE);

    // Deny needs no passkey, and a denied request is never approved afterwards.
    let deny = json!({"type": "deny", "gate": gate_id(&other)});
    assert_eq!(api(&mut hub, &device, deny).await.0, StatusCode::OK);
    let late = approve_finish(&mut hub, &device, &b, &b).await;
    assert_eq!(late.0, StatusCode::CONFLICT);
    assert!(!consume(&store, &other));

    // An expired request cannot be approved, before or during the ceremony.
    let gone = pending(&store, 3, 300);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let before = approve_start(&mut hub, &device, &gone).await;
    assert_eq!(before.0, StatusCode::CONFLICT);
    let expiring = pending(&store, 5, 1_500);
    let (_, e) = approve_start(&mut hub, &device, &expiring).await;
    tokio::time::sleep(Duration::from_millis(1_700)).await;
    let during = approve_finish(&mut hub, &device, &e, &e).await;
    assert_ne!(during.0, StatusCode::OK);
    assert!(!consume(&store, &expiring));

    // Every waiting request is listed, a page at a time.
    for n in 100..160u8 {
        pending_on(&store, n, &format!("route{}", n % 2), 600_000);
    }
    let (_, list) = api(&mut hub, &device, list_op.clone()).await;
    let mut items = list["items"].as_array().unwrap().clone();
    let mut next = list["next"]["items"].clone();
    assert!(next.is_string());
    while let Some(after) = next.as_str() {
        let op = json!({"type": "more", "of": "items", "after": after});
        let (_, page) = api(&mut hub, &device, op).await;
        items.extend(page["entries"].as_array().unwrap().iter().cloned());
        next = page["next"].clone();
    }
    let ids: std::collections::HashSet<_> = items.iter().map(|i| i["id"].clone()).collect();
    assert_eq!((items.len(), ids.len()), (60, 60));

    // Unpairing from the CLI cuts the device off at once.
    let (ok, text) = cli(&home, &["unpair", &device.kid]);
    assert!(ok, "{text}");
    assert_eq!(api(&mut hub, &device, list_op).await.0, StatusCode::GONE);
}

/// A lost only device: the code from its pairing lets a new one in, once, and shuts it out. The
/// new device then makes its own passkey, and what the old one approved is void.
#[tokio::test]
async fn a_recovery_code_replaces_a_lost_device_and_its_passkey() {
    let mut hub = start_hub("").await;
    let code = open_pairing(&hub.home.clone());
    let key = SigningKey::from_bytes(&[1; 32]);
    let (kid, recovery) = pair_for_code(&mut hub, &code, &key).await;
    let recovery = recovery.expect("the first pairing shows a recovery code");
    let lost = Device { key, kid };
    enroll(&mut hub, &lost).await;
    let store = Store::open(&hub.home.join("state.db")).unwrap();
    let gate = pending(&store, 1, 300_000);
    let (_, start) = approve_start(&mut hub, &lost, &gate).await;
    assert_eq!(
        approve_finish(&mut hub, &lost, &start, &start).await.0,
        StatusCode::OK
    );
    let (_, open) = approve_start(&mut hub, &lost, &pending(&store, 2, 300_000)).await;

    // A second pairing shows no code: the first one still works.
    let code = open_pairing(&hub.home.clone());
    let second = SigningKey::from_bytes(&[2; 32]);
    assert_eq!(pair_for_code(&mut hub, &code, &second).await.1, None);

    let new = SigningKey::from_bytes(&[3; 32]);
    let ask = |code: &str| {
        json!({"code": code, "key": B64.encode(new.verifying_key().to_bytes())}).to_string()
    };
    let wrong = ask("00000-00000-00000-00000-00000");
    let recover = "/v1/inbox/recover";
    let (status, _) = post(&mut hub, recover, wrong.as_bytes(), HeaderMap::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let right = ask(&recovery.to_lowercase());
    let (status, done) = post(&mut hub, recover, right.as_bytes(), HeaderMap::new()).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_ne!(done["recovery"], recovery.as_str());
    // The answer may be lost on the way: this device, and no other, gets another next code.
    let (status, more) = post(&mut hub, recover, right.as_bytes(), HeaderMap::new()).await;
    assert_eq!(status, StatusCode::OK, "{more}");
    assert_ne!(more["recovery"], done["recovery"]);
    let other = B64.encode(SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes());
    let other = json!({"code": recovery, "key": other}).to_string();
    let (status, _) = post(&mut hub, recover, other.as_bytes(), HeaderMap::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the code works once");
    let new = Device {
        key: new,
        kid: done["paired"].as_str().unwrap().to_owned(),
    };

    // The lost device is out, with the approval it had open.
    let list = json!({"type": "list"});
    assert_eq!(api(&mut hub, &lost, list.clone()).await.0, StatusCode::GONE);
    let late = approve_finish(&mut hub, &lost, &open, &open).await.0;
    assert_eq!(late, StatusCode::GONE);
    let (_, seen) = api(&mut hub, &new, list.clone()).await;
    assert_eq!(seen["devices"].as_array().unwrap().len(), 1);
    assert_eq!(seen["passkey"], false, "it may make a new passkey");
    enroll(&mut hub, &new).await;
    assert_eq!(api(&mut hub, &new, list).await.1["passkey"], true);
    // Only once.
    let again = api(&mut hub, &new, json!({"type": "enroll_start"})).await;
    assert_eq!(again.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn only_the_recovered_device_may_replace_the_passkey() {
    let mut hub = start_hub("").await;
    let first = paired(&mut hub, [1; 32]).await;
    enroll(&mut hub, &first).await;
    let second = paired(&mut hub, [2; 32]).await;
    let start = json!({"type": "enroll_start"});
    assert_eq!(api(&mut hub, &second, start).await.0, StatusCode::CONFLICT);
    // A new code could replace the passkey too, so a command at the host cannot make one.
    let (ok, text) = cli(&hub.home, &["recovery"]);
    assert!(!ok && text.contains("needs the passkey"), "{text}");
    // The passkey can, and an approval's assertion is not one for a code.
    let start = json!({"type": "recovery_start"});
    let (_, start) = api(&mut hub, &second, start).await;
    let store = Store::open(&hub.home.join("state.db")).unwrap();
    let (_, approval) = approve_start(&mut hub, &second, &pending(&store, 1, 300_000)).await;
    let finish = async |hub: &mut Hub, signed: &Value| {
        let response = authenticator(&hub.origin, &signed["get"]["challenge"], false);
        let op =
            json!({"type": "recovery_finish", "ticket": start["ticket"], "response": response});
        api(hub, &second, op).await
    };
    assert_eq!(
        finish(&mut hub, &approval).await.0,
        StatusCode::FORBIDDEN,
        "signed for an approval"
    );
    assert_eq!(finish(&mut hub, &start).await.0, StatusCode::GONE);
    let again = json!({"type": "recovery_start"});
    let (_, start) = api(&mut hub, &second, again).await;
    let response = authenticator(&hub.origin, &start["get"]["challenge"], false);
    let op = json!({"type": "recovery_finish", "ticket": start["ticket"], "response": response});
    let (status, done) = api(&mut hub, &second, op).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["recovery"].as_str().unwrap().len(), 29);
}

#[tokio::test]
async fn a_host_makes_a_new_code_until_a_passkey_exists() {
    let mut hub = start_hub("").await;
    let first = paired(&mut hub, [1; 32]).await;
    let (ok, text) = cli(&hub.home, &["recovery"]);
    assert!(ok, "{text}");
    let code = text.split("Recovery code: ").nth(1).unwrap();
    let key = SigningKey::from_bytes(&[2; 32]);
    let ask = json!({"code": &code[..29], "key": B64.encode(key.verifying_key().to_bytes())});
    let ask = ask.to_string();
    let recover = "/v1/inbox/recover";
    let (status, done) = post(&mut hub, recover, ask.as_bytes(), HeaderMap::new()).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    let list = json!({"type": "list"});
    assert_eq!(
        api(&mut hub, &first, list.clone()).await.0,
        StatusCode::GONE
    );
    // The first passkey is an ordinary one: nothing stays open to replace it.
    let kid = done["paired"].as_str().unwrap().to_owned();
    let new = Device { key, kid };
    enroll(&mut hub, &new).await;
    assert_eq!(api(&mut hub, &new, list).await.1["passkey"], true);
    let again = api(&mut hub, &new, json!({"type": "enroll_start"})).await;
    assert_eq!(again.0, StatusCode::CONFLICT);
}
