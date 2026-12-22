//! The approval inbox end to end: a real `latch hub serve`, a software device that pairs with
//! SEAM's SPAKE2+ (latch-seam's prover) and signs its requests, and a software passkey.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use http::{HeaderMap, Method, StatusCode};
use latch::{
    custody::oauth::now_unix_ms,
    pipe::tunnel::HubH2Client,
    store::{
        Store,
        grants::GrantScope,
        m2::{GateRow, NewLease},
    },
};
use latch_seam::pairing;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command, time::Duration};
use uuid::Uuid;

struct Hub {
    _dir: tempfile::TempDir,
    home: std::path::PathBuf,
    origin: String,
    client: HubH2Client,
    _child: tokio::process::Child,
}

async fn start_hub() -> Hub {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let home = dir.path().to_owned();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let origin = format!("https://localhost:{port}");
    let config = home.join("hub.toml");
    std::fs::write(
        &config,
        format!("[hub]\nbind = \"127.0.0.1:{port}\"\npublic_url = \"{origin}\"\n"),
    )
    .unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["hub", "serve", "--state-dir"])
        .arg(&home)
        .arg("--config")
        .arg(config)
        .arg("--master-key-file")
        .arg(home.join("master.key"))
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..200 {
        assert!(child.try_wait().unwrap().is_none());
        if home.join("hub-ctl.sock").exists() && home.join("hub-tls.crt").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let client = HubH2Client::connect(
        &origin,
        Some(&std::fs::read(home.join("hub-tls.crt")).unwrap()),
    )
    .await
    .unwrap();
    Hub {
        _dir: dir,
        home,
        origin,
        client,
        _child: child,
    }
}

fn cli(home: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["hub", "inbox"])
        .args(args)
        .arg("--state-dir")
        .arg(home)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(if out.status.success() {
        &out.stdout
    } else {
        &out.stderr
    })
    .into_owned();
    (out.status.success(), text)
}

/// Opens a pairing slot and returns its six digits.
fn open_pairing(home: &Path) -> String {
    let (ok, text) = cli(home, &["pair", "--label", "test phone"]);
    assert!(ok, "{text}");
    assert!(text.contains("/v1/inbox/"), "{text}");
    let code = text.split("Code: ").nth(1).unwrap();
    code.chars().take(7).filter(char::is_ascii_digit).collect()
}

async fn post(hub: &mut Hub, path: &str, body: &[u8], headers: HeaderMap) -> (StatusCode, Value) {
    let mut h = headers;
    h.insert("origin", hub.origin.parse().unwrap());
    h.insert("content-type", "application/json".parse().unwrap());
    let (status, bytes) = hub
        .client
        .send_json(Method::POST, path, Some(body.to_vec().into()), h)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn pair_step(hub: &mut Hub, frame: Value) -> (StatusCode, Value) {
    post(
        hub,
        "/v1/inbox/pair",
        frame.to_string().as_bytes(),
        HeaderMap::new(),
    )
    .await
}

/// Pairs a software device as SEAM's prover. With `tamper`, sends a wrong confirmation.
async fn pair(
    hub: &mut Hub,
    code: &str,
    device: &SigningKey,
    tamper: bool,
) -> Result<String, Value> {
    let (status, hello) = pair_step(hub, json!({"start": true})).await;
    if status != StatusCode::OK {
        return Err(hello);
    }
    assert_eq!(hello["type"], "pair_hello");
    let id = hello["pairing_id"].as_str().unwrap().to_owned();
    let secrets = pairing::derive(code, &id).unwrap();
    let x: [u8; 32] = Sha256::digest(b"inbox test scalar").into();
    let share_p = pairing::prover_share(&x, &secrets.w0);
    let caps = ["seam.pairing"];
    let key = device.verifying_key().to_bytes();
    let (status, reply) = pair_step(
        hub,
        json!({"type": "pair_share", "generation": "seam/v1", "tool": {"name": "inbox-test", "version": "1"},
               "capabilities": caps, "pairing_id": id, "key": B64.encode(key), "share": B64.encode(share_p)}),
    )
    .await;
    if status != StatusCode::OK {
        return Err(reply);
    }
    let share_v = pairing::share_from_wire(reply["share"].as_str().unwrap()).unwrap();
    let hub_key = B64.decode(reply["key"].as_str().unwrap()).unwrap();
    let cap = latch_seam::types::Capability::try_from("seam.pairing").unwrap();
    let ctx = pairing::context(
        "seam/v1",
        &id,
        std::slice::from_ref(&cap),
        std::slice::from_ref(&cap),
    );
    let parties = pairing::Parties {
        context: &ctx,
        prover_key: &key,
        verifier_key: &hub_key,
        share_p: &share_p,
        share_v: &share_v,
    };
    let keys = pairing::prover_finish(&x, &secrets, &parties).unwrap();
    // The prover checks the Hub's confirmation; a wrong code fails here.
    if !tamper {
        pairing::check_confirmation(
            &keys.k_confirm_v,
            &share_p,
            reply["confirm"].as_str().unwrap(),
        )
        .unwrap();
    }
    let mut confirm = keys.confirm_p;
    if tamper {
        confirm[0] ^= 1;
    }
    let (status, done) = pair_step(
        hub,
        json!({"type": "pair_confirm", "pairing_id": id, "confirm": B64.encode(confirm)}),
    )
    .await;
    if status != StatusCode::OK {
        return Err(done);
    }
    Ok(done["paired"].as_str().unwrap().to_owned())
}

struct Device {
    key: SigningKey,
    kid: String,
}

fn signed(hub: &Hub, device: &Device, op: Value, nonce: &str, at: i64) -> (Vec<u8>, HeaderMap) {
    let body = json!({"kid": device.kid, "at": at, "nonce": nonce, "op": op}).to_string();
    let mut message = b"latch-inbox/v1/request\0".to_vec();
    message.extend_from_slice(hub.origin.as_bytes());
    message.push(0);
    message.extend_from_slice(body.as_bytes());
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-latch-signature",
        B64.encode(device.key.sign(&message).to_bytes())
            .parse()
            .unwrap(),
    );
    (body.into_bytes(), headers)
}

async fn api(hub: &mut Hub, device: &Device, op: Value) -> (StatusCode, Value) {
    let nonce = B64.encode(Uuid::now_v7().as_bytes());
    let (body, headers) = signed(hub, device, op, &nonce, now_unix_ms());
    post(hub, "/v1/inbox/api", &body, headers).await
}

// Minimal Ed25519 software authenticator: CTAP2 none attestation, UP + UV.
fn authenticator(origin: &str, challenge: &Value, register: bool) -> Value {
    let key = SigningKey::from_bytes(&[7; 32]);
    let op = if register {
        "webauthn.create"
    } else {
        "webauthn.get"
    };
    let client =
        json!({"type":op,"challenge":challenge,"origin":origin,"crossOrigin":false}).to_string();
    let mut data = Sha256::digest(b"localhost").to_vec();
    let id = [9; 16];
    let mut response = json!({"id":B64.encode(id),"clientDataJSON":B64.encode(&client)});
    if register {
        data.extend([0x45, 0, 0, 0, 0]);
        data.extend([0; 16]);
        data.extend([0, 16]);
        data.extend(id);
        data.extend([0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32]);
        data.extend(key.verifying_key().to_bytes());
        let mut att = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        att.push(u8::try_from(data.len()).unwrap());
        att.extend(data);
        response["attestationObject"] = B64.encode(att).into();
    } else {
        data.extend([5, 0, 0, 0, 1]);
        response["authenticatorData"] = B64.encode(&data).into();
        data.extend(Sha256::digest(client));
        response["signature"] = B64.encode(key.sign(&data).to_bytes()).into();
    }
    response
}

fn pending(store: &Store, id: u8, ttl_ms: i64) -> GateRow {
    let now = now_unix_ms();
    let hash = [3; 32];
    store.put_policy(hash, &hash).unwrap();
    let lease = [id; 16];
    store
        .insert_lease(&NewLease {
            id: lease,
            root_lease_id: lease,
            parent_id: None,
            principal_id: store.ensure_local_owner(now).unwrap(),
            policy_hash: hash,
            budget_micros: None,
            expires_at_ms: now + 60_000,
        })
        .unwrap();
    store
        .create_or_get_gate(
            lease,
            "shop",
            [id; 32],
            "Place order",
            now + ttl_ms,
            now,
            50,
        )
        .unwrap()
        .unwrap()
}

fn gate_id(gate: &GateRow) -> String {
    Uuid::from_bytes(gate.id).to_string()
}

#[tokio::test]
async fn paired_device_lists_and_approves_with_one_passkey_ceremony() {
    let mut hub = start_hub().await;
    let home = hub.home.clone();

    // A wrong code fails the confirmation and burns the slot: no second try.
    let code = open_pairing(&home);
    let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
    let phone = SigningKey::from_bytes(&[1; 32]);
    assert_eq!(
        pair(&mut hub, &wrong, &phone, true).await.unwrap_err()["tag"],
        "auth.bad_confirmation"
    );
    assert_eq!(
        pair(&mut hub, &code, &phone, false).await.unwrap_err()["tag"],
        "meaning.unknown_operation"
    );

    // The right code pairs, once.
    let code = open_pairing(&home);
    let kid = pair(&mut hub, &code, &phone, false).await.unwrap();
    assert_eq!(
        kid,
        B64.encode(Sha256::digest(phone.verifying_key().to_bytes()))
    );
    assert!(pair(&mut hub, &code, &phone, false).await.is_err());
    let device = Device { key: phone, kid };
    let (ok, text) = cli(&home, &["devices"]);
    assert!(ok && text.contains("test phone"), "{text}");

    // Every request is signed, fresh, same-origin and from a paired key.
    let nonce = B64.encode([5u8; 16]);
    let (body, headers) = signed(
        &hub,
        &device,
        json!({"type": "list"}),
        &nonce,
        now_unix_ms(),
    );
    assert_eq!(
        post(&mut hub, "/v1/inbox/api", &body, headers.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&mut hub, "/v1/inbox/api", &body, headers.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (stale, stale_headers) = signed(
        &hub,
        &device,
        json!({"type": "list"}),
        &B64.encode([6u8; 16]),
        now_unix_ms() - 600_000,
    );
    assert_eq!(
        post(&mut hub, "/v1/inbox/api", &stale, stale_headers)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let stranger = Device {
        key: SigningKey::from_bytes(&[2; 32]),
        kid: device.kid.clone(),
    };
    assert_eq!(
        api(&mut hub, &stranger, json!({"type": "list"})).await.0,
        StatusCode::UNAUTHORIZED
    );
    let mut tampered = body.clone();
    tampered.extend_from_slice(b" ");
    assert_eq!(
        post(&mut hub, "/v1/inbox/api", &tampered, headers).await.0,
        StatusCode::UNAUTHORIZED
    );
    let mut cross = HeaderMap::new();
    cross.insert("origin", "https://evil.test".parse().unwrap());
    cross.insert("content-type", "application/json".parse().unwrap());
    let (status, _) = hub
        .client
        .send_json(Method::POST, "/v1/inbox/api", Some(body.into()), cross)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);

    // No passkey yet: the paired device enrolls the operator's passkey.
    let (status, list) = api(&mut hub, &device, json!({"type": "list"})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["passkey"], false);
    assert!(list["items"].as_array().unwrap().is_empty());
    let (_, start) = api(&mut hub, &device, json!({"type": "enroll_start"})).await;
    let created = authenticator(&hub.origin, &start["create"]["challenge"], true);
    let (status, _) = api(
        &mut hub,
        &device,
        json!({"type": "enroll_finish", "ticket": start["ticket"], "response": created}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        api(&mut hub, &device, json!({"type": "enroll_start"}))
            .await
            .0,
        StatusCode::CONFLICT
    );

    // Two permission requests wait in one list; one offers a standing grant.
    let store = Store::open(&home.join("state.db")).unwrap();
    let order = pending(&store, 1, 60_000);
    let other = pending(&store, 2, 60_000);
    let scope = GrantScope {
        agent: "jobs".into(),
        identity: "mac-chrome".into(),
        origin: "https://shop.example".into(),
        class: "submit".into(),
    };
    latch::hub::inbox::offer_standing_grant(&store, order.id, &scope).unwrap();
    let (_, list) = api(&mut hub, &device, json!({"type": "list"})).await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let shown = items.iter().find(|i| i["id"] == gate_id(&order)).unwrap();
    assert_eq!(shown["kind"], "permission");
    assert_eq!(shown["headline"], "Place order");
    assert_eq!(shown["digest"], "01".repeat(32));
    assert_eq!(shown["offer"]["class"], "submit");

    // An assertion binds the request it was started for: another gate's ceremony refuses it.
    let (_, a) = api(
        &mut hub,
        &device,
        json!({"type": "approve_start", "gate": gate_id(&order)}),
    )
    .await;
    let (_, b) = api(
        &mut hub,
        &device,
        json!({"type": "approve_start", "gate": gate_id(&other)}),
    )
    .await;
    let for_b = authenticator(&hub.origin, &b["get"]["challenge"], false);
    let (status, _) = api(
        &mut hub,
        &device,
        json!({"type": "approve_finish", "ticket": a["ticket"], "response": for_b}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The failed ticket is spent.
    let for_a = authenticator(&hub.origin, &a["get"]["challenge"], false);
    let (status, _) = api(
        &mut hub,
        &device,
        json!({"type": "approve_finish", "ticket": a["ticket"], "response": for_a}),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert!(
        store
            .consume_approved_gate(order.lease_id, order.request_digest, now_unix_ms())
            .unwrap()
            .is_none()
    );

    // One ceremony approves exactly one use, and "remember" creates exactly the offered grant.
    let (_, a) = api(
        &mut hub,
        &device,
        json!({"type": "approve_start", "gate": gate_id(&order)}),
    )
    .await;
    let for_a = authenticator(&hub.origin, &a["get"]["challenge"], false);
    let (status, done) = api(&mut hub, &device, json!({"type": "approve_finish", "ticket": a["ticket"], "response": for_a, "remember": true})).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(
        store
            .consume_approved_gate(order.lease_id, order.request_digest, now_unix_ms())
            .unwrap(),
        Some(order.id)
    );
    assert!(
        store
            .consume_approved_gate(order.lease_id, order.request_digest, now_unix_ms())
            .unwrap()
            .is_none()
    );
    let grant = store
        .find_standing_grant(&scope, now_unix_ms())
        .unwrap()
        .unwrap();
    assert_eq!(grant.source_gate, Some(order.id));

    // Deny needs no passkey, and a denied request is never approved afterwards.
    assert_eq!(
        api(
            &mut hub,
            &device,
            json!({"type": "deny", "gate": gate_id(&other)})
        )
        .await
        .0,
        StatusCode::OK
    );
    let for_b = authenticator(&hub.origin, &b["get"]["challenge"], false);
    let (status, _) = api(
        &mut hub,
        &device,
        json!({"type": "approve_finish", "ticket": b["ticket"], "response": for_b}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        store
            .consume_approved_gate(other.lease_id, other.request_digest, now_unix_ms())
            .unwrap()
            .is_none()
    );

    // An expired request cannot be approved.
    let late = pending(&store, 3, 300);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        api(
            &mut hub,
            &device,
            json!({"type": "approve_start", "gate": gate_id(&late)})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Standing grants are listed and revoked from the inbox, at once.
    let (_, list) = api(&mut hub, &device, json!({"type": "list"})).await;
    let grants = list["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["origin"], "https://shop.example");
    let (ok, text) = cli(&home, &["grants"]);
    assert!(
        ok && text.contains("jobs on mac-chrome at https://shop.example: submit"),
        "{text}"
    );
    let id = grants[0]["id"].clone();
    assert_eq!(
        api(&mut hub, &device, json!({"type": "revoke_grant", "id": id}))
            .await
            .0,
        StatusCode::OK
    );
    assert!(
        store
            .find_standing_grant(&scope, now_unix_ms())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        api(&mut hub, &device, json!({"type": "revoke_grant", "id": id}))
            .await
            .0,
        StatusCode::CONFLICT
    );

    // Unpairing from the CLI cuts the device off at once.
    let (ok, text) = cli(&home, &["unpair", &device.kid]);
    assert!(ok, "{text}");
    assert_eq!(
        api(&mut hub, &device, json!({"type": "list"})).await.0,
        StatusCode::UNAUTHORIZED
    );
}
