//! Shared by the inbox end-to-end tests: a real `latch hub serve`, a software device that
//! pairs with SEAM's SPAKE2+ (latch-seam's prover) and signs its requests, and a software
//! passkey.
#![allow(dead_code)]

pub(crate) use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
pub(crate) use ed25519_dalek::{Signer, SigningKey};
pub(crate) use http::{HeaderMap, Method, StatusCode};
pub(crate) use latch::{
    custody::oauth::now_unix_ms,
    pipe::tunnel::HubH2Client,
    store::{
        Store,
        m2::{GateRow, NewLease},
    },
};
pub(crate) use latch_seam::pairing;
pub(crate) use serde_json::{Value, json};
pub(crate) use sha2::{Digest, Sha256};
pub(crate) use std::{path::Path, process::Command, time::Duration};
pub(crate) use uuid::Uuid;

pub(crate) struct Hub {
    pub(crate) _dir: tempfile::TempDir,
    pub(crate) home: std::path::PathBuf,
    pub(crate) origin: String,
    pub(crate) client: HubH2Client,
    pub(crate) _child: tokio::process::Child,
}

pub(crate) async fn start_hub(extra: &str) -> Hub {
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
        format!("[hub]\nbind = \"127.0.0.1:{port}\"\npublic_url = \"{origin}\"\n{extra}"),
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

pub(crate) fn cli(home: &Path, args: &[&str]) -> (bool, String) {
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
pub(crate) fn open_pairing(home: &Path) -> String {
    let (ok, text) = cli(home, &["pair", "--label", "test phone"]);
    assert!(ok, "{text}");
    assert!(text.contains("/v1/inbox/"), "{text}");
    let code = text.split("Code: ").nth(1).unwrap();
    code.chars().take(7).filter(char::is_ascii_digit).collect()
}

pub(crate) async fn post(
    hub: &mut Hub,
    path: &str,
    body: &[u8],
    headers: HeaderMap,
) -> (StatusCode, Value) {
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

pub(crate) async fn pair_step(hub: &mut Hub, frame: Value) -> (StatusCode, Value) {
    post(
        hub,
        "/v1/inbox/pair",
        frame.to_string().as_bytes(),
        HeaderMap::new(),
    )
    .await
}

/// How a pairing attempt ends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Finish {
    /// Checks the Hub's confirmation and confirms, as the page does.
    Honest,
    /// Gives up with SEAM's `error` frame, as the page does when the Hub's confirmation
    /// does not check out (a wrong code).
    GiveUp,
    /// Sends a wrong confirmation, as a guessing prover would.
    Forge,
}

/// Pairs a software device as SEAM's prover.
pub(crate) async fn pair(
    hub: &mut Hub,
    code: &str,
    device: &SigningKey,
    finish: Finish,
) -> Result<String, Value> {
    let done = pair_reply(hub, code, device, finish).await?;
    Ok(done["paired"].as_str().unwrap().to_owned())
}

/// Pairs a device and returns its key ID and the recovery code, if one was shown.
pub(crate) async fn pair_for_code(
    hub: &mut Hub,
    code: &str,
    device: &SigningKey,
) -> (String, Option<String>) {
    let done = pair_reply(hub, code, device, Finish::Honest).await.unwrap();
    let text = |key: &str| done[key].as_str().map(str::to_owned);
    (text("paired").unwrap(), text("recovery"))
}

async fn pair_reply(
    hub: &mut Hub,
    code: &str,
    device: &SigningKey,
    finish: Finish,
) -> Result<Value, Value> {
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
    let checks = pairing::check_confirmation(
        &keys.k_confirm_v,
        &share_p,
        reply["confirm"].as_str().unwrap(),
    )
    .is_ok();
    if finish == Finish::GiveUp || (!checks && finish == Finish::Honest) {
        let frame = json!({"type": "error", "tag": "auth.bad_confirmation"});
        assert_eq!(pair_step(hub, frame).await.0, StatusCode::OK);
        return Err(json!({"tag": "auth.bad_confirmation"}));
    }
    let mut confirm = keys.confirm_p;
    if finish == Finish::Forge {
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
    Ok(done)
}

pub(crate) struct Device {
    pub(crate) key: SigningKey,
    pub(crate) kid: String,
}

pub(crate) fn signed(
    hub: &Hub,
    device: &Device,
    op: Value,
    nonce: &str,
    at: i64,
) -> (Vec<u8>, HeaderMap) {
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

pub(crate) async fn api(hub: &mut Hub, device: &Device, op: Value) -> (StatusCode, Value) {
    let nonce = B64.encode(Uuid::now_v7().as_bytes());
    let (body, headers) = signed(hub, device, op, &nonce, now_unix_ms());
    post(hub, "/v1/inbox/api", &body, headers).await
}

// Minimal Ed25519 software authenticator: CTAP2 none attestation, UP + UV.
pub(crate) fn authenticator(origin: &str, challenge: &Value, register: bool) -> Value {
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

pub(crate) fn pending(store: &Store, id: u8, ttl_ms: i64) -> GateRow {
    pending_on(store, id, "shop", ttl_ms)
}

pub(crate) fn pending_on(store: &Store, id: u8, route: &str, ttl_ms: i64) -> GateRow {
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
            expires_at_ms: now + 600_000,
        })
        .unwrap();
    store
        .create_or_get_gate(lease, route, [id; 32], "Place order", now + ttl_ms, now, 50)
        .unwrap()
        .unwrap()
}

pub(crate) fn gate_id(gate: &GateRow) -> String {
    Uuid::from_bytes(gate.id).to_string()
}

/// Opens a code and pairs the device with key `seed`.
pub(crate) async fn paired(hub: &mut Hub, seed: [u8; 32]) -> Device {
    let code = open_pairing(&hub.home.clone());
    let key = SigningKey::from_bytes(&seed);
    let kid = pair(hub, &code, &key, Finish::Honest).await.unwrap();
    Device { key, kid }
}

/// Enrolls the operator's passkey from `device`.
pub(crate) async fn enroll(hub: &mut Hub, device: &Device) {
    let (_, start) = api(hub, device, json!({"type": "enroll_start"})).await;
    let created = authenticator(&hub.origin, &start["create"]["challenge"], true);
    let finish = json!({"type": "enroll_finish", "ticket": start["ticket"], "response": created});
    assert_eq!(api(hub, device, finish).await.0, StatusCode::OK);
}

/// Starts an approval ceremony for `gate`.
pub(crate) async fn approve_start(
    hub: &mut Hub,
    device: &Device,
    gate: &GateRow,
) -> (StatusCode, Value) {
    let op = json!({"type": "approve_start", "gate": gate_id(gate)});
    api(hub, device, op).await
}

/// Finishes the ceremony `start` with the software passkey's assertion for `challenge_of`.
pub(crate) async fn approve_finish(
    hub: &mut Hub,
    device: &Device,
    start: &Value,
    challenge_of: &Value,
) -> (StatusCode, Value) {
    let response = authenticator(&hub.origin, &challenge_of["get"]["challenge"], false);
    let op = json!({"type": "approve_finish", "ticket": start["ticket"], "response": response});
    api(hub, device, op).await
}

/// Whether the gate's approval can be used (and uses it).
pub(crate) fn consume(store: &Store, gate: &GateRow) -> bool {
    store
        .consume_approved_gate(gate.lease_id, gate.request_digest, now_unix_ms())
        .unwrap()
        .is_some()
}
