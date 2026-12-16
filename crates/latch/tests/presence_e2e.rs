//! Exercise the operator socket, real TLS handler and store with software keys.
#![allow(clippy::unwrap_used)]
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use http::{HeaderMap, Method, StatusCode};
use latch::{
    custody::oauth::now_unix_ms,
    pipe::tunnel::HubH2Client,
    store::{
        Store,
        m2::{GateRow, NewLease},
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command, time::Duration};
use uuid::Uuid;

fn pending(store: &Store, id: u8) -> GateRow {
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
            expires_at_ms: now + 60000,
        })
        .unwrap();
    store
        .create_or_get_gate(
            lease,
            "api",
            [id; 32],
            "Publish draft",
            now + 60000,
            now,
            50,
        )
        .unwrap()
        .unwrap()
}

#[test]
fn enclave_signature_is_bound_and_checked_again_at_consumption() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("state.db");
    let store = Store::open(&db).unwrap();
    let now = now_unix_ms();
    let owner = store.ensure_local_owner(now).unwrap();
    let gate = pending(&store, 1);
    let other = pending(&store, 2);
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let dir = temp.path().join("state.db.presence");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("operator"),
        json!({"Mac":{"public":key.public_key().as_ref(),"wrapped":[1]}}).to_string(),
    )
    .unwrap();
    assert!(store.decide_gate(gate.id, true, owner, now).is_err());
    assert!(store.decide_gate(other.id, false, owner, now).unwrap());
    let sign = |digest: &[u8; 32]| {
        let mut challenge = blake3::Hasher::new_derive_key("Latch approval v1");
        challenge
            .update(&gate.id)
            .update(&gate.lease_id)
            .update(digest)
            .update(&gate.expires_at_ms.to_be_bytes())
            .update(&0u64.to_be_bytes());
        let signature = key
            .sign(&SystemRandom::new(), challenge.finalize().as_bytes())
            .unwrap();
        json!({"Mac":signature.as_ref()}).to_string()
    };
    let proof = dir.join(Uuid::from_bytes(gate.id).to_string());
    std::fs::write(&proof, sign(&gate.request_digest)).unwrap();
    assert!(store.decide_gate(gate.id, true, owner, now).unwrap());
    let saved = std::fs::read(&proof).unwrap();
    std::fs::write(&proof, sign(&other.request_digest)).unwrap();
    assert!(
        store
            .consume_approved_gate(gate.lease_id, gate.request_digest, now)
            .is_err()
    );
    std::fs::write(&proof, saved).unwrap();
    assert_eq!(
        store
            .consume_approved_gate(gate.lease_id, gate.request_digest, now)
            .unwrap(),
        Some(gate.id)
    );
    assert!(!proof.exists());
    assert_eq!(
        store
            .consume_approved_gate(gate.lease_id, gate.request_digest, now)
            .unwrap(),
        None
    );
}

fn link(home: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["hub", "gate", "--state-dir"])
        .arg(home)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .split_once('#')
        .unwrap()
        .1
        .to_owned()
}

async fn post(
    client: &mut HubH2Client,
    origin: &str,
    ticket: &str,
    data: Value,
    status: StatusCode,
) -> Value {
    let mut headers = HeaderMap::new();
    headers.insert("origin", origin.parse().unwrap());
    headers.insert("content-type", "application/json".parse().unwrap());
    headers.insert("x-latch-ticket", ticket.parse().unwrap());
    let (code, body) = client
        .send_json(
            Method::POST,
            "/v1/passkey",
            Some(data.to_string().into()),
            headers,
        )
        .await
        .unwrap();
    assert_eq!(code, status);
    serde_json::from_slice(&body).unwrap()
}

// Minimal Ed25519 software authenticator. CTAP2 none attestation, UP + UV.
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
        att.push(data.len() as u8);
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

#[tokio::test]
async fn passkey_enrollment_and_digest_bound_hub_approval() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let home = dir.path();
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
    let mut hub = tokio::process::Command::new(env!("CARGO_BIN_EXE_latch"))
        .args(["hub", "serve", "--state-dir"])
        .arg(home)
        .arg("--config")
        .arg(config)
        .arg("--master-key-file")
        .arg(home.join("master.key"))
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        assert!(hub.try_wait().unwrap().is_none());
        if home.join("hub-ctl.sock").exists() && home.join("hub-tls.crt").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut client = HubH2Client::connect(
        &origin,
        Some(&std::fs::read(home.join("hub-tls.crt")).unwrap()),
    )
    .await
    .unwrap();
    let ticket = link(home, &["--enroll-passkey"]);
    let ok = StatusCode::OK;
    let bad = StatusCode::FORBIDDEN;
    post(&mut client, "https://other.test", &ticket, Value::Null, bad).await;
    let reg = post(&mut client, &origin, &ticket, Value::Null, ok).await;
    let data = authenticator(&origin, &reg["create"]["challenge"], true);
    post(&mut client, &origin, &ticket, data, ok).await;
    post(&mut client, &origin, &ticket, Value::Null, bad).await;
    let store = Store::open(&home.join("state.db")).unwrap();
    let gate = pending(&store, 1);
    let other = pending(&store, 2);
    assert!(
        store
            .decide_gate(
                gate.id,
                true,
                store.ensure_local_owner(now_unix_ms()).unwrap(),
                now_unix_ms()
            )
            .is_err()
    );
    let ticket = link(home, &[&Uuid::from_bytes(gate.id).to_string(), "--passkey"]);
    let wrong = link(
        home,
        &[&Uuid::from_bytes(other.id).to_string(), "--passkey"],
    );
    let options = post(&mut client, &origin, &ticket, Value::Null, ok).await;
    let assertion = authenticator(&origin, &options["get"]["challenge"], false);
    post(&mut client, &origin, &wrong, assertion.clone(), bad).await;
    post(&mut client, &origin, &ticket, assertion.clone(), ok).await;
    post(&mut client, &origin, &ticket, assertion, bad).await;
    assert_eq!(
        store
            .consume_approved_gate(gate.lease_id, gate.request_digest, now_unix_ms())
            .unwrap(),
        Some(gate.id)
    );
    assert!(
        store
            .consume_approved_gate(other.lease_id, other.request_digest, now_unix_ms())
            .unwrap()
            .is_none()
    );
    hub.kill().await.unwrap();
    drop(store);
    let backup = home.join("backup");
    let restored = home.join("restore");
    let master =
        latch::custody::crypto::load_hub_master_key(home, Some(&home.join("master.key"))).unwrap();
    latch::hub::backup::create_hub_backup(home, &master, "temporary test passphrase", &backup)
        .unwrap();
    latch::hub::backup::restore_hub_backup(&backup, "temporary test passphrase", &restored)
        .unwrap();
    let recovered = Store::open(&restored.join("state.db")).unwrap();
    let owner = recovered.ensure_local_owner(now_unix_ms()).unwrap();
    assert!(
        recovered
            .decide_gate(other.id, true, owner, now_unix_ms())
            .is_err()
    );
    assert!(
        recovered
            .decide_gate(other.id, false, owner, now_unix_ms())
            .unwrap()
    );
}
