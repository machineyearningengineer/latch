#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;
use crate::oidc::{KeyBackend, SIGNATURE_LEN};

const T0: u64 = 1_800_000_000;
const ISS: &str = "https://issuer.example.com/latch";

fn software(master: &MasterKey) -> IssuerKey {
    IssuerKey::create(KeyBackend::Software, master).unwrap()
}

/// A new issuer whose first key has been published and activated.
fn active(master: &MasterKey) -> Issuer {
    let out = tempfile::tempdir().unwrap();
    let mut issuer = Issuer::new(ISS, "hub-1", software(master), T0).unwrap();
    issuer.publish(out.path(), T0).unwrap();
    let live = issuer.jwks(T0).unwrap();
    issuer.activate(master, &live, T0).unwrap();
    issuer
}

fn request() -> TokenRequest<'static> {
    TokenRequest {
        grant: "s3-reports",
        audience: "sts.amazonaws.com",
        lease_id: "0193f2d4-1111-7000-8000-000000000001",
    }
}

fn part(token: &str, i: usize) -> Value {
    let seg = token.split('.').nth(i).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).unwrap()).unwrap()
}

/// Verifies like a provider would, from the JWKS JSON alone.
fn verify_with_jwks(token: &str, jwks: &Value) -> Result<Value, &'static str> {
    let kid = part(token, 0)["kid"].as_str().unwrap().to_owned();
    let jwk = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .ok_or("unknown kid")?;
    let mut point = vec![0x04];
    point.extend(URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap());
    point.extend(URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap());
    let (input, sig) = token.rsplit_once('.').unwrap();
    let sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
    assert_eq!(sig.len(), SIGNATURE_LEN);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(input.as_bytes(), &sig)
        .map_err(|_| "bad signature")?;
    Ok(part(token, 1))
}

#[test]
fn minted_token_carries_the_planned_claims_and_verifies_from_the_jwks() {
    let master = MasterKey::generate().unwrap();
    let issuer = active(&master);
    let token = issuer.mint(&master, &request(), T0).unwrap();
    let header = part(&token, 0);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "JWT");
    let claims = verify_with_jwks(&token, &issuer.jwks(T0).unwrap()).unwrap();
    assert_eq!(claims["iss"], ISS);
    assert_eq!(claims["sub"], "latch:hub-1:grant:s3-reports");
    assert_eq!(claims["aud"], "sts.amazonaws.com");
    assert_eq!(claims["iat"], T0);
    assert_eq!(claims["exp"], T0 + TOKEN_TTL_SECS);
    assert_eq!(claims["latch_lease"], request().lease_id);
    let again = issuer.mint(&master, &request(), T0).unwrap();
    assert_ne!(claims["jti"], part(&again, 1)["jti"]);
    assert_eq!(claims["jti"].as_str().unwrap().len(), 22);
}

#[test]
fn discovery_matches_iss_and_names_es256() {
    let master = MasterKey::generate().unwrap();
    let issuer = Issuer::new(ISS, "hub-1", software(&master), T0).unwrap();
    let d = issuer.discovery();
    assert_eq!(d["issuer"], ISS);
    assert_eq!(d["jwks_uri"], format!("{ISS}/.well-known/jwks.json"));
    assert_eq!(d["id_token_signing_alg_values_supported"], json!(["ES256"]));
    let jwk = &issuer.jwks(T0).unwrap()["keys"][0];
    assert_eq!(jwk["kty"], "EC");
    assert_eq!(jwk["crv"], "P-256");
    assert!(
        jwk.get("d").is_none(),
        "private scalar must never be published"
    );
}

#[test]
fn the_first_key_signs_only_after_it_is_published_and_live() {
    let master = MasterKey::generate().unwrap();
    let out = tempfile::tempdir().unwrap();
    let mut issuer = Issuer::new(ISS, "hub-1", software(&master), T0).unwrap();
    assert_eq!(issuer.keys().next().unwrap().1, KeyState::Next);
    let err = issuer.mint(&master, &request(), T0).unwrap_err();
    assert!(err.to_string().contains("rotate --activate"), "{err}");
    let live = issuer.jwks(T0).unwrap();
    assert!(
        issuer.activate(&master, &live, T0).is_err(),
        "not published"
    );
    issuer.publish(out.path(), T0).unwrap();
    assert!(issuer.activate(&master, &json!({"keys": []}), T0).is_err());
    let kid = issuer.activate(&master, &live, T0).unwrap();
    let token = issuer.mint(&master, &request(), T0).unwrap();
    assert_eq!(part(&token, 0)["kid"], kid.as_str());
}

#[test]
fn rotation_publishes_before_signing_and_retires_after_expiry() {
    let master = MasterKey::generate().unwrap();
    let out = tempfile::tempdir().unwrap();
    let mut issuer = active(&master);
    issuer.publish(out.path(), T0).unwrap();
    let old_kid = issuer.keys().next().unwrap().0.kid().to_owned();
    let old_token = issuer.mint(&master, &request(), T0).unwrap();

    issuer
        .prepare(&master, software(&master), T0 + 10, false)
        .unwrap();
    assert!(
        issuer
            .prepare(&master, software(&master), T0 + 10, false)
            .is_err()
    );
    let token = issuer.mint(&master, &request(), T0 + 10).unwrap();
    assert_eq!(
        part(&token, 0)["kid"],
        old_kid.as_str(),
        "next key must not sign"
    );
    let stale_live = issuer.jwks(T0).unwrap();
    assert!(
        issuer.activate(&master, &stale_live, T0 + 20).is_err(),
        "not published yet"
    );

    issuer.publish(out.path(), T0 + 20).unwrap();
    assert!(
        issuer
            .activate(&master, &json!({"keys": []}), T0 + 30)
            .is_err(),
        "live JWKS does not list the next key"
    );
    let live: Value =
        serde_json::from_slice(&fs::read(out.path().join(".well-known/jwks.json")).unwrap())
            .unwrap();
    assert_eq!(live["keys"].as_array().unwrap().len(), 2);
    let new_kid = issuer.activate(&master, &live, T0 + 30).unwrap();
    assert_ne!(new_kid, old_kid);

    let token = issuer.mint(&master, &request(), T0 + 31).unwrap();
    assert_eq!(part(&token, 0)["kid"], new_kid.as_str());
    let retire = T0 + 30 + TOKEN_TTL_SECS + CLOCK_SKEW_SECS;
    assert!(verify_with_jwks(&old_token, &issuer.jwks(retire - 1).unwrap()).is_ok());
    assert!(verify_with_jwks(&token, &issuer.jwks(retire - 1).unwrap()).is_ok());
    assert_eq!(
        verify_with_jwks(&old_token, &issuer.jwks(retire).unwrap()),
        Err("unknown kid")
    );
    issuer.publish(out.path(), retire).unwrap();
    assert_eq!(issuer.keys().count(), 1);
}

#[test]
fn activation_needs_the_whole_published_jwks_and_a_key_that_signs_here() {
    let master = MasterKey::generate().unwrap();
    let out = tempfile::tempdir().unwrap();
    let mut issuer = active(&master);
    issuer
        .prepare(&master, software(&master), T0 + 10, false)
        .unwrap();
    issuer.publish(out.path(), T0 + 20).unwrap();
    let live = issuer.jwks(T0 + 20).unwrap();
    let keys = live["keys"].as_array().unwrap();
    let next_kid = issuer.keys().nth(1).unwrap().0.kid().to_owned();
    let next_only: Vec<_> = keys
        .iter()
        .filter(|k| k["kid"] == next_kid.as_str())
        .cloned()
        .collect();
    let mut enc = live.clone();
    enc["keys"][1]["use"] = json!("enc");
    let mut no_alg = live.clone();
    no_alg["keys"][0].as_object_mut().unwrap().remove("alg");
    let mut doubled = live.clone();
    doubled["keys"]
        .as_array_mut()
        .unwrap()
        .push(keys[1].clone());
    for (why, bad) in [
        ("next key only", json!({ "keys": next_only })),
        ("use enc", enc),
        ("alg missing", no_alg),
        ("kid listed twice", doubled),
        ("no keys list", json!({ "keys": "x" })),
    ] {
        assert!(issuer.activate(&master, &bad, T0 + 30).is_err(), "{why}");
    }

    let other = MasterKey::generate().unwrap();
    let err = issuer.activate(&other, &live, T0 + 30).unwrap_err();
    assert!(err.to_string().contains("stays next"), "{err}");
    assert_eq!(issuer.keys().nth(1).unwrap().1, KeyState::Next);
    assert_eq!(issuer.activate(&master, &live, T0 + 30).unwrap(), next_kid);
}

#[test]
fn a_next_enclave_key_that_cannot_sign_here_is_replaced() {
    let master = MasterKey::generate().unwrap();
    let mut issuer = active(&master);
    issuer
        .prepare(&master, software(&master), T0 + 10, false)
        .unwrap();
    // A software next key under another master key stays: that is a wrong
    // master key, not a stranded key.
    let other = MasterKey::generate().unwrap();
    assert!(
        issuer
            .prepare(&other, software(&other), T0 + 11, true)
            .is_err()
    );
    // The same key held by an Enclave this machine cannot use is replaced.
    let mut state = serde_json::to_value(&issuer).unwrap();
    let next = state["keys"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|k| k["state"] == "next")
        .unwrap();
    next["key"]["backend"] = "enclave".into();
    next["key"]["material"] = "bm90LWEtd3JhcHBlZC1rZXk=".into();
    let stranded = next["key"]["kid"].as_str().unwrap().to_owned();
    let mut issuer: Issuer = serde_json::from_value(state).unwrap();
    let fresh = software(&master);
    let fresh_kid = fresh.kid().to_owned();
    // Only when asked: a passing Enclave error never discards a key.
    assert!(
        issuer
            .prepare(&master, software(&master), T0 + 12, false)
            .is_err()
    );
    let replaced = issuer.prepare(&master, fresh, T0 + 12, true).unwrap();
    assert_eq!(replaced.as_deref(), Some(stranded.as_str()));
    let next: Vec<_> = issuer
        .keys()
        .filter(|(_, s)| *s == KeyState::Next)
        .map(|(k, _)| k.kid().to_owned())
        .collect();
    assert_eq!(next, vec![fresh_kid]);
}

#[test]
fn state_round_trips_privately_and_a_foreign_master_key_fails_loudly() {
    let master = MasterKey::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    assert!(Issuer::load(dir.path()).unwrap().is_none());
    let issuer = active(&master);
    Issuer::lock(dir.path()).unwrap().save(&issuer).unwrap();
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let state = dir.path().join("oidc");
    assert_eq!(mode(&state.join("issuer.json")), 0o600);
    assert_eq!(mode(&state.join("issuer.lock")), 0o600);
    assert_eq!(mode(&state), 0o700);
    let leftovers = fs::read_dir(&state)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        })
        .count();
    assert_eq!(leftovers, 0);
    let raw = fs::read_to_string(state.join("issuer.json")).unwrap();
    assert!(!raw.contains("PRIVATE"), "no PEM or raw key in state");
    let loaded = Issuer::load(dir.path()).unwrap().unwrap();
    assert!(loaded.mint(&master, &request(), T0).is_ok());

    let other = MasterKey::generate().unwrap();
    let err = loaded.mint(&other, &request(), T0).unwrap_err().to_string();
    assert!(err.contains("rotate"), "{err}");

    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    drop(Issuer::lock(dir.path()).unwrap());
    assert_eq!(mode(&state), 0o700, "a permissive directory is narrowed");
}

#[test]
fn the_state_directory_must_not_be_a_link() {
    let real = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(real.path(), home.path().join("oidc")).unwrap();
    assert!(Issuer::lock(home.path()).is_err());
}

#[test]
fn a_second_command_waits_for_the_state_lock() {
    let dir = tempfile::tempdir().unwrap();
    let held = Issuer::lock(dir.path()).unwrap();
    let path = dir.path().to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let lock = Issuer::lock(&path).unwrap();
        tx.send(()).unwrap();
        drop(lock);
    });
    let wait = std::time::Duration::from_millis(200);
    assert!(rx.recv_timeout(wait).is_err(), "lock was not exclusive");
    drop(held);
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    waiter.join().unwrap();
}

#[test]
fn issuer_urls_names_and_inputs_are_validated() {
    for ok in [ISS, "https://example.com", "https://localhost:8443/x"] {
        assert_eq!(validate_issuer_url(ok).unwrap(), ok);
    }
    for bad in [
        "http://example.com",
        "https://example.com/",
        "https://Example.com",
        "https://example.com:443",
        "https://example.com/?a",
        "https://example.com/#f",
        "https://u@example.com",
        "example.com",
    ] {
        assert!(validate_issuer_url(bad).is_err(), "{bad}");
    }
    for bad in [
        "",
        "Grant",
        "a:b",
        "-a",
        "a b",
        &"a".repeat(MAX_NAME_LEN + 1),
    ] {
        assert!(validate_name(bad).is_err(), "{bad}");
    }
    let master = MasterKey::generate().unwrap();
    let issuer = active(&master);
    for req in [
        TokenRequest {
            grant: "a:b",
            ..request()
        },
        TokenRequest {
            audience: "",
            ..request()
        },
        TokenRequest {
            audience: "a b",
            ..request()
        },
        TokenRequest {
            lease_id: "x",
            ..request()
        },
        TokenRequest {
            lease_id: "a/b",
            ..request()
        },
    ] {
        assert!(issuer.mint(&master, &req, T0).is_err(), "{req:?}");
    }
    assert!(Issuer::new(ISS, "Hub", software(&master), T0).is_err());
}

#[test]
fn debug_output_never_shows_key_material() {
    let master = MasterKey::generate().unwrap();
    let key = software(&master);
    let shown = format!("{key:?}");
    assert!(shown.contains(key.kid()));
    assert!(!shown.contains("material"));
}

#[test]
fn grant_names_are_tombstoned_and_survive_a_reload() {
    let master = MasterKey::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut issuer = active(&master);
    let role = "aws:arn:aws:iam::123456789012:role/r";
    assert!(issuer.check_grant("s3-reports", role).unwrap());
    issuer.bind_grant("s3-reports", role, T0).unwrap();
    assert!(!issuer.check_grant("s3-reports", role).unwrap());
    assert!(issuer.check_grant("s3-reports", "aws:other").is_err());
    // Retiring an unused name reserves it as well.
    issuer.retire_grant("never-used", T0).unwrap();
    issuer.retire_grant("s3-reports", T0 + 5).unwrap();
    Issuer::lock(dir.path()).unwrap().save(&issuer).unwrap();

    let loaded = Issuer::load(dir.path()).unwrap().unwrap();
    for (grant, binding) in [("s3-reports", role), ("never-used", "")] {
        let err = loaded.check_grant(grant, binding).unwrap_err().to_string();
        assert!(err.contains("was retired"), "{err}");
    }
    // Any copy of the state refuses to sign for a retired name.
    let err = loaded.mint(&master, &request(), T0 + 6).unwrap_err();
    assert!(err.to_string().contains("was retired"), "{err}");
    let mut again = loaded.clone();
    assert!(again.bind_grant("never-used", "aws:x", T0).is_err());
    assert!(again.check_grant("bad:name", role).is_err());

    // State written before grants were recorded still loads.
    let path = dir.path().join("oidc").join("issuer.json");
    let mut raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    raw.as_object_mut().unwrap().remove("grants");
    fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let old = Issuer::load(dir.path()).unwrap().unwrap();
    assert_eq!(old.grants().count(), 0);
}

/// Needs a Mac with a Secure Enclave and the Xcode Command Line Tools.
/// Run with `cargo test -p latch-cli enclave_issuer_key -- --ignored`.
#[test]
#[ignore = "needs a Secure Enclave"]
fn enclave_issuer_key_signs_unattended() {
    let master = MasterKey::generate().unwrap();
    let key = IssuerKey::create(KeyBackend::Enclave, &master).unwrap();
    let out = tempfile::tempdir().unwrap();
    let mut issuer = Issuer::new(ISS, "hub-1", key, T0).unwrap();
    issuer.publish(out.path(), T0).unwrap();
    let live = issuer.jwks(T0).unwrap();
    issuer.activate(&master, &live, T0).unwrap();
    for _ in 0..3 {
        let token = issuer.mint(&master, &request(), T0).unwrap();
        verify_with_jwks(&token, &issuer.jwks(T0).unwrap()).unwrap();
    }
}
