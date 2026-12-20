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
    let issuer = Issuer::new(ISS, "hub-1", software(&master), T0).unwrap();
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
fn rotation_publishes_before_signing_and_retires_after_expiry() {
    let master = MasterKey::generate().unwrap();
    let out = tempfile::tempdir().unwrap();
    let mut issuer = Issuer::new(ISS, "hub-1", software(&master), T0).unwrap();
    issuer.publish(out.path(), T0).unwrap();
    let old_kid = issuer.keys().next().unwrap().0.kid().to_owned();
    let old_token = issuer.mint(&master, &request(), T0).unwrap();

    issuer.prepare(software(&master), T0 + 10).unwrap();
    assert!(issuer.prepare(software(&master), T0 + 10).is_err());
    let token = issuer.mint(&master, &request(), T0 + 10).unwrap();
    assert_eq!(
        part(&token, 0)["kid"],
        old_kid.as_str(),
        "next key must not sign"
    );
    let stale_live = issuer.jwks(T0).unwrap();
    assert!(
        issuer.activate(&stale_live, T0 + 20).is_err(),
        "not published yet"
    );

    issuer.publish(out.path(), T0 + 20).unwrap();
    assert!(
        issuer.activate(&json!({"keys": []}), T0 + 30).is_err(),
        "live JWKS does not list the next key"
    );
    let live: Value =
        serde_json::from_slice(&fs::read(out.path().join(".well-known/jwks.json")).unwrap())
            .unwrap();
    assert_eq!(live["keys"].as_array().unwrap().len(), 2);
    let new_kid = issuer.activate(&live, T0 + 30).unwrap();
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
fn state_round_trips_privately_and_a_foreign_master_key_fails_loudly() {
    let master = MasterKey::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    assert!(Issuer::load(dir.path()).unwrap().is_none());
    let issuer = Issuer::new(ISS, "hub-1", software(&master), T0).unwrap();
    issuer.save(dir.path()).unwrap();
    let path = dir.path().join("oidc/issuer.json");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(dir.path().join("oidc"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("PRIVATE"), "no PEM or raw key in state");
    let loaded = Issuer::load(dir.path()).unwrap().unwrap();
    assert!(loaded.mint(&master, &request(), T0).is_ok());

    let other = MasterKey::generate().unwrap();
    let err = loaded.mint(&other, &request(), T0).unwrap_err().to_string();
    assert!(err.contains("rotate"), "{err}");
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
    let issuer = Issuer::new(ISS, "hub-1", software(&master), T0).unwrap();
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

/// Needs a Mac with a Secure Enclave and the Xcode Command Line Tools.
/// Run with `cargo test -p latch-cli enclave_issuer_key -- --ignored`.
#[test]
#[ignore = "needs a Secure Enclave"]
fn enclave_issuer_key_signs_unattended() {
    let master = MasterKey::generate().unwrap();
    let key = IssuerKey::create(KeyBackend::Enclave, &master).unwrap();
    let issuer = Issuer::new(ISS, "hub-1", key, T0).unwrap();
    for _ in 0..3 {
        let token = issuer.mint(&master, &request(), T0).unwrap();
        verify_with_jwks(&token, &issuer.jwks(T0).unwrap()).unwrap();
    }
}
