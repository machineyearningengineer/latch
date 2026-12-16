//! RFC 9449 DPoP (`EdDSA` Ed25519) proof signing, verification, and time-bucketed `jti` replay cache.

use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

const MAX_CLOCK_SKEW_SECS: i64 = 60;
const MAX_JTI_CACHE_ENTRIES: usize = 65_536;
const JTI_TTL_SECS: i64 = 120;

/// Errors returned during RFC 9449 DPoP verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DpopError {
    #[error("malformed DPoP JWT")]
    MalformedJwt,
    #[error("unsupported DPoP header typ/alg (expected dpop+jwt + EdDSA)")]
    UnsupportedHeader,
    #[error("invalid Ed25519 JWK in DPoP header")]
    InvalidJwk,
    #[error("invalid DPoP Ed25519 signature")]
    InvalidSignature,
    #[error("DPoP htm mismatch (expected {expected}, got {got})")]
    MethodMismatch { expected: String, got: String },
    #[error("DPoP htu mismatch")]
    UriMismatch,
    #[error("DPoP ath (access token hash) mismatch")]
    AthMismatch,
    #[error("DPoP iat outside allowed freshness window")]
    StaleIat,
    #[error("DPoP jti replay detected")]
    ReplayDetected,
    #[error("DPoP key thumbprint does not match lease binding")]
    ThumbprintMismatch,
}

#[derive(Debug, Serialize, Deserialize)]
struct DpopHeader {
    typ: String,
    alg: String,
    jwk: OkpJwk,
}

#[derive(Debug, Serialize, Deserialize)]
struct OkpJwk {
    crv: String,
    kty: String,
    x: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DpopClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
    ath: String,
    // Optional signed capability. Pre-0.2 peers silently ignore this claim.
    #[serde(default)]
    latch_stable_lease: bool,
}

/// Verified DPoP proof details returned after signature, claim, and replay checks pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDpop {
    pub public_key: [u8; 32],
    pub jkt: [u8; 32],
    pub jti: String,
    pub stable_lease: bool,
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint (`dpop_jkt`) for an Ed25519 public key.
#[must_use]
pub fn ed25519_jwk_thumbprint(pk_bytes: &[u8; 32]) -> [u8; 32] {
    let x = URL_SAFE_NO_PAD.encode(pk_bytes);
    // RFC 7638 canonical lexicographic JSON member order: crv, kty, x.
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes RFC 9449 `ath` = `BASE64URL(SHA-256(ASCII(access_token)))`.
#[must_use]
pub fn compute_ath(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Strips query and fragment per RFC 9449 §4.2 to produce the canonical `htu` URI.
#[must_use]
pub fn normalize_htu(raw_url: &str) -> Option<String> {
    let mut parsed = Url::parse(raw_url).ok()?;
    parsed.set_query(None);
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

/// Signs a fresh RFC 9449 `EdDSA` DPoP proof JWT bound to `(method, url, access_token)`.
pub fn create_dpop_proof(
    signing_key: &SigningKey,
    method: &str,
    raw_url: &str,
    access_token: &str,
    now_secs: i64,
    jti: &str,
) -> Result<String, DpopError> {
    let htu = normalize_htu(raw_url).ok_or(DpopError::UriMismatch)?;
    let pk_bytes = signing_key.verifying_key().to_bytes();
    let header = DpopHeader {
        typ: "dpop+jwt".to_owned(),
        alg: "EdDSA".to_owned(),
        jwk: OkpJwk {
            crv: "Ed25519".to_owned(),
            kty: "OKP".to_owned(),
            x: URL_SAFE_NO_PAD.encode(pk_bytes),
        },
    };
    let claims = DpopClaims {
        jti: jti.to_owned(),
        htm: method.to_ascii_uppercase(),
        htu,
        iat: now_secs,
        ath: compute_ath(access_token),
        latch_stable_lease: true,
    };

    let h_json = serde_json::to_vec(&header).map_err(|_| DpopError::MalformedJwt)?;
    let c_json = serde_json::to_vec(&claims).map_err(|_| DpopError::MalformedJwt)?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(h_json),
        URL_SAFE_NO_PAD.encode(c_json)
    );
    let sig = signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    ))
}

/// Bounded in-memory time-bucketed `jti` replay cache + RFC 9449 verifier.
#[derive(Default)]
pub struct DpopVerifier {
    seen_jtis: Mutex<BTreeMap<String, i64>>,
}

impl DpopVerifier {
    /// Verifies a DPoP proof header against expected HTTP method, URI, access token,
    /// optional pinned `dpop_jkt`, freshness window, and replay cache.
    pub fn verify(
        &self,
        proof_jwt: &str,
        expected_method: &str,
        expected_url: &str,
        access_token: &str,
        expected_jkt: Option<&[u8]>,
        now_secs: i64,
    ) -> Result<VerifiedDpop, DpopError> {
        let mut parts = proof_jwt.split('.');
        let (Some(h_b64), Some(c_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(DpopError::MalformedJwt);
        };

        let h_bytes = URL_SAFE_NO_PAD
            .decode(h_b64)
            .map_err(|_| DpopError::MalformedJwt)?;
        let c_bytes = URL_SAFE_NO_PAD
            .decode(c_b64)
            .map_err(|_| DpopError::MalformedJwt)?;
        let s_bytes = URL_SAFE_NO_PAD
            .decode(s_b64)
            .map_err(|_| DpopError::MalformedJwt)?;

        let header: DpopHeader =
            serde_json::from_slice(&h_bytes).map_err(|_| DpopError::MalformedJwt)?;
        if !header.typ.eq_ignore_ascii_case("dpop+jwt") || header.alg != "EdDSA" {
            return Err(DpopError::UnsupportedHeader);
        }
        if header.jwk.kty != "OKP" || header.jwk.crv != "Ed25519" {
            return Err(DpopError::InvalidJwk);
        }

        let pk_vec = URL_SAFE_NO_PAD
            .decode(&header.jwk.x)
            .map_err(|_| DpopError::InvalidJwk)?;
        let pk_bytes: [u8; 32] = pk_vec.try_into().map_err(|_| DpopError::InvalidJwk)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| DpopError::InvalidJwk)?;

        let sig_bytes: [u8; 64] = s_bytes
            .try_into()
            .map_err(|_| DpopError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        let signing_input = format!("{h_b64}.{c_b64}");
        vk.verify_strict(signing_input.as_bytes(), &sig)
            .map_err(|_| DpopError::InvalidSignature)?;

        let claims: DpopClaims =
            serde_json::from_slice(&c_bytes).map_err(|_| DpopError::MalformedJwt)?;
        if claims.jti.trim().is_empty() || claims.jti.len() > 128 {
            return Err(DpopError::MalformedJwt);
        }

        let exp_htm = expected_method.to_ascii_uppercase();
        if !claims.htm.eq_ignore_ascii_case(&exp_htm) {
            return Err(DpopError::MethodMismatch {
                expected: exp_htm,
                got: claims.htm,
            });
        }
        let exp_htu = normalize_htu(expected_url).ok_or(DpopError::UriMismatch)?;
        let got_htu = normalize_htu(&claims.htu).ok_or(DpopError::UriMismatch)?;
        if exp_htu != got_htu {
            return Err(DpopError::UriMismatch);
        }

        if claims.ath != compute_ath(access_token) {
            return Err(DpopError::AthMismatch);
        }

        if (now_secs - claims.iat).abs() > MAX_CLOCK_SKEW_SECS {
            return Err(DpopError::StaleIat);
        }

        let jkt = ed25519_jwk_thumbprint(&pk_bytes);
        if let Some(pinned) = expected_jkt
            && pinned != jkt.as_slice()
        {
            return Err(DpopError::ThumbprintMismatch);
        }

        // Check and record `jti` inside time-bucketed replay cache.
        let mut cache = self
            .seen_jtis
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, exp| *exp > now_secs);
        if cache.contains_key(&claims.jti) {
            return Err(DpopError::ReplayDetected);
        }
        if cache.len() >= MAX_JTI_CACHE_ENTRIES
            && let Some(oldest_key) = cache.keys().next().cloned()
        {
            cache.remove(&oldest_key);
        }
        cache.insert(claims.jti.clone(), now_secs + JTI_TTL_SECS);

        Ok(VerifiedDpop {
            public_key: pk_bytes,
            jkt,
            jti: claims.jti,
            stable_lease: claims.latch_stable_lease,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpop_verifies_once_and_rejects_replay_and_wrong_ath() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let jkt = ed25519_jwk_thumbprint(&key.verifying_key().to_bytes());
        let verifier = DpopVerifier::default();

        let jwt = create_dpop_proof(
            &key,
            "POST",
            "https://hub.example.com/v1/up/openai/v1/responses?stream=true",
            "lease-token-abc",
            1_700_000_000,
            "jti-unique-1",
        )
        .unwrap();

        let ok = verifier
            .verify(
                &jwt,
                "POST",
                "https://hub.example.com/v1/up/openai/v1/responses?foo=bar",
                "lease-token-abc",
                Some(&jkt),
                1_700_000_005,
            )
            .unwrap();
        assert_eq!(ok.jkt, jkt);

        // Exact replay must fail.
        assert_eq!(
            verifier
                .verify(
                    &jwt,
                    "POST",
                    "https://hub.example.com/v1/up/openai/v1/responses",
                    "lease-token-abc",
                    Some(&jkt),
                    1_700_000_006,
                )
                .unwrap_err(),
            DpopError::ReplayDetected
        );

        // Wrong access token fails ath check.
        let jwt2 = create_dpop_proof(
            &key,
            "POST",
            "https://hub.example.com/v1/up/openai/v1/responses",
            "lease-token-abc",
            1_700_000_000,
            "jti-unique-2",
        )
        .unwrap();
        assert_eq!(
            verifier
                .verify(
                    &jwt2,
                    "POST",
                    "https://hub.example.com/v1/up/openai/v1/responses",
                    "different-token",
                    Some(&jkt),
                    1_700_000_005,
                )
                .unwrap_err(),
            DpopError::AthMismatch
        );
    }
}
