//! Zero-secret CI workload OIDC JWT verification (GitHub Actions, GitLab CI, Buildkite).
//!
//! Strictly pins `iss`, `aud`, `repository_id`, and `workflow_ref`, and rejects fork PRs
//! (`pull_request_target` or mismatched `head_repository_id`) unless explicitly opted in.

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use url::Url;

use crate::custody::http::{build_safe_client, validate_outbound_url};
use crate::hub::config::HubWorkloadConfig;

/// Errors returned during CI OIDC JWT validation.
#[derive(Debug, Error)]
pub enum OidcError {
    #[error("malformed OIDC JWT")]
    MalformedJwt,
    #[error("unsupported OIDC JWT algorithm '{0}'")]
    UnsupportedAlg(String),
    #[error("OIDC signature verification failed")]
    InvalidSignature,
    #[error("OIDC token expired or not yet valid")]
    InvalidTimeWindow,
    #[error("no matching workload policy for issuer/audience/repository/workflow")]
    NoMatchingWorkload,
    #[error("fork pull request rejected by workload policy ({0})")]
    ForkPrRejected(&'static str),
    #[error("JWKS fetch error: {0}")]
    JwksFetch(String),
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Verified CI workload match returned after signature, pinning, and fork-PR checks succeed.
#[derive(Debug, Clone)]
pub struct VerifiedWorkload<'a> {
    pub workload: &'a HubWorkloadConfig,
    pub subject: String,
    pub repository_id: String,
    pub workflow_ref: String,
}

/// Verifies an incoming CI OIDC JWT against configured `[[workloads]]` rules.
pub async fn verify_ci_oidc_jwt<'a>(
    jwt: &str,
    workloads: &'a [HubWorkloadConfig],
    now_secs: i64,
    allow_loopback_jwks: bool,
) -> Result<VerifiedWorkload<'a>, OidcError> {
    let mut parts = jwt.split('.');
    let (Some(h_b64), Some(c_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::MalformedJwt);
    };

    let h_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| OidcError::MalformedJwt)?;
    let c_bytes = URL_SAFE_NO_PAD
        .decode(c_b64)
        .map_err(|_| OidcError::MalformedJwt)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| OidcError::MalformedJwt)?;

    let header: JwtHeader =
        serde_json::from_slice(&h_bytes).map_err(|_| OidcError::MalformedJwt)?;
    let claims: Value = serde_json::from_slice(&c_bytes).map_err(|_| OidcError::MalformedJwt)?;

    // 1. Validate time window (`exp` required, `nbf` optional).
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(OidcError::InvalidTimeWindow)?;
    if now_secs >= exp {
        return Err(OidcError::InvalidTimeWindow);
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
        && now_secs + 30 < nbf
    {
        return Err(OidcError::InvalidTimeWindow);
    }

    // 2. Extract pinned CI claims across GitHub Actions / GitLab CI / Buildkite.
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(OidcError::NoMatchingWorkload)?;
    let repo_id = extract_claim_string(&claims, &["repository_id", "project_id", "pipeline_id"])
        .ok_or(OidcError::NoMatchingWorkload)?;
    let wf_ref = extract_claim_string(
        &claims,
        &[
            "job_workflow_ref",
            "workflow_ref",
            "ci_config_ref_uri",
            "pipeline_slug",
        ],
    )
    .ok_or(OidcError::NoMatchingWorkload)?;
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or("ci-workload")
        .to_owned();

    // 3. Find matching workload rule with exact `iss`, `aud`, `repository_id`, `workflow_ref`.
    let workload = workloads
        .iter()
        .find(|w| {
            w.issuer == iss
                && aud_matches(&claims, &w.audience)
                && w.repository_id == repo_id
                && w.workflow_ref == wf_ref
        })
        .ok_or(OidcError::NoMatchingWorkload)?;

    // 4. Fork-PR rejection (default fail-closed).
    if !workload.allow_fork_pr {
        if let Some(ev) = claims.get("event_name").and_then(Value::as_str)
            && ev == "pull_request_target"
        {
            return Err(OidcError::ForkPrRejected("pull_request_target"));
        }
        if let Some(head_repo_id) = extract_claim_string(
            &claims,
            &["head_repository_id", "merge_request_source_project_id"],
        ) && head_repo_id != repo_id
        {
            return Err(OidcError::ForkPrRejected("head_repository_id mismatch"));
        }
        if claims.get("is_fork").and_then(Value::as_bool) == Some(true) {
            return Err(OidcError::ForkPrRejected("is_fork=true"));
        }
    }

    // 5. Cryptographic signature verification (EdDSA or RS256).
    let signing_input = format!("{h_b64}.{c_b64}");
    verify_jwt_signature(
        &header,
        signing_input.as_bytes(),
        &sig_bytes,
        workload,
        allow_loopback_jwks,
    )
    .await?;

    Ok(VerifiedWorkload {
        workload,
        subject: sub,
        repository_id: repo_id,
        workflow_ref: wf_ref,
    })
}

async fn verify_jwt_signature(
    header: &JwtHeader,
    signing_input: &[u8],
    sig_bytes: &[u8],
    workload: &HubWorkloadConfig,
    allow_loopback_jwks: bool,
) -> Result<(), OidcError> {
    match header.alg.as_str() {
        "EdDSA" => {
            if let Some(pk_b64) = workload.pinned_ed25519_pk_b64.as_deref() {
                let pk_vec = URL_SAFE_NO_PAD
                    .decode(pk_b64.trim())
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(pk_b64.trim()))
                    .map_err(|_| OidcError::InvalidSignature)?;
                return verify_ed25519(&pk_vec, signing_input, sig_bytes);
            }
            if let Some(jwks_url) = workload.jwks_url.as_deref() {
                let keys = fetch_jwks(jwks_url, allow_loopback_jwks).await?;
                for key in keys {
                    if let Some(kid) = header.kid.as_deref()
                        && key.get("kid").and_then(Value::as_str) != Some(kid)
                    {
                        continue;
                    }
                    if key.get("kty").and_then(Value::as_str) == Some("OKP")
                        && key.get("crv").and_then(Value::as_str) == Some("Ed25519")
                        && let Some(x) = key.get("x").and_then(Value::as_str)
                        && let Ok(pk_vec) = URL_SAFE_NO_PAD.decode(x)
                        && verify_ed25519(&pk_vec, signing_input, sig_bytes).is_ok()
                    {
                        return Ok(());
                    }
                }
            }
            Err(OidcError::InvalidSignature)
        }
        "RS256" => {
            if let Some(pem_text) = workload.pinned_public_key_pem.as_deref() {
                return verify_rs256_spki_pem(pem_text, signing_input, sig_bytes);
            }
            if let Some(jwks_url) = workload.jwks_url.as_deref() {
                let keys = fetch_jwks(jwks_url, allow_loopback_jwks).await?;
                for key in keys {
                    if let Some(kid) = header.kid.as_deref()
                        && key.get("kid").and_then(Value::as_str) != Some(kid)
                    {
                        continue;
                    }
                    if key.get("kty").and_then(Value::as_str) == Some("RSA")
                        && let (Some(n_b64), Some(e_b64)) = (
                            key.get("n").and_then(Value::as_str),
                            key.get("e").and_then(Value::as_str),
                        )
                        && let (Ok(n), Ok(e)) =
                            (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
                    {
                        let spki = encode_rsa_pkcs1_der(&n, &e);
                        let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &spki);
                        if pub_key.verify(signing_input, sig_bytes).is_ok() {
                            return Ok(());
                        }
                    }
                }
            }
            Err(OidcError::InvalidSignature)
        }
        other => Err(OidcError::UnsupportedAlg(other.to_owned())),
    }
}

fn verify_ed25519(pk_vec: &[u8], signing_input: &[u8], sig_bytes: &[u8]) -> Result<(), OidcError> {
    let pk: [u8; 32] = pk_vec.try_into().map_err(|_| OidcError::InvalidSignature)?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| OidcError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| OidcError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(signing_input, &sig)
        .map_err(|_| OidcError::InvalidSignature)
}

fn verify_rs256_spki_pem(
    pem_text: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), OidcError> {
    let body: String = pem_text
        .lines()
        .filter(|l| !l.trim().starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| OidcError::InvalidSignature)?;
    // aws-lc-rs RSA_PKCS1_2048_8192_SHA256 accepts PKCS#1 RSAPublicKey DER; unwrap SPKI if needed.
    let key_der = unwrap_spki_bitstring(&der).unwrap_or(&der);
    let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key_der);
    pub_key
        .verify(signing_input, sig_bytes)
        .map_err(|_| OidcError::InvalidSignature)
}

fn unwrap_spki_bitstring(der: &[u8]) -> Option<&[u8]> {
    // Minimal ASN.1 SPKI unwrapper: SEQUENCE { SEQUENCE { algId }, BIT STRING (0x00 || RSAPublicKey) }
    let (outer_tag, outer_body, _) = read_der_tlv(der)?;
    if outer_tag != 0x30 {
        return None;
    }
    let (alg_tag, _alg_body, after_alg) = read_der_tlv(outer_body)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bs_tag, bs_body, _) = read_der_tlv(after_alg)?;
    if bs_tag != 0x03 || *bs_body.first()? != 0x00 {
        return None;
    }
    Some(&bs_body[1..])
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let b1 = *input.get(1)?;
    let (len, hdr_len) = if b1 & 0x80 == 0 {
        (usize::from(b1), 2usize)
    } else {
        let count = usize::from(b1 & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

/// Encodes `(n, e)` into ASN.1 PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn encode_rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut seq_body = Vec::with_capacity(n.len() + e.len() + 16);
    encode_der_integer(&mut seq_body, n);
    encode_der_integer(&mut seq_body, e);
    let mut out = Vec::with_capacity(seq_body.len() + 8);
    out.push(0x30);
    encode_der_len(&mut out, seq_body.len());
    out.extend_from_slice(&seq_body);
    out
}

fn encode_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0u8],
    };
    let needs_pad = (trimmed[0] & 0x80) != 0;
    out.push(0x02);
    encode_der_len(out, trimmed.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let mut buf = Vec::new();
        let mut v = len;
        while v > 0 {
            buf.push((v & 0xff) as u8);
            v >>= 8;
        }
        buf.reverse();
        out.push(0x80 | (buf.len() as u8));
        out.extend_from_slice(&buf);
    }
}

async fn fetch_jwks(jwks_url: &str, allow_loopback: bool) -> Result<Vec<Value>, OidcError> {
    let url = Url::parse(jwks_url).map_err(|e| OidcError::JwksFetch(e.to_string()))?;
    validate_outbound_url(&url, allow_loopback)
        .await
        .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
    let client = build_safe_client(std::time::Duration::from_secs(15))
        .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(OidcError::JwksFetch(format!("HTTP {}", resp.status())));
    }
    let json: Value = resp
        .json()
        .await
        .map_err(|e| OidcError::JwksFetch(e.to_string()))?;
    json.get("keys")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| OidcError::JwksFetch("JWKS missing keys array".to_owned()))
}

fn extract_claim_string(claims: &Value, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(v) = claims.get(k) {
            if let Some(s) = v.as_str() {
                return Some(s.to_owned());
            }
            if let Some(n) = v.as_i64() {
                return Some(n.to_string());
            }
            if let Some(n) = v.as_u64() {
                return Some(n.to_string());
            }
        }
    }
    None
}

fn aud_matches(claims: &Value, expected: &str) -> bool {
    match claims.get("aud") {
        Some(Value::String(s)) => s == expected,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign_eddsa_jwt(key: &SigningKey, claims: &Value) -> String {
        let header = serde_json::json!({"alg": "EdDSA", "typ": "JWT"});
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{h}.{c}");
        let sig = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    #[tokio::test]
    async fn ci_oidc_pins_claims_and_rejects_fork_pr() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
        let wl = HubWorkloadConfig {
            name: "gh-ci".to_owned(),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
            audience: "latch://dev-hub".to_owned(),
            repository_id: "987654".to_owned(),
            workflow_ref: "org/app/.github/workflows/deploy.yml@refs/heads/main".to_owned(),
            jwks_url: None,
            pinned_public_key_pem: None,
            pinned_ed25519_pk_b64: Some(pk_b64),
            routes: vec!["openai".to_owned()],
            budget_micros: Some(500_000),
            ttl_secs: 600,
            allow_fork_pr: false,
        };

        // Valid main-branch CI JWT passes.
        let good_jwt = sign_eddsa_jwt(
            &key,
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "aud": "latch://dev-hub",
                "sub": "repo:org/app:ref:refs/heads/main",
                "repository_id": "987654",
                "head_repository_id": "987654",
                "job_workflow_ref": "org/app/.github/workflows/deploy.yml@refs/heads/main",
                "event_name": "push",
                "exp": 1_900_000_000i64
            }),
        );
        let wls = [wl.clone()];
        let verified = verify_ci_oidc_jwt(&good_jwt, &wls, 1_700_000_000, false)
            .await
            .unwrap();
        assert_eq!(verified.workload.name, "gh-ci");

        // Fork PR via pull_request_target is rejected!
        let fork_target_jwt = sign_eddsa_jwt(
            &key,
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "aud": "latch://dev-hub",
                "sub": "repo:org/app:pull_request",
                "repository_id": "987654",
                "job_workflow_ref": "org/app/.github/workflows/deploy.yml@refs/heads/main",
                "event_name": "pull_request_target",
                "exp": 1_900_000_000i64
            }),
        );
        assert!(matches!(
            verify_ci_oidc_jwt(
                &fork_target_jwt,
                std::slice::from_ref(&wl),
                1_700_000_000,
                false
            )
            .await,
            Err(OidcError::ForkPrRejected("pull_request_target"))
        ));

        // Fork PR with mismatched head_repository_id is rejected!
        let fork_repo_jwt = sign_eddsa_jwt(
            &key,
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "aud": "latch://dev-hub",
                "sub": "repo:org/app:pull_request",
                "repository_id": "987654",
                "head_repository_id": "111111",
                "job_workflow_ref": "org/app/.github/workflows/deploy.yml@refs/heads/main",
                "event_name": "pull_request",
                "exp": 1_900_000_000i64
            }),
        );
        assert!(matches!(
            verify_ci_oidc_jwt(&fork_repo_jwt, &[wl], 1_700_000_000, false).await,
            Err(OidcError::ForkPrRejected("head_repository_id mismatch"))
        ));
    }
}
