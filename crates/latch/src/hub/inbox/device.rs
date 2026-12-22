//! Requests from a paired device. The body is JSON naming the device's key ID (`kid`), the
//! time in ms (`at`), a fresh nonce and the operation (`op`); `X-Latch-Signature` is the device's Ed25519 signature over
//! `latch-inbox/v1/request\0`, the page's origin, `\0`, then the exact body bytes.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use http::StatusCode;
use serde::Deserialize;

use super::api::Op;
use crate::hub::state::HubState;
use crate::store::Store;

/// Signature context, so a signature made for anything else never verifies.
pub(crate) const CONTEXT: &[u8] = b"latch-inbox/v1/request\0";
/// How far a request's time may be from the Hub's.
const SKEW_MS: i64 = 120_000;
const MAX_NONCES: usize = 4096;

/// A verified request: which device sent it and what it asks.
pub(super) struct Call {
    pub kid: String,
    pub op: Op,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    kid: String,
    at: i64,
    nonce: String,
    op: Op,
}

#[derive(Deserialize)]
struct Head {
    kid: String,
}

/// Checks origin (done by the caller), device, signature, time and nonce, in that order.
pub(super) fn verify(
    state: &HubState,
    origin: &str,
    signature: Option<&str>,
    body: &[u8],
    now_ms: i64,
) -> Result<Call, StatusCode> {
    let head: Head = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let store = Store::open(&state.db_path).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let device = store
        .get_inbox_device(&head.kid)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let signature = signature
        .and_then(|s| super::pairing::canonical_b64(s, 64))
        .and_then(|s| Signature::from_slice(&s).ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let key = VerifyingKey::from_bytes(&device.public_key).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let mut message = Vec::with_capacity(CONTEXT.len() + origin.len() + 1 + body.len());
    message.extend_from_slice(CONTEXT);
    message.extend_from_slice(origin.as_bytes());
    message.push(0);
    message.extend_from_slice(body);
    key.verify_strict(&message, &signature)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    // Only the unpaired device itself learns that it was unpaired, so it can offer to pair again.
    if device.revoked_at_ms.is_some() {
        return Err(StatusCode::GONE);
    }
    let envelope: Envelope = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if (envelope.at - now_ms).abs() > SKEW_MS {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let nonce_ok = URL_SAFE_NO_PAD
        .decode(&envelope.nonce)
        .is_ok_and(|n| (16..=32).contains(&n.len()));
    if !nonce_ok {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut nonces = state
        .inbox
        .nonces
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    nonces.retain(|_, at| (*at - now_ms).abs() <= SKEW_MS);
    if nonces.len() >= MAX_NONCES {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let seen = format!("{}:{}", head.kid, envelope.nonce);
    if nonces.insert(seen, envelope.at).is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(Call {
        kid: envelope.kid,
        op: envelope.op,
    })
}
