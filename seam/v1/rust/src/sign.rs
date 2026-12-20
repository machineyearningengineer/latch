//! Domain-separated Ed25519 signing for envelopes and the handshake proof.
//!
//! Every signature covers a fixed context string first, so a signature made
//! for one purpose (a latch lease, an envelope, a handshake) never verifies
//! as another:
//! - envelope: `latch-seam/v1/envelope\0`, the payload type in ASCII, `\0`,
//!   then the exact payload bytes;
//! - handshake proof: `latch-seam/v1/handshake\0`, then each transcript field
//!   as a 4-byte big-endian length and its bytes, in [`Transcript`] order.
//!
//! A key ID is the unpadded base64url of SHA-256 over the raw 32-byte public
//! key.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::decode::{b64url_decode, b64url_encode, decode_bytes};
use crate::types::{ChannelBinding, Envelope, ErrorTag, PayloadType, Scope, SessionLease};
use crate::validate::Target;

/// The context every envelope signature starts with.
pub const ENVELOPE_CONTEXT: &[u8] = b"latch-seam/v1/envelope\0";

/// The context every handshake proof starts with.
pub const HANDSHAKE_CONTEXT: &[u8] = b"latch-seam/v1/handshake\0";

/// The key ID of a raw Ed25519 public key.
pub fn key_id(public_key: &VerifyingKey) -> String {
    b64url_encode(&Sha256::digest(public_key.as_bytes()))
}

/// The bytes an envelope signature covers.
pub fn envelope_signing_input(payload_type: PayloadType, payload: &[u8]) -> Vec<u8> {
    let kind = payload_type.to_string();
    let mut out = Vec::with_capacity(ENVELOPE_CONTEXT.len() + kind.len() + 1 + payload.len());
    out.extend_from_slice(ENVELOPE_CONTEXT);
    out.extend_from_slice(kind.as_bytes());
    out.push(0);
    out.extend_from_slice(payload);
    out
}

/// Signs `payload` as an envelope of `payload_type`.
pub fn sign_envelope(
    key: &SigningKey,
    payload_type: PayloadType,
    payload: &[u8],
) -> Result<Envelope, ErrorTag> {
    let sig = key.sign(&envelope_signing_input(payload_type, payload));
    let value = serde_json::json!({
        "payload_type": payload_type,
        "kid": key_id(&key.verifying_key()),
        "payload": b64url_encode(payload),
        "sig": b64url_encode(&sig.to_bytes()),
    });
    serde_json::from_value(value).map_err(|_| ErrorTag::SchemaInvalid)
}

/// Verifies an envelope against the trusted `keys` and returns its payload
/// bytes. Checks, in order: the key ID is known (`auth.unknown_key`), the
/// signature verifies over the payload type it claims (`auth.bad_signature`),
/// and that type is the one expected here (`auth.wrong_payload_type`).
pub fn open_envelope(
    envelope: &Envelope,
    keys: &[VerifyingKey],
    want: PayloadType,
) -> Result<Vec<u8>, ErrorTag> {
    let key = keys
        .iter()
        .find(|k| key_id(k) == *envelope.kid)
        .ok_or(ErrorTag::AuthUnknownKey)?;
    let payload = b64url_decode(&envelope.payload)?;
    let sig = signature(&envelope.sig)?;
    key.verify_strict(
        &envelope_signing_input(envelope.payload_type, &payload),
        &sig,
    )
    .map_err(|_| ErrorTag::AuthBadSignature)?;
    if envelope.payload_type != want {
        return Err(ErrorTag::AuthWrongPayloadType);
    }
    Ok(payload)
}

/// Opens an envelope and decodes its payload as `target`. A payload that a
/// trusted key signed but that fails to parse or validate keeps its parse or
/// schema tag.
pub fn open_as<T: serde::de::DeserializeOwned>(
    envelope: &Envelope,
    keys: &[VerifyingKey],
    want: PayloadType,
    target: Target,
) -> Result<T, ErrorTag> {
    let payload = open_envelope(envelope, keys, want)?;
    decode_bytes(target, &payload)
}

/// What the handshake proof signs. Both sides build it from their own view
/// of the connection, so a proof replayed on another connection, nonce,
/// lease or binding fails.
#[derive(Clone, Debug)]
pub struct Transcript<'a> {
    /// The generation the client claims in `auth`.
    pub generation: &'a str,
    /// The relay host's nonce from `hello`, decoded.
    pub nonce: &'a [u8],
    /// SHA-256 of the session lease envelope's decoded payload bytes.
    pub lease_sha256: [u8; 32],
    /// The binding the relay host announced in `hello`.
    pub binding: ChannelBinding,
    /// The binding's value: empty for `unix`, the TLS exporter output for
    /// `tls-exporter`.
    pub binding_value: &'a [u8],
    /// The scope the client asks for in `auth`.
    pub scope: Scope,
}

impl Transcript<'_> {
    /// The exact bytes the session key signs.
    pub fn bytes(&self) -> Vec<u8> {
        let binding = self.binding.to_string();
        let scope = self.scope.to_string();
        let fields: [&[u8]; 6] = [
            self.generation.as_bytes(),
            self.nonce,
            &self.lease_sha256,
            binding.as_bytes(),
            self.binding_value,
            scope.as_bytes(),
        ];
        let mut out = HANDSHAKE_CONTEXT.to_vec();
        for field in fields {
            // Every field is bounded by the schema far below 4 GiB.
            let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }
}

/// Signs a handshake transcript with the session key.
pub fn sign_transcript(session_key: &SigningKey, transcript: &Transcript<'_>) -> String {
    b64url_encode(&session_key.sign(&transcript.bytes()).to_bytes())
}

/// What the relay host knows when an `auth` frame arrives.
#[derive(Clone, Debug)]
pub struct AuthContext<'a> {
    /// Provider keys trusted to sign session leases.
    pub provider_keys: &'a [VerifyingKey],
    /// The nonce sent in `hello`, decoded.
    pub nonce: &'a [u8],
    /// The binding announced in `hello`.
    pub binding: ChannelBinding,
    /// The binding's value on this connection.
    pub binding_value: &'a [u8],
    /// The relay host's clock, in Unix milliseconds.
    pub now_ms: u64,
}

/// The authentication stage for an `auth` frame: the lease envelope, its
/// validity window, the session key's proof over this connection's
/// transcript, and the requested scope. Returns the lease.
pub fn verify_auth(
    ctx: &AuthContext<'_>,
    generation: &str,
    lease: &Envelope,
    proof: &str,
    scope: Scope,
) -> Result<SessionLease, ErrorTag> {
    let payload = open_envelope(lease, ctx.provider_keys, PayloadType::SessionLease)?;
    let decoded: SessionLease = decode_bytes(Target::SessionLease, &payload)?;
    if ctx.now_ms < *decoded.issued_at_ms {
        return Err(ErrorTag::AuthNotYetValid);
    }
    if ctx.now_ms >= *decoded.expires_at_ms {
        return Err(ErrorTag::AuthExpired);
    }
    let session_key = public_key(&decoded.session_key)?;
    let transcript = Transcript {
        generation,
        nonce: ctx.nonce,
        lease_sha256: Sha256::digest(&payload).into(),
        binding: ctx.binding,
        binding_value: ctx.binding_value,
        scope,
    };
    session_key
        .verify_strict(&transcript.bytes(), &signature(proof)?)
        .map_err(|_| ErrorTag::AuthBadSignature)?;
    if !decoded.scopes.0.contains(&scope) {
        return Err(ErrorTag::AuthScope);
    }
    Ok(decoded)
}

/// Decodes a base64url Ed25519 public key. A schema-valid key that is not a
/// curve point fails authentication.
pub fn public_key(text: &str) -> Result<VerifyingKey, ErrorTag> {
    let bytes: [u8; 32] = b64url_decode(text)?
        .try_into()
        .map_err(|_| ErrorTag::SchemaInvalid)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| ErrorTag::AuthBadSignature)
}

fn signature(text: &str) -> Result<Signature, ErrorTag> {
    let bytes: [u8; 64] = b64url_decode(text)?
        .try_into()
        .map_err(|_| ErrorTag::SchemaInvalid)?;
    Ok(Signature::from_bytes(&bytes))
}
