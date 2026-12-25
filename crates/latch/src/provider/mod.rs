//! latch as Browser Relay's custody provider (SEAM C1, PLAN L2): what it signs for a relay host.
//!
//! `latch-seam` defines these messages and is not published, so latch writes them here and its
//! tests read them back with that crate.

pub(crate) mod lease_wire;
pub mod leases;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::custody::crypto::MasterKey;

/// Derives the key relay hosts pin from the master key: a restart, or a call without the
/// daemon, signs as the same provider.
const KEY_CONTEXT: &str = "latch seam provider v1";

/// The context every envelope signature starts with (SEAM, Wire).
const ENVELOPE_CONTEXT: &[u8] = b"latch-seam/v1/envelope\0";

/// The provider's signing key. A relay host pins its public half at pairing.
pub struct ProviderKey(SigningKey);

impl ProviderKey {
    #[must_use]
    pub fn from_master(master: &MasterKey) -> Self {
        let seed = zeroize::Zeroizing::new(blake3::derive_key(KEY_CONTEXT, master.as_bytes()));
        Self(SigningKey::from_bytes(&seed))
    }

    /// The raw public key, as pairing carries it.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// How an envelope names the key: SHA-256 of its public half.
    #[must_use]
    pub fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.public()))
    }

    /// Signs `payload` as an envelope that is good only as a `payload_type`.
    #[must_use]
    pub fn envelope(&self, payload_type: &str, payload: &Value) -> Value {
        let payload = payload.to_string();
        let signed = [
            ENVELOPE_CONTEXT,
            payload_type.as_bytes(),
            b"\0",
            payload.as_bytes(),
        ]
        .concat();
        json!({
            "payload_type": payload_type,
            "kid": self.id(),
            "payload": URL_SAFE_NO_PAD.encode(&payload),
            "sig": URL_SAFE_NO_PAD.encode(self.0.sign(&signed).to_bytes()),
        })
    }
}
