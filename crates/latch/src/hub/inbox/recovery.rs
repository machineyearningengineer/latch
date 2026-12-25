//! A lost device: what the inbox does when its only paired device is gone.
//!
//! - Another paired device unpairs it (`unpair`), which needs nothing here.
//! - Without one, the recovery code pairs a new device and unpairs every other. The first
//!   pairing shows the code once. The host stores only its hash. Using it replaces it.
//!   Standing grants end too: the lost device may have left them.
//! - A code can replace the passkey, so once one approves here only the passkey makes a new
//!   code. An agent that runs a command on this machine must not get one.
//! - The lost device may have held the only passkey, so the recovered device may create a new
//!   one. Until it does, the old one stays enrolled: no approval is ever possible without one.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::Host;
use super::api::{Reply, fail, unavailable};
use super::pairing::{canonical_b64, key_id};
use crate::custody::oauth::now_unix_ms;
use crate::presence::{self, Enrollment};
use crate::store::inbox::InboxDevice;
use crate::store::{Store, StoreError};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 25 characters of 5 bits.
const LENGTH: usize = 25;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recover {
    code: String,
    /// The new device's Ed25519 public key.
    key: String,
}

fn generate() -> Result<String, StoreError> {
    let mut random = [0u8; LENGTH];
    getrandom::fill(&mut random).map_err(|e| std::io::Error::other(e.to_string()))?;
    let code: Vec<char> = random
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b % 32)]))
        .collect();
    Ok(code
        .chunks(5)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-"))
}

/// The hash of a code as a person may type it: any case, spacing and look-alike letters.
fn hash(code: &str) -> Option<[u8; 32]> {
    let plain: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    let valid = plain.len() == LENGTH && plain.bytes().all(|b| ALPHABET.contains(&b));
    valid.then(|| {
        Sha256::new()
            .chain_update(b"latch-inbox/v1/recovery\0")
            .chain_update(plain)
            .finalize()
            .into()
    })
}

fn fresh() -> Result<(String, [u8; 32]), StoreError> {
    let code = generate()?;
    let hash = hash(&code).ok_or(StoreError::Presence)?;
    Ok((code, hash))
}

fn passkey_enrolled(state: &dyn Host) -> Result<bool, StoreError> {
    let enrolled = presence::load(state.db_path())?;
    Ok(matches!(enrolled, Some(Enrollment::Hub { .. })))
}

/// The recovery code to show with a pairing: one if none was ever made and no passkey guards it.
fn first(state: &dyn Host, store: &Store) -> Result<Option<String>, StoreError> {
    if passkey_enrolled(state)? {
        return Ok(None);
    }
    let (code, hash) = fresh()?;
    Ok(store
        .put_inbox_recovery(&hash, now_unix_ms(), false)?
        .then_some(code))
}

/// Makes a new code in place of any earlier one. The caller has checked who asks.
pub(super) fn replace(state: &dyn Host) -> Result<String, StoreError> {
    let (code, hash) = fresh()?;
    Store::open(state.db_path())?.put_inbox_recovery(&hash, now_unix_ms(), true)?;
    Ok(code)
}

/// A new code for the operator at the host, while no passkey is enrolled.
pub(super) fn renew(state: &dyn Host) -> Result<String, String> {
    let _settling = state.runtime().settle();
    if passkey_enrolled(state).map_err(|e| e.to_string())? {
        return Err(
            "a new code can replace your passkey, so it needs the passkey. Open the inbox on a paired device and tap New recovery code"
                .to_owned(),
        );
    }
    let code = replace(state).map_err(|e| e.to_string())?;
    Ok(format!(
        "Recovery code: {code}\nKeep it off your phone. It replaces any earlier code and works once."
    ))
}

/// Pairs a new device with the recovery code and unpairs every other.
pub(super) fn recover(state: &dyn Host, body: &[u8]) -> Reply {
    let bad = || fail(StatusCode::BAD_REQUEST, "this is not a recovery code");
    let request: Recover = serde_json::from_slice(body).map_err(|_| bad())?;
    let used = hash(&request.code).ok_or_else(bad)?;
    let public_key: [u8; 32] = canonical_b64(&request.key, 32)
        .and_then(|k| k.try_into().ok())
        .ok_or_else(bad)?;
    let _settling = state.runtime().settle();
    let (code, next) = fresh().map_err(unavailable)?;
    let replaces = passkey_enrolled(state).map_err(unavailable)?;
    let device = InboxDevice {
        kid: key_id(&public_key),
        public_key,
        label: "recovered device".to_owned(),
        paired_at_ms: now_unix_ms(),
        revoked_at_ms: None,
    };
    let gone = Store::open(state.db_path())
        .and_then(|s| s.recover_inbox(&used, &next, &device, replaces))
        .map_err(unavailable)?
        .ok_or_else(|| fail(StatusCode::FORBIDDEN, "this recovery code does not work"))?;
    super::pairing::abort(state);
    removed(state, &gone);
    Ok(json!({
        "paired": device.kid,
        "key": URL_SAFE_NO_PAD.encode(state.public_key()),
        "recovery": code,
    }))
}

/// Everything else that ends with a device, however it was removed: by another device, at the
/// host, or by a recovery. Its key and push subscription are already gone from the store.
/// Anything else a paired device can reach ends here too.
pub(super) fn removed(state: &dyn Host, kids: &[String]) {
    super::api::end_ceremonies(state, kids);
    tracing::info!(devices = kids.len(), "inbox devices removed");
}

/// Whether `kid` may create a passkey in place of the enrolled one.
pub(super) fn replaces_passkey(state: &dyn Host, kid: &str) -> Result<bool, StoreError> {
    let allowed = Store::open(state.db_path())?.inbox_passkey_replacer()?;
    Ok(allowed.as_deref() == Some(kid))
}

/// Adds the recovery code to a pairing's reply. A pairing stands without one.
pub(super) fn with_code(state: &dyn Host, store: &Store, mut reply: Value) -> Value {
    match first(state, store) {
        Ok(Some(code)) => reply["recovery"] = code.into(),
        Ok(None) => {}
        Err(error) => tracing::warn!(%error, "no recovery code was made"),
    }
    reply
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_code_is_read_as_people_type_it() {
        let code = generate().unwrap();
        assert_eq!(code.len(), LENGTH + 4);
        let typed = code.to_lowercase().replace('-', " ");
        assert_eq!(hash(&typed), hash(&code));
        assert_eq!(
            hash("OIL00-00000-00000-00000-00000"),
            hash("0110000000000000000000000")
        );
        assert_ne!(hash(&code), hash(&generate().unwrap()));
        for wrong in ["", &code[1..], "UUUUU-UUUUU-UUUUU-UUUUU-UUUUU"] {
            assert_eq!(hash(wrong), None);
        }
    }
}
