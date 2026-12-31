//! Keeps a login that arrives late from replacing a newer credential.
//!
//! A laptop may hold a login whose push never reached the Hub, while another laptop puts a newer
//! one there. So an owner is told a version of each stored credential, and a push names the one it
//! may replace. No clocks are compared.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::custody::oauth::now_unix_ms;
use crate::hub::custody_sync::{HubCustodyPushRequest, moves_oauth};
use crate::store::{Store, StoreError};

/// What names each stored credential: a hash of it as sealed. Sealing is randomized, so the same
/// credential stored again, or refreshed, has a new one, and it says nothing about the secret.
pub(super) fn credential_versions(
    store: &Store,
    owner_id: [u8; 16],
) -> Result<BTreeMap<String, String>, StoreError> {
    let mut versions = BTreeMap::new();
    for account in store.list_accounts(owner_id)? {
        if let Some(secret) = store.get_secret(account.id)? {
            let version = URL_SAFE_NO_PAD.encode(Sha256::digest(&secret.ciphertext));
            versions.insert(account.route_key, version);
        }
    }
    Ok(versions)
}

/// Refuses, for good, each login that would replace another credential than its sender knew of.
/// The caller holds `config_change`, so no other push stores one meanwhile.
pub(super) fn refuse_outdated(
    store: &mut Store,
    push: &HubCustodyPushRequest,
    stored: &BTreeMap<String, String>,
) -> Result<(), StoreError> {
    let outdated = push.routes.iter().filter_map(|spec| {
        let id = spec.transfer_id.filter(|_| moves_oauth(spec))?;
        let replaces = push.replaces.get(&id)?;
        (replaces.as_ref() != stored.get(&spec.key)).then_some(id)
    });
    let outdated: Vec<Uuid> = outdated.collect();
    if !outdated.is_empty() {
        // One the Hub took before stays taken.
        store.refuse(&outdated, now_unix_ms())?;
    }
    Ok(())
}
