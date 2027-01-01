//! Keeps a login that arrives late from replacing a newer credential.
//!
//! A laptop may hold a login whose push never reached the Hub, while another laptop puts a newer
//! one there. So a push replaces no login unless it is asked to (`--replace`), and then only the
//! one it was told of: an owner gets a version of each stored credential. No clocks are compared.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use crate::config::RouteKind;
use crate::custody::oauth::now_unix_ms;
use crate::hub::custody_sync::{HubCustodyPushRequest, PushRouteSpec, moves_oauth};
use crate::store::custody_moves::Decision;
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

/// The pushed routes whose login was decided before this push came: it was sent twice, or called off.
pub(super) fn decided_before(
    store: &mut Store,
    pushed: &[PushRouteSpec],
) -> Result<BTreeSet<String>, StoreError> {
    let receiving = store.receive()?;
    let mut decided = BTreeSet::new();
    for spec in pushed {
        if let Some(id) = spec.transfer_id
            && receiving.decided(id)?.is_some()
        {
            decided.insert(spec.key.clone());
        }
    }
    Ok(decided)
}

/// The pushed routes whose stored credential stays. Refuses, for good, each login that would replace
/// another credential than its sender knew of. The caller holds `config_change`, so no other push
/// stores one meanwhile.
pub(super) fn keep_stored(
    store: &mut Store,
    owner_id: [u8; 16],
    push: &HubCustodyPushRequest,
) -> Result<BTreeSet<String>, StoreError> {
    let stored = credential_versions(store, owner_id)?;
    let mut kept = BTreeSet::new();
    for spec in &push.routes {
        let there = stored.get(&spec.key);
        let sent = spec.secret_value.as_deref().is_some_and(|v| !v.is_empty());
        let stays = if !sent {
            false
        } else if push.dry_run {
            push.no_replace && (moves_oauth(spec) || is_login(store, owner_id, &spec.key)?)
        } else if let Some(id) = spec.transfer_id.filter(|_| moves_oauth(spec)) {
            let outdated = push.replaces.get(&id).is_some_and(|v| v.as_ref() != there);
            // One the Hub took before stays taken.
            let receiving = store.receive()?;
            let decided = if outdated {
                Some(receiving.refuse(id, now_unix_ms())?)
            } else {
                receiving.decided(id)?
            };
            receiving.commit()?;
            decided == Some(Decision::Refused)
        } else {
            push.no_replace && is_login(store, owner_id, &spec.key)?
        };
        if stays && there.is_some() {
            kept.insert(spec.key.clone());
        }
    }
    Ok(kept)
}

/// Whether what the Hub stores for the route, if anything, was stored as a login.
fn is_login(store: &Store, owner_id: [u8; 16], route: &str) -> Result<bool, StoreError> {
    let account = store.get_account(owner_id, route)?;
    Ok(account.is_some_and(|a| a.parsed_kind() == Some(RouteKind::Oauth2)))
}
