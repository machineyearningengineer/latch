//! What an archive from an earlier version may have that is not restored. `latch backup` put logins
//! in archives, and sorted a credential by the kind its route had, whatever it was.

use super::{LocalCloneBundle, LocalRestoreReport, apply_local_bundle};
use crate::config::{RouteKind, StatePaths, UserConfig};
use crate::custody::ApiKeySecret;
use crate::custody::OAuthTokenSet;
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;
use crate::store::Store;

/// The routes whose credential stays in the archive.
#[derive(Default)]
struct LeftOut {
    /// Their logins: another machine may have restored them.
    logins: Vec<String>,
    /// Their API keys, as each would replace a login here.
    keys: Vec<String>,
}

/// Applies an archive's bundle without its logins, and names what is left out.
pub(super) fn apply(
    mut bundle: LocalCloneBundle,
    paths: &StatePaths,
    master_key: &MasterKey,
    replace_config: bool,
) -> Result<LocalRestoreReport, String> {
    let left_out = leave_out_logins(&mut bundle, paths, master_key)?;
    let mut report = apply_local_bundle(paths, master_key, &bundle, replace_config)?;
    report.oauth_refused = left_out.logins;
    report.keys_skipped = left_out.keys;
    Ok(report)
}

/// Takes every login out of the bundle, and puts an API key saved as a login among the keys.
fn leave_out_logins(
    bundle: &mut LocalCloneBundle,
    paths: &StatePaths,
    master_key: &MasterKey,
) -> Result<LeftOut, String> {
    let config: UserConfig =
        toml::from_str(&bundle.config_toml).map_err(|e| format!("invalid bundle config: {e}"))?;
    let mut left_out = LeftOut::default();
    let mut needs_login = Vec::new();
    for entry in std::mem::take(&mut bundle.oauth_secrets) {
        let route = entry.route_key.clone();
        if !ApiKeySecret::is_in(entry.secret_value.as_bytes()) {
            left_out.logins.push(route);
            continue;
        }
        // The key works only while its route is not `oauth2`.
        bundle.oauth_routes.retain(|r| *r != route);
        let kind = config.routes.get(&route).and_then(|r| r.parsed_kind());
        if kind == Some(RouteKind::Oauth2) {
            needs_login.push(route.clone());
        }
        if has_login(paths, master_key, &route)? {
            left_out.keys.push(route);
        } else {
            bundle.static_secrets.push(entry);
        }
    }
    bundle.static_secrets.retain(|entry| {
        let is_login = OAuthTokenSet::is_in(entry.secret_value.as_bytes());
        if is_login {
            left_out.logins.push(entry.route_key.clone());
        }
        !is_login
    });
    for route in left_out.logins.iter().chain(&needs_login) {
        if !bundle.oauth_routes.contains(route) {
            bundle.oauth_routes.push(route.clone());
        }
    }
    Ok(left_out)
}

/// Whether the route has a login on this machine, stored or held for a move. What can't be opened
/// may be one.
fn has_login(paths: &StatePaths, master_key: &MasterKey, route: &str) -> Result<bool, String> {
    if !paths.db_file.is_file() {
        return Ok(false);
    }
    let read = || {
        let store = Store::open(&paths.db_file)?;
        let owner = store.ensure_local_owner(now_unix_ms())?;
        let Some(account) = store.get_account(owner, route)? else {
            return Ok(false);
        };
        let stored = store.get_secret(account.id)?;
        let is_key = |sealed: &[u8]| {
            let secret = master_key.unseal(&account.id, sealed);
            secret.is_ok_and(|secret| ApiKeySecret::is_in(secret.as_slice()))
        };
        Ok(stored.is_some_and(|row| !is_key(&row.ciphertext))
            || store.fence_of(account.id)?.is_some())
    };
    read().map_err(|e: crate::store::StoreError| e.to_string())
}
