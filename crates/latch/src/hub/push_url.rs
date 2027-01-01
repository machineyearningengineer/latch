//! Keeps a credential from a URL it was not pushed for.
//!
//! A push that changes a route's URL and its credential replaces `hub.toml` and then commits the
//! credential. A Hub killed in between has the new URL and the old credential, and a request may
//! read one before the push and the other after. So the push is first recorded in the store, with
//! the URL the credential there is for. Until the new one is committed, it goes to no other.

use std::collections::BTreeSet;

use http::StatusCode;
use latch_kernel::brand::APP_NAME;

use crate::custody::new_url::{same_url, shown};
use crate::hub::config::{HubConfig, HubRouteConfig};
use crate::hub::custody_sync::{CredentialKind, HubCustodyPushRequest, PushRouteSpec, moves_oauth};
use crate::hub::state::HubState;
use crate::store::{Store, StoreError};

/// The routes of a push that go on with a credential the Hub has, whatever the push brings. Refuses
/// the push if it gives one of them another URL: the credential would go there. Nothing is changed
/// yet. The routes in `skipped` don't get the URL of the push.
pub(super) fn check_destinations(
    store: &Store,
    cfg: &HubConfig,
    owner_id: [u8; 16],
    push: &HubCustodyPushRequest,
    skipped: impl Fn(&PushRouteSpec) -> bool,
) -> Result<BTreeSet<String>, (StatusCode, String)> {
    let failed = |e: StoreError| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    let mut staying = BTreeSet::new();
    for spec in push.routes.iter().filter(|spec| !skipped(spec)) {
        let (key, route) = (&spec.key, cfg.route(&spec.key));
        // A dry run may say that a credential comes, and leave it out.
        let brings_one = spec.secret_value.as_deref().is_some_and(|v| !v.is_empty())
            || push.dry_run && spec.credential_kind != CredentialKind::None;
        let holders = store.credential_holders(key).map_err(failed)?;
        // A push replaces only the owner's. Another member's stays, and so does one that
        // `hub.toml` names: whoever has none of their own gets that.
        let fixed = holders.iter().any(|id| *id != owner_id)
            || from_vault(cfg, key)
            || route.is_some_and(|r| {
                r.secret_env.is_some() || r.github_app.is_some() || r.oidc_exchange.is_some()
            });
        if !fixed && (brings_one || holders.is_empty()) {
            continue;
        }
        // After a push that did not finish, the credential is still for the URL from before it.
        let unfinished = store.unfinished_push(key).map_err(failed)?.flatten();
        let now = route.map(|r| r.url.as_str());
        let same = |url: Option<&str>| url.is_some_and(|url| same_url(url, &spec.url));
        if !same(now) && !same(unfinished.as_deref()) {
            let its = match now.and_then(shown) {
                Some(url) => format!("for {url}"),
                None => "but no URL in hub.toml".to_owned(),
            };
            let change = if fixed {
                "change it in hub.toml on the hub".to_owned()
            } else {
                format!(
                    "push the route with its own key or login, as `{APP_NAME} add {key} --hub` does"
                )
            };
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "the hub has a credential for '{key}', {its}. This push gives the route another URL, where that credential would go, so nothing was changed. If the new URL is right, {change}. If not, correct it on this laptop. Other routes can be pushed by name"
                ),
            ));
        }
        staying.insert(key.clone());
    }
    Ok(staying)
}

/// Whether the Hub takes the route's key from a vault, now or the next time it asks that.
fn from_vault(cfg: &HubConfig, key: &str) -> bool {
    let vault = cfg.external_custody.as_ref();
    vault.is_some_and(|vault| vault.items.contains_key(key))
}

/// Records the routes of a push whose credential and URL both change. The caller holds
/// `config_change`, and has not changed anything yet. `cfg` is the config in use. The routes in
/// `kept` don't change.
pub(super) fn begin(
    store: &mut Store,
    cfg: &HubConfig,
    pushed: &[PushRouteSpec],
    kept: &BTreeSet<String>,
) -> Result<(), StoreError> {
    let receiving = store.receive()?;
    for spec in pushed.iter().filter(|spec| !kept.contains(&spec.key)) {
        let has_secret = spec.secret_value.as_deref().is_some_and(|v| !v.is_empty());
        let url = cfg.route(&spec.key).map(|r| r.url.as_str());
        // A login's transfer that was decided before changes nothing now.
        let decided = match spec.transfer_id.filter(|_| moves_oauth(spec)) {
            Some(id) => receiving.decided(id)?.is_some(),
            None => false,
        };
        if has_secret && url != Some(spec.url.as_str()) && !decided {
            receiving.begin_push(&spec.key, url)?;
        }
    }
    receiving.commit()
}

/// Forgets what a push that failed has recorded, if it never changed `hub.toml` or undid that.
/// The file is read again: a push may fail after it replaced it, and the config in use is then
/// still the earlier one. The caller holds `config_change`.
pub(super) fn forget_failed(store: &mut Store, state: &HubState) {
    let forgotten = std::fs::read_to_string(&state.config_path)
        .map_err(|e| e.to_string())
        .and_then(|text| HubConfig::parse_str(&text).map_err(|e| e.to_string()))
        .and_then(|file| {
            forget(store, &[&file, &state.current_config()]).map_err(|e| e.to_string())
        });
    // If this fails, the credential is held back from every URL but its own.
    if let Err(e) = forgotten {
        tracing::warn!(error = %e, "a failed push is still recorded");
    }
}

/// Forgets each push that never changed its route's URL, or whose change was undone. `cfg` is
/// both what `hub.toml` has and the config in use. The caller holds `config_change`, or no
/// request is served yet.
pub(super) fn forget_unstarted(store: &mut Store, cfg: &HubConfig) -> Result<(), StoreError> {
    forget(store, &[cfg])
}

/// Forgets each push whose credential is for the URL its route has in every one of `configs`.
fn forget(store: &mut Store, configs: &[&HubConfig]) -> Result<(), StoreError> {
    let mut unfinished = store.unfinished_pushes()?;
    unfinished.retain(|(key, url)| {
        let has = |cfg: &&HubConfig| cfg.route(key).map(|r| &r.url) == url.as_ref();
        configs.iter().all(has)
    });
    if unfinished.is_empty() {
        return Ok(());
    }
    let receiving = store.receive()?;
    for (key, _) in &unfinished {
        receiving.finish_push(key)?;
    }
    receiving.commit()
}

/// Refuses a request to a route whose URL is not the one its credential is for. Asked before the
/// credential is read.
pub(super) fn check_finished(store: &Store, route: &HubRouteConfig) -> Result<(), String> {
    match store.unfinished_push(&route.key) {
        Ok(Some(url)) if url.as_deref() != Some(route.url.as_str()) => Err(format!(
            "a push that changes the URL of '{}' has not finished, so its credential was not sent. If it stays so, push it again",
            route.key
        )),
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Refuses a request if its route's URL has changed since it read `route`: the credential it got
/// may be the one for the new URL. Asked after the credential is read.
pub(super) fn check_unchanged(state: &HubState, route: &HubRouteConfig) -> Result<(), String> {
    if state.current_config().route(&route.key).map(|r| &r.url) == Some(&route.url) {
        return Ok(());
    }
    Err(format!(
        "the URL of '{}' changed during this request, so it was not sent. Try again",
        route.key
    ))
}
