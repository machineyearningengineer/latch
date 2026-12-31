//! Keeps a laptop's stored credential from a URL it was not given for, while a command changes both.
//!
//! The URL is in `config.toml` and the credential in the store, so they can't change at once. A
//! command killed in between must not leave the new URL with the old credential. So that one is
//! deleted first: the route then has none until the command is run again.

use std::path::Path;

use crate::add::AddError;
use crate::config::UserConfig;
use crate::custody::oauth::now_unix_ms;
use crate::store::Store;

/// Saves `config` at `path`. `routes` are those the caller stores a new credential for next. The
/// old one of each whose URL changes is deleted first, and put back if the config is not saved.
pub(crate) fn save_config<'a>(
    store: &mut Store,
    owner_id: [u8; 16],
    path: &Path,
    config: &UserConfig,
    routes: impl IntoIterator<Item = &'a str>,
) -> Result<(), AddError> {
    // One that doesn't load names no URL to compare with.
    let before = UserConfig::load(path).unwrap_or_default();
    let url = |config: &UserConfig, route: &str| config.routes.get(route)?.url.clone();
    let mut moving = Vec::new();
    for route in routes {
        if url(&before, route) != url(config, route)
            && let Some(account) = store.get_account(owner_id, route)?
        {
            moving.push(account.id);
        }
    }
    let old = store.set_aside(&moving)?;
    config.save(path).map_err(|e| {
        for (account_id, ciphertext) in old {
            // One stored meanwhile stays.
            if let Err(e) = store.put_or_cas_secret(account_id, None, &ciphertext, now_unix_ms()) {
                tracing::error!(error = %e, "a credential was not put back");
            }
        }
        e.into()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::store::UpsertAccount;

    fn config(routes: &[(&str, &str)]) -> UserConfig {
        let route = |(name, url): &(&str, &str)| {
            format!("[routes.{name}]\nkind = \"api-key\"\nurl = \"{url}\"\n")
        };
        toml::from_str(&routes.iter().map(route).collect::<String>()).unwrap()
    }

    /// What the store has as the config is replaced is what a command killed there leaves.
    #[test]
    fn an_old_credential_is_gone_before_its_route_has_another_url() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut store = Store::open(&dir.path().join("s.db")).unwrap();
        let owner = store.ensure_local_owner(1).unwrap();
        config(&[
            ("moves", "https://a.example"),
            ("stays", "https://b.example"),
        ])
        .save(&path)
        .unwrap();
        let mut accounts = Vec::new();
        for route in ["moves", "stays", "left"] {
            let account = store.upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: route,
                kind: "api-key",
                destination_origin: "https://a.example",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1,
            });
            let id = account.unwrap().id;
            let stored = store.put_or_cas_secret(id, None, route.as_bytes(), 1);
            stored.unwrap().stored().unwrap();
            accounts.push(id);
        }
        let has = |store: &Store| {
            let has = |id: &[u8; 16]| store.get_secret(*id).unwrap().is_some();
            accounts.iter().map(has).collect::<Vec<_>>()
        };
        // `left` was deleted from the config by hand, so its key may be for any URL.
        let after = config(&[
            ("moves", "https://new.example"),
            ("stays", "https://b.example"),
            ("left", "https://c.example"),
        ]);
        let all = ["moves", "stays", "left"];

        // Not saved: nothing changed.
        let nowhere = dir.path().join("config.toml/config.toml");
        save_config(&mut store, owner, &nowhere, &after, all).unwrap_err();
        assert_eq!(has(&store), [true; 3]);

        // A route the caller stores nothing for keeps what it has.
        save_config(&mut store, owner, &path, &after, ["moves", "stays"]).unwrap();
        assert_eq!(has(&store), [false, true, true]);
        let before = config(&[("stays", "https://b.example")]);
        before.save(&path).unwrap();
        save_config(&mut store, owner, &path, &after, all).unwrap();
        assert_eq!(has(&store), [false, true, false]);
    }
}
