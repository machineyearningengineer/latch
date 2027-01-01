//! What a move of home may replace on the new one: what was there when it began, and was agreed to.

use std::collections::BTreeMap;

use uuid::Uuid;

use super::end::Key;
use crate::config::UserConfig;
use crate::crypto::MasterKey;
use crate::local_clone::{Admit, ClonedSecretEntry};
use crate::store::custody_moves::Receiving;
use crate::store::home_move::{Phase, Record, What, name_of};

/// A fingerprint of each setting of what a move copies.
pub(crate) type Settings = BTreeMap<String, BTreeMap<String, String>>;

/// The settings of every route, by its name, and of every profile, scope and preset.
pub(super) fn settings(
    key: &Key,
    config: &UserConfig,
    presets: &BTreeMap<String, String>,
) -> Result<Settings, String> {
    fn table(of: &impl serde::Serialize) -> Result<toml::Table, String> {
        toml::Table::try_from(of).map_err(|e| e.to_string())
    }
    let mut all = BTreeMap::new();
    for (name, route) in &config.routes {
        let mut route = table(route)?;
        if let Some(exchange) = config.oidc_exchange.get(name) {
            route.insert(EXCHANGE.to_owned(), table(exchange)?.into());
        }
        all.insert(name.clone(), route);
    }
    for (kind, scopes) in [("profile", &config.profiles), ("scope", &config.scopes)] {
        for (name, scope) in scopes {
            all.insert(format!("{kind} '{name}'"), table(scope)?);
        }
    }
    for (name, text) in presets {
        let text = toml::Table::from_iter([("text".to_owned(), text.clone().into())]);
        all.insert(format!("preset '{name}'"), text);
    }
    let named = all.into_iter().map(|(name, table)| {
        let value = |value: toml::Value| key.fingerprint(&name, value.to_string().as_bytes());
        let table = table.into_iter().map(|(k, v)| (k, value(v))).collect();
        (name, table)
    });
    Ok(named.collect())
}

/// The setting for cloud credentials that a machine gets with its own issuer.
pub(super) const EXCHANGE: &str = "oidc_exchange";

pub(super) fn changed(route: &str) -> String {
    format!("the credential for '{route}' was changed there since the move began")
}

/// Lets in what the move brings, in place of what was there when it began and nothing else.
pub(super) struct Arriving(pub(super) Uuid);

impl Arriving {
    fn record(&self, receiving: &Receiving<'_>) -> Result<Record, String> {
        let record = receiving.home_move().map_err(|e| e.to_string())?;
        record
            .filter(|record| record.id == self.0 && record.phase == Phase::Moving)
            .ok_or_else(|| "the move has gone on without this step".to_owned())
    }
}

impl Admit for Arriving {
    fn replaces(
        &self,
        receiving: &Receiving<'_>,
        here: (&UserConfig, &BTreeMap<String, String>),
        came: (&UserConfig, &BTreeMap<String, String>),
    ) -> Result<(), String> {
        let (begun, key) = (self.record(receiving)?.settings, Key::of(self.0));
        let here = settings(&key, here.0, here.1)?;
        for (name, came) in settings(&key, came.0, came.1)? {
            let now = here.get(&name);
            if now != Some(&came) && now != begun.get(&name) {
                return Err(format!(
                    "the settings of {name} were changed there since the move began"
                ));
            }
        }
        Ok(())
    }

    fn admits(
        &self,
        receiving: &Receiving<'_>,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        entry: &ClonedSecretEntry,
    ) -> Result<bool, String> {
        let record = self.record(receiving)?;
        let route = &entry.route_key;
        let item = record
            .routes
            .get(route)
            .ok_or_else(|| format!("'{route}' is no part of this move"))?;
        let here = receiving.credential(owner_id, route);
        let here = here.map_err(|e| e.to_string())?;
        if here.as_ref().is_some_and(|here| here.held.is_some()) {
            return Err(changed(route));
        }
        let sealed = here.and_then(|here| Some((here.account_id, here.sealed?)));
        let now = sealed.as_ref().map(|(_, sealed)| name_of(sealed));
        if item.arrived.is_some() && now == item.arrived {
            return Ok(false);
        }
        if item.arrived.is_some() || now != item.had {
            return Err(changed(route));
        }
        // The same key was there before: it is not this move's to delete.
        let same = sealed.is_some_and(|(id, sealed)| {
            let secret = master_key.unseal(&id, &sealed);
            secret.is_ok_and(|s| s.as_slice() == entry.secret_value.as_bytes())
        });
        Ok(!(same && item.what == What::Key))
    }

    fn stored(
        &self,
        receiving: &Receiving<'_>,
        entry: &ClonedSecretEntry,
        sealed: &[u8],
    ) -> Result<(), String> {
        let mut record = self.record(receiving)?;
        if let Some(item) = record.routes.get_mut(&entry.route_key)
            && item.what == What::Key
        {
            item.arrived = Some(name_of(sealed));
        }
        receiving.put_home_move(&record).map_err(|e| e.to_string())
    }
}
