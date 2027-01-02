//! This machine's own routes: what runs here and takes nothing that latch stores. They stay, and
//! go on working for the agents here, when home is another machine (`latch home`).
//!
//! It follows from the route and is no setting: one could say of a login that it is local, and
//! then something here would answer in place of home.

use std::collections::BTreeSet;
use std::path::Path;

use super::{RouteKind, UserConfig};
use crate::clock::{Clock as _, SystemClock};
use crate::store::{Store, StoreError, home, home_move::What};

/// The routes of a machine whose home is another one that agents there still use.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Own {
    pub(crate) routes: BTreeSet<String>,
    /// Home has a route of the same name. Home's is used, and the one here is not.
    pub(crate) taken: BTreeSet<String>,
}

impl UserConfig {
    /// Whether `route` runs here and is set up to take no credential.
    pub(crate) fn runs_here(&self, route: &str) -> bool {
        self.routes.get(route).is_some_and(|cfg| {
            let here = match cfg.parsed_kind() {
                Some(RouteKind::Stdio) => true,
                Some(RouteKind::Http) => cfg.allows_loopback(),
                _ => false,
            };
            here && cfg.oauth.is_none() && !self.oidc_exchange.contains_key(route)
        })
    }

    /// This machine's own routes, if its home is another one. None are used before home has said
    /// which names it has.
    pub(crate) fn own(&self, root: &Path, db: &Path) -> Result<Own, StoreError> {
        let mut own = Own::default();
        let here = self.routes.keys().filter(|route| self.runs_here(route));
        let here: Vec<_> = here.collect();
        if here.is_empty() {
            return Ok(own);
        }
        let Some(at_home) = home::names(root) else {
            return Ok(own);
        };
        let store = Store::open(db)?;
        let owner = store.ensure_local_owner(SystemClock.now_ms())?;
        let moved = store.home_move()?.map(|moved| moved.routes);
        for route in here {
            // Without the credential that went to home, it is not what it was.
            let item = moved.as_ref().and_then(|moved| moved.get(route));
            let went = item.is_some_and(|item| item.what != What::Settings);
            let stored = match store.get_account(owner, route)? {
                Some(a) => store.get_secret(a.id)?.is_some() || store.fence_of(a.id)?.is_some(),
                None => false,
            };
            if stored || (went && !at_home.contains(route)) {
                continue;
            }
            let of = if at_home.contains(route) {
                &mut own.taken
            } else {
                &mut own.routes
            };
            of.insert(route.clone());
        }
        Ok(own)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn only_what_runs_here_without_a_credential_is_this_machines_own() {
        let dir = tempfile::tempdir().unwrap();
        let (root, db) = (dir.path(), dir.path().join("state.db"));
        let text = r#"
[routes.app]
kind = "stdio"
command = "app"
[routes.port]
kind = "http"
url = "http://127.0.0.1:9/mcp"
[routes.both]
kind = "stdio"
command = "both"
[routes.keyed]
kind = "stdio"
command = "keyed"
[routes.far]
kind = "http"
url = "https://far.example.test/mcp"
[routes.looks-far]
kind = "http"
url = "http://127.0.0.1.example.test/mcp"
[routes.key]
kind = "api-key"
url = "http://127.0.0.1:9"
[routes.login]
kind = "oauth2"
url = "http://127.0.0.1:9/mcp"
[routes.cloud]
kind = "http"
url = "http://127.0.0.1:9"
[oidc_exchange.cloud]
provider = "aws"
audience = "sts.amazonaws.com"
role_arn = "arn:aws:iam::123456789012:role/r"
region = "eu-west-1"
service = "s3"
"#;
        let config: UserConfig = toml::from_str(text).unwrap();
        let mut store = Store::open(&db).unwrap();
        let owner_id = store.ensure_local_owner(1).unwrap();
        let account = store.upsert_account(&crate::store::UpsertAccount {
            owner_id,
            route_key: "keyed",
            kind: "stdio",
            destination_origin: "stdio://keyed",
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        });
        let id = account.unwrap().id;
        let stored = store.put_or_cas_secret(id, None, b"sealed", 1).unwrap();
        stored.stored().unwrap();

        std::fs::create_dir_all(root.join("locks")).unwrap();
        let changing = home::Changing::take(root).unwrap();
        let at = home::Home::At {
            ssh: "me@box".into(),
            machine_id: "box".into(),
        };
        changing.save(Some(&at)).unwrap();
        // Nobody knows yet whether home has them too.
        assert_eq!(config.own(root, &db).unwrap(), Own::default());
        let names = BTreeSet::from(["both".to_owned(), "login".to_owned()]);
        changing.save_names("another", &names).unwrap();
        assert_eq!(config.own(root, &db).unwrap(), Own::default());
        changing.save_names("box", &names).unwrap();
        let own = config.own(root, &db).unwrap();
        assert_eq!(own.routes, ["app", "port"].map(str::to_owned).into());
        assert_eq!(own.taken, ["both".to_owned()].into());
    }
}
