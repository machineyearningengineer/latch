//! Keeps a laptop's stored credential from a URL it was not given for, while a command changes both.
//!
//! The URL is in `config.toml` and the credential in the store, so they can't change at once. A
//! command killed in between must not leave the new URL with the old credential. So that one is
//! deleted first: the route then has none until the command is run again.

use std::fs::{File, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::add::AddError;
use crate::config::{ConfigError, StatePaths, UserConfig};
use crate::custody::CustodyError;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::{LOCK_RETRY, lock_file};
use crate::store::{Store, StoreError};

/// How long to wait for a refresh or a move of one of the logins: past the provider's time to
/// answer, and less than a sender waits for `latch receive` to say what it took.
const LOCK_WAIT: Duration = Duration::from_secs(25);

/// A route and its account.
type Account = (String, [u8; 16]);

/// Saves the config `after` in place of `before`. `routes` are those the caller stores a new
/// credential for next. The old one of each whose URL changes is deleted first, and put back if
/// the config is not saved.
pub(crate) fn save_config<'a>(
    store: &mut Store,
    owner_id: [u8; 16],
    paths: &StatePaths,
    (before, after): (&UserConfig, &UserConfig),
    routes: impl IntoIterator<Item = &'a str>,
) -> Result<(), AddError> {
    let url = |config: &UserConfig, route: &str| config.routes.get(route)?.url.clone();
    let mut moving = Vec::new();
    for route in routes {
        if url(before, route) != url(after, route)
            && let Some(account) = store.get_account(owner_id, route)?
        {
            moving.push((route.to_owned(), account.id));
        }
    }
    // A refresh that ended between the two steps would lose the login the provider has rotated.
    let _locks = lock_all(&paths.lock_dir, &moving, LOCK_WAIT)?;
    // On disk before anything is deleted, so a full disk changes nothing.
    let staged = after.stage(&paths.config_file)?;
    delete_and(store, &moving, || UserConfig::commit(staged))
}

/// Deletes what is stored for each account, then runs `save`. Puts it back if that fails.
fn delete_and(
    store: &mut Store,
    accounts: &[Account],
    save: impl FnOnce() -> Result<(), ConfigError>,
) -> Result<(), AddError> {
    let ids: Vec<_> = accounts.iter().map(|(_, id)| *id).collect();
    let old = store.set_aside(&ids)?;
    let Err(saving) = save() else {
        return Ok(());
    };
    let mut lost: Option<(Vec<String>, StoreError)> = None;
    for (id, ciphertext) in old {
        // One stored meanwhile stays.
        if let Err(why) = store.put_or_cas_secret(id, None, &ciphertext, now_unix_ms()) {
            let named = accounts.iter().filter(|(_, account)| *account == id);
            let named = named.map(|(route, _)| format!("'{route}'"));
            lost.get_or_insert((Vec::new(), why)).0.extend(named);
        }
    }
    Err(match lost {
        Some((routes, why)) => AddError::NotPutBack {
            saving: Box::new(saving),
            routes: routes.join(", "),
            why: Box::new(why),
        },
        None => saving.into(),
    })
}

/// Takes every account's refresh lock, for a caller that can't await. All or none: one that waits
/// holds nothing another could be waiting for.
fn lock_all(
    lock_dir: &Path,
    accounts: &[Account],
    wait: Duration,
) -> Result<Vec<File>, CustodyError> {
    let end = Instant::now() + wait;
    'again: loop {
        let mut held = Vec::with_capacity(accounts.len());
        for (route, id) in accounts {
            let file = lock_file(lock_dir, *id)?;
            match file.try_lock() {
                Ok(()) => held.push(file),
                Err(TryLockError::WouldBlock) if Instant::now() < end => {
                    drop(held);
                    std::thread::sleep(LOCK_RETRY);
                    continue 'again;
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(CustodyError::Busy {
                        route_key: route.clone(),
                    });
                }
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
        }
        return Ok(held);
    }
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

    /// A home with the config `before` and a key for each of its routes and for `extra`.
    struct Home {
        _dir: tempfile::TempDir,
        paths: StatePaths,
        store: Store,
        owner: [u8; 16],
        accounts: Vec<Account>,
    }

    impl Home {
        fn new(before: &UserConfig, extra: &[&str]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let paths = StatePaths::from_root(dir.path().join("s"), None);
            paths.ensure_dirs().unwrap();
            before.save(&paths.config_file).unwrap();
            let store = Store::open(&paths.db_file).unwrap();
            let owner = store.ensure_local_owner(1).unwrap();
            let mut home = Self {
                _dir: dir,
                paths,
                store,
                owner,
                accounts: Vec::new(),
            };
            for route in before
                .routes
                .keys()
                .map(String::as_str)
                .chain(extra.iter().copied())
            {
                let account = home.store.upsert_account(&UpsertAccount {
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
                let stored = home.store.put_or_cas_secret(id, None, route.as_bytes(), 1);
                stored.unwrap().stored().unwrap();
                home.accounts.push((route.to_owned(), id));
            }
            home
        }

        fn save(&mut self, after: &UserConfig, routes: &[&str]) -> Result<(), AddError> {
            let before = UserConfig::load(&self.paths.config_file).unwrap();
            let (store, owner) = (&mut self.store, self.owner);
            let routes = routes.iter().copied();
            save_config(store, owner, &self.paths, (&before, after), routes)
        }

        fn has(&self, route: &str) -> bool {
            let (_, id) = self
                .accounts
                .iter()
                .find(|(name, _)| name == route)
                .unwrap();
            self.store.get_secret(*id).unwrap().is_some()
        }

        /// Makes every `what` on a stored credential fail.
        fn forbid(&self, what: &str) {
            let db = rusqlite::Connection::open(&self.paths.db_file).unwrap();
            let trigger = format!(
                "CREATE TRIGGER no BEFORE {what} ON account_secrets BEGIN SELECT RAISE(ABORT, 'disk is full'); END"
            );
            db.execute_batch(&trigger).unwrap();
        }
    }

    /// What the store has as the config is replaced is what a command killed there leaves.
    #[test]
    fn an_old_credential_is_gone_before_its_route_has_another_url() {
        let stays = ("stays", "https://b.example");
        let before = config(&[("moves", "https://a.example"), stays]);
        // `left` was deleted from the config by hand, so its key may be for any URL.
        let mut home = Home::new(&before, &["left"]);
        let after = config(&[
            ("moves", "https://new.example"),
            stays,
            ("left", "https://c.example"),
        ]);
        // A route the caller stores nothing for keeps what it has.
        home.save(&after, &["moves", "stays"]).unwrap();
        assert!(!home.has("moves") && home.has("stays") && home.has("left"));
        config(&[stays]).save(&home.paths.config_file).unwrap();
        home.save(&after, &["stays", "left"]).unwrap();
        assert!(home.has("stays") && !home.has("left"));
    }

    /// As on a full disk. The delete would fail too, and say so, were it tried first.
    #[test]
    fn nothing_is_deleted_for_a_config_that_cannot_be_written() {
        let mut home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
        home.forbid("DELETE");
        let before = UserConfig::load(&home.paths.config_file).unwrap();
        let mut nowhere = home.paths.clone();
        nowhere.config_file = home.paths.config_file.join("config.toml");
        let after = config(&[("moves", "https://new.example")]);
        let configs = (&before, &after);
        let saved = save_config(&mut home.store, home.owner, &nowhere, configs, ["moves"]);
        assert!(matches!(saved, Err(AddError::Config(_))), "{saved:?}");
        assert!(home.has("moves"));
    }

    #[test]
    fn a_credential_is_put_back_or_named_as_lost() {
        let urls = [("a", "https://a.example"), ("b", "https://b.example")];
        let mut home = Home::new(&config(&urls), &[]);
        let failed = || Err(ConfigError::Io(std::io::Error::other("no rename")));
        let accounts = home.accounts.clone();
        let saved = delete_and(&mut home.store, &accounts, failed);
        assert!(matches!(saved, Err(AddError::Config(_))), "{saved:?}");
        assert!(home.has("a") && home.has("b"));

        home.forbid("INSERT");
        let said = delete_and(&mut home.store, &accounts, failed);
        let said = said.unwrap_err().to_string();
        for part in [
            "no rename",
            "'a', 'b'",
            "disk is full",
            "Enter its key again",
        ] {
            assert!(said.contains(part), "no {part} in: {said}");
        }
        assert!(!home.has("a") && !home.has("b"));
    }

    /// The refresh that holds the lock stores what the provider has rotated the login to. Deleted
    /// before that, the login would come back as the old one, which no longer works.
    #[test]
    fn a_refresh_under_way_ends_before_its_login_is_deleted() {
        let mut home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
        let id = home.accounts[0].1;
        let refresh = lock_file(&home.paths.lock_dir, id).unwrap();
        refresh.try_lock().unwrap();
        let busy = lock_all(&home.paths.lock_dir, &home.accounts, Duration::ZERO);
        assert!(matches!(busy, Err(CustodyError::Busy { .. })), "{busy:?}");

        let reader = Store::open(&home.paths.db_file).unwrap();
        let file = home.paths.config_file.clone();
        let after = config(&[("moves", "https://new.example")]);
        std::thread::scope(|scope| {
            let saving = scope.spawn(|| home.save(&after, &["moves"]));
            std::thread::sleep(Duration::from_millis(300));
            assert!(!saving.is_finished(), "it did not wait");
            assert!(reader.get_secret(id).unwrap().is_some());
            let now = UserConfig::load(&file).unwrap();
            assert_eq!(
                now.routes["moves"].url.as_deref(),
                Some("https://a.example")
            );
            drop(refresh);
            saving.join().unwrap().unwrap();
        });
        assert!(!home.has("moves"));
    }

    /// One waiting for the second lock lets go of the first meanwhile, or two could wait forever.
    #[test]
    fn a_wait_for_one_login_holds_no_other() {
        let urls = [("a", "https://a.example"), ("b", "https://b.example")];
        let home = Home::new(&config(&urls), &[]);
        let dir = &home.paths.lock_dir;
        let [a, b] = [0, 1].map(|n| lock_file(dir, home.accounts[n].1).unwrap());
        b.try_lock().unwrap();
        std::thread::scope(|scope| {
            let all = scope.spawn(|| lock_all(dir, &home.accounts, LOCK_WAIT));
            std::thread::sleep(Duration::from_millis(100));
            // Held for a moment at each try.
            let end = Instant::now() + Duration::from_secs(5);
            while a.try_lock().is_err() {
                assert!(Instant::now() < end, "it keeps the first lock");
            }
            drop((a, b));
            assert_eq!(all.join().unwrap().unwrap().len(), 2);
        });
    }
}
