//! Keeps a laptop's stored credential from a URL it was not given for, while a command changes both.
//!
//! The URL is in `config.toml` and the credential in the store, so they can't change at once. A
//! command killed in between must not leave the new URL with the old credential. So that one is
//! deleted first: the route then has none until the command is run again.
//!
//! A running daemon keeps the URLs it has loaded, so it loads the new ones before the new credential
//! is stored. If it can't, that is not stored.

use std::fmt::Display;
use std::fs::{File, TryLockError};
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

use latch_kernel::brand::APP_NAME;
use tokio::net::UnixStream;

use crate::add::AddError;
use crate::config::{ConfigError, StatePaths, UserConfig};
use crate::custody::CustodyError;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::{LOCK_RETRY, lock_file};
use crate::daemon::inbox;
use crate::daemon::ipc::{CtlRequest, CtlResponse, IpcError, send_ctl};
use crate::daemon::running_daemon_pid;
use crate::store::{Store, StoreError};

/// The longest all of it waits: less than a sender waits for `latch receive` to say what it took.
/// What the daemon does not use of it is for a refresh or a move of one of the logins, and is past
/// the provider's time to answer.
const WAIT: Duration = Duration::from_secs(28);
/// How long the daemon may take to answer. One that is away while it changes builds is looked for
/// for a little less.
const ANSWER: Duration = Duration::from_secs(6);

/// How long another command may take to change the config.
const CONFIG_WAIT: Duration = Duration::from_secs(10);

/// Why a command does not change the config.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error(
        "another {} command is changing the config; try again",
        latch_kernel::brand::APP_NAME
    )]
    Busy,
    #[error("the config can't be locked: {0}")]
    Io(#[from] std::io::Error),
}

/// Held from loading `config.toml` until the change is saved and its credential stored, so that two
/// commands can't undo each other's change or pair one's URL with the other's key. Taken before any
/// account's lock, so they can't wait for each other either.
pub(crate) struct ConfigLock {
    _file: File,
    /// When the wait for it began.
    since: Instant,
}

impl ConfigLock {
    pub(crate) fn take(paths: &StatePaths) -> Result<Self, LockError> {
        let since = Instant::now();
        let file = File::create(paths.lock_dir.join("config.lock"))?;
        while let Err(e) = file.try_lock() {
            match e {
                TryLockError::Error(e) => return Err(e.into()),
                TryLockError::WouldBlock if since.elapsed() < CONFIG_WAIT => {
                    std::thread::sleep(LOCK_RETRY);
                }
                TryLockError::WouldBlock => return Err(LockError::Busy),
            }
        }
        Ok(Self { _file: file, since })
    }
}

/// A route and its account.
type Account = (String, [u8; 16]);

/// The routes whose new URL is saved, and in use by the daemon, but not yet their credential.
#[derive(Debug, Default)]
pub(crate) struct Moved {
    routes: Vec<String>,
    /// Those of them whose login was held for a move, and is deleted.
    held: Vec<String>,
}

fn names(routes: &[String]) -> String {
    let routes: Vec<_> = routes.iter().map(|route| format!("'{route}'")).collect();
    routes.join(", ")
}

impl Moved {
    /// The error for a credential that could not be stored after all.
    pub(crate) fn not_stored(&self, why: impl Display) -> AddError {
        let mut left = match self.routes.as_slice() {
            [] => "The new key or login was not stored".to_owned(),
            [route] => format!("'{route}' has its new URL, but no key or login"),
            routes => format!("{} have their new URL, but no key or login", names(routes)),
        };
        if !self.held.is_empty() {
            let held = names(&self.held);
            left += &format!(". The login of {held} held for a move is deleted too");
        }
        AddError::NotStored(format!("{why}. {left}. Do this again"))
    }
}

/// Saves the config `after` in place of `before`. `routes` are those the caller stores a new
/// credential for next. The old one of each whose URL changes is deleted first, and put back if
/// the config is not saved. A running daemon has loaded the new URLs when this returns.
pub(crate) fn save_config<'a>(
    lock: &ConfigLock,
    store: &mut Store,
    owner_id: [u8; 16],
    paths: &StatePaths,
    (before, after): (&UserConfig, &UserConfig),
    routes: impl IntoIterator<Item = &'a str>,
) -> Result<Moved, AddError> {
    let url = |config: &UserConfig, route: &str| config.routes.get(route)?.url.clone();
    let mut moved = Moved::default();
    let mut moving = Vec::new();
    for route in routes {
        if url(before, route) != url(after, route) {
            moved.routes.push(route.to_owned());
            if let Some(account) = store.get_account(owner_id, route)? {
                moving.push((route.to_owned(), account.id));
            }
        }
    }
    // First, so a daemon that is stuck changes nothing.
    ask_daemon(paths, CtlRequest::Ping).map_err(AddError::DaemonStuck)?;
    // A refresh that ended between the two steps would lose the login the provider has rotated.
    let wait = WAIT.saturating_sub(lock.since.elapsed() + ANSWER);
    let locks = lock_all(&paths.lock_dir, &moving, wait)?;
    // On disk before anything is deleted, so a full disk changes nothing.
    let staged = after.stage(&paths.config_file)?;
    moved.held = delete_and(store, &moving, || UserConfig::commit(staged))?;
    drop(locks);
    reload_daemon(paths).map_err(|why| {
        moved.not_stored(format_args!(
            "the running daemon did not load the new config ({why}). Run: {APP_NAME} up --restart"
        ))
    })?;
    Ok(moved)
}

/// Has the daemon load the config, if one runs.
pub(crate) fn reload_daemon(paths: &StatePaths) -> Result<(), String> {
    ask_daemon(paths, CtlRequest::Reload)
}

/// Sends `request` to the daemon and waits a limited time for it to be done. With no daemon there
/// is nothing to do. On a thread of its own, as some callers can't await.
fn ask_daemon(paths: &StatePaths, request: CtlRequest) -> Result<(), String> {
    let paths = paths.clone();
    let asked = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async {
            tokio::time::timeout(ANSWER, ask(&paths, &request))
                .await
                .unwrap_or_else(|_| Err(format!("no answer in {} seconds", ANSWER.as_secs())))
        })
    });
    asked
        .join()
        .unwrap_or_else(|_| Err("could not ask it".to_owned()))
}

async fn ask(paths: &StatePaths, request: &CtlRequest) -> Result<(), String> {
    let sock = &paths.ctl_sock;
    loop {
        match send_ctl(sock, request).await {
            // The routes were loaded. This is about the approval inbox alone.
            Ok(CtlResponse::Error { code, .. }) if code == inbox::ERROR_CODE => return Ok(()),
            Ok(CtlResponse::Error { message, .. }) => return Err(message),
            Ok(_) => return Ok(()),
            Err(IpcError::DaemonUnavailable) => {}
            Err(e) => return Err(e.to_string()),
        }
        let none = match UnixStream::connect(sock).await {
            // It has just started, or has too many callers waiting.
            Ok(_) => false,
            Err(e) => match e.kind() {
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => true,
                // Too long a path for a socket. One there was made by a shorter name for its folder.
                ErrorKind::InvalidInput if matches!(sock.try_exists(), Ok(false)) => true,
                _ => return Err(e.to_string()),
            },
        };
        // One that is starting may have read the config already, and one that is stopping still
        // ends its calls. Either holds the lock, so it is waited for.
        if none && running_daemon_pid(&paths.root).is_none() {
            return Ok(());
        }
        tokio::time::sleep(LOCK_RETRY).await;
    }
}

/// Deletes what is stored or held for each account, then runs `save`. Puts it back if that fails.
/// Returns the routes whose login was held.
fn delete_and(
    store: &mut Store,
    accounts: &[Account],
    save: impl FnOnce() -> Result<(), ConfigError>,
) -> Result<Vec<String>, AddError> {
    let named = |id: [u8; 16]| {
        let named = accounts.iter().filter(move |(_, account)| *account == id);
        named.map(|(route, _)| route.clone())
    };
    let ids: Vec<_> = accounts.iter().map(|(_, id)| *id).collect();
    let old = store.set_aside(&ids)?;
    let Err(saving) = save() else {
        let held = old.iter().filter(|old| old.was_held());
        return Ok(held.flat_map(|old| named(old.account_id)).collect());
    };
    let mut lost: Option<(Vec<String>, StoreError)> = None;
    for old in old {
        if let Err(why) = store.put_back(&old, now_unix_ms()) {
            let named = named(old.account_id);
            lost.get_or_insert((Vec::new(), why)).0.extend(named);
        }
    }
    Err(match lost {
        Some((routes, why)) => AddError::NotPutBack {
            saving: Box::new(saving),
            routes: names(&routes),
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
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zeroize::Zeroizing;

    use super::*;
    use crate::add::{AddApiKeySpec, add_api_key_route};
    use crate::custody::crypto::MasterKey;
    use crate::daemon::acquire_daemon_lock;
    use crate::local_clone::{ClonedSecretEntry, LocalCloneBundle, apply_local_bundle};
    use crate::store::UpsertAccount;
    use crate::store::custody_moves::Destination;

    /// A daemon at `paths` that answers each request with `answer`, or never, for `None`.
    pub(crate) fn daemon(
        paths: &StatePaths,
        answer: impl Fn(&CtlRequest) -> Option<CtlResponse> + Send + 'static,
    ) {
        let listener = UnixListener::bind(&paths.ctl_sock).unwrap();
        std::thread::spawn(move || {
            let mut unanswered = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                reader.read_line(&mut line).unwrap();
                match answer(&serde_json::from_str(&line).unwrap()) {
                    Some(reply) => {
                        let reply = serde_json::to_string(&reply).unwrap();
                        writeln!(stream, "{reply}").unwrap();
                    }
                    None => unanswered.push(stream),
                }
            }
        });
    }

    pub(crate) fn done() -> Option<CtlResponse> {
        let message = String::new();
        Some(CtlResponse::Ok { message })
    }

    pub(crate) fn failed(code: &str) -> Option<CtlResponse> {
        let (code, message) = (code.to_owned(), "no such luck".to_owned());
        Some(CtlResponse::Error { code, message })
    }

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
        key: MasterKey,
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
                key: MasterKey::generate().unwrap(),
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
                let sealed = home.key.seal(&id, route.as_bytes()).unwrap();
                let stored = home.store.put_or_cas_secret(id, None, &sealed, 1);
                stored.unwrap().stored().unwrap();
                home.accounts.push((route.to_owned(), id));
            }
            home
        }

        fn save(&mut self, after: &UserConfig, routes: &[&str]) -> Result<Moved, AddError> {
            let before = UserConfig::load(&self.paths.config_file).unwrap();
            let (store, owner) = (&mut self.store, self.owner);
            let routes = routes.iter().copied();
            let lock = ConfigLock::take(&self.paths).unwrap();
            save_config(&lock, store, owner, &self.paths, (&before, after), routes)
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
        let (lock, store) = (ConfigLock::take(&nowhere).unwrap(), &mut home.store);
        let saved = save_config(&lock, store, home.owner, &nowhere, configs, ["moves"]);
        assert!(matches!(saved, Err(AddError::Config(_))), "{saved:?}");
        assert!(home.has("moves"));
    }

    #[test]
    fn a_credential_is_put_back_or_named_as_lost() {
        let urls = [("a", "https://a.example"), ("b", "https://b.example")];
        let mut home = Home::new(&config(&urls), &["held"]);
        let there = Destination {
            id: "there".to_owned(),
            hub_alias: None,
        };
        let id = home.accounts[2].1;
        let held = home.store.fence(&[id], &there, 2).unwrap().remove(0);
        let still_held = |home: &Home| {
            let now = home.store.fence_of(id).unwrap();
            now.is_some_and(|now| now.transfer_id == held.transfer_id)
        };
        let failed = || Err(ConfigError::Io(std::io::Error::other("no rename")));
        let accounts = home.accounts.clone();
        let saved = delete_and(&mut home.store, &accounts, failed);
        assert!(matches!(saved, Err(AddError::Config(_))), "{saved:?}");
        assert!(home.has("a") && home.has("b") && !home.has("held"));
        assert!(still_held(&home));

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
        assert!(!home.has("a") && !home.has("b") && still_held(&home));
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
            let all = scope.spawn(|| lock_all(dir, &home.accounts, WAIT));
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

    type Change = Box<dyn Fn() -> Result<(), String> + Send + Sync>;

    /// `latch add` of a key for `moves` at another URL, and `latch restore` of a login for it.
    fn stores(home: &Home) -> [(&'static str, Change); 2] {
        let (paths, key) = (home.paths.clone(), home.key.clone());
        let add = move || {
            let spec = AddApiKeySpec {
                route_key: "moves".to_owned(),
                url: Some("https://add.example".to_owned()),
                preset: None,
                header_name: None,
                header_prefix: None,
            };
            let secret = Zeroizing::new("sk-new".to_owned());
            add_api_key_route(&paths, &key, &spec, secret).map_err(|e| e.to_string())
        };
        let (paths, key) = (home.paths.clone(), home.key.clone());
        let restore = move || {
            let config = config(&[("moves", "https://restore.example")]);
            let login = ClonedSecretEntry {
                route_key: "moves".to_owned(),
                kind: "oauth2".to_owned(),
                destination_origin: "https://restore.example".to_owned(),
                issuer: None,
                token_origin: None,
                config_json: "{}".to_owned(),
                secret_value: "a login".to_owned(),
            };
            let bundle = LocalCloneBundle {
                version: 1,
                created_at_ms: 1,
                config_toml: toml::to_string(&config).unwrap(),
                presets: std::collections::BTreeMap::new(),
                static_secrets: Vec::new(),
                oauth_routes: Vec::new(),
                oauth_secrets: vec![login],
                transfers: std::collections::HashMap::new(),
            };
            apply_local_bundle(&paths, &key, &bundle, false).map(|_| ())
        };
        [("add", Box::new(add)), ("restore", Box::new(restore))]
    }

    fn url_at(paths: &StatePaths) -> String {
        let config = UserConfig::load(&paths.config_file).unwrap();
        config.routes["moves"].url.clone().unwrap()
    }

    /// Until it has loaded the new URL, the daemon sends whatever is stored to the old one.
    #[test]
    fn the_daemon_has_the_new_url_before_the_new_credential_is_stored() {
        let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
        let (loaded, loads) = std::sync::mpsc::channel();
        let (paths, id) = (home.paths.clone(), home.accounts[0].1);
        daemon(&home.paths, move |request| {
            if matches!(request, CtlRequest::Reload) {
                let store = Store::open(&paths.db_file).unwrap();
                let stored = store.get_secret(id).unwrap().is_some();
                loaded.send((url_at(&paths), stored)).unwrap();
            }
            done()
        });
        for (name, store) in stores(&home) {
            store().unwrap();
            let url = format!("https://{name}.example");
            let loads: Vec<_> = loads.try_iter().collect();
            assert_eq!(loads, [(url, false)], "{name}");
            assert!(home.has("moves"), "{name}");
        }
    }

    #[test]
    fn nothing_is_stored_for_a_daemon_that_keeps_the_old_url() {
        let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
        daemon(&home.paths, |request| match request {
            CtlRequest::Reload => failed("reload_failed"),
            _ => done(),
        });
        for (name, store) in stores(&home) {
            let said = store().unwrap_err();
            for part in ["no such luck", "'moves' has its new URL", "up --restart"] {
                assert!(said.contains(part), "{name}: no {part} in: {said}");
            }
            assert!(!home.has("moves"), "{name}");
        }
    }

    /// One that is stopped or stuck. No command may wait for it without end.
    #[test]
    fn a_daemon_that_never_answers_is_not_waited_for() {
        let silent_to = |reload_only: bool| {
            let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
            daemon(&home.paths, move |request| {
                let answers = reload_only && matches!(request, CtlRequest::Ping);
                answers.then(done).flatten()
            });
            home
        };
        std::thread::scope(|scope| {
            for reload_only in [false, true] {
                for which in [0, 1] {
                    scope.spawn(move || {
                        let home = silent_to(reload_only);
                        let (name, store) = &stores(&home)[which];
                        let start = Instant::now();
                        let said = store().unwrap_err();
                        assert!(start.elapsed() < ANSWER * 2, "{name}");
                        assert!(said.contains("no answer in 6 seconds"), "{name}: {said}");
                        // One that did not answer at first leaves all as it was.
                        let unchanged = url_at(&home.paths) == "https://a.example";
                        assert_eq!(unchanged, !reload_only, "{name}: {said}");
                        assert_eq!(said.contains("nothing was changed"), unchanged, "{said}");
                        assert_eq!(home.has("moves"), unchanged, "{name}: {said}");
                    });
                }
            }
        });
    }

    /// One that is stopping still ends its calls, and one that is starting may have read the old URL
    /// already. Neither has a socket, or only one that is left behind.
    #[test]
    fn a_daemon_that_has_no_socket_now_may_hold_the_old_url() {
        std::thread::scope(|scope| {
            for (left_behind, which) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
                scope.spawn(move || {
                    let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
                    let _lock = acquire_daemon_lock(&home.paths.root).unwrap();
                    if left_behind {
                        drop(UnixListener::bind(&home.paths.ctl_sock).unwrap());
                    }
                    let (name, store) = &stores(&home)[which];
                    let start = Instant::now();
                    let said = store().unwrap_err();
                    assert!(start.elapsed() < ANSWER * 2, "{name}");
                    assert!(said.contains("nothing was changed"), "{name}: {said}");
                    assert_eq!(url_at(&home.paths), "https://a.example", "{name}");
                    assert!(home.has("moves"), "{name}");
                });
            }
        });
    }

    #[test]
    fn a_daemon_that_starts_or_stops_meanwhile_is_waited_for() {
        for starts in [true, false] {
            for which in [0, 1] {
                let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
                let mut lock = Some(acquire_daemon_lock(&home.paths.root).unwrap());
                let (name, store) = &stores(&home)[which];
                let reloaded = Arc::new(AtomicBool::new(false));
                std::thread::scope(|scope| {
                    let storing = scope.spawn(store);
                    std::thread::sleep(Duration::from_millis(300));
                    if starts {
                        let reloaded = Arc::clone(&reloaded);
                        daemon(&home.paths, move |request| {
                            let is = matches!(request, CtlRequest::Reload);
                            reloaded.fetch_or(is, Ordering::Relaxed);
                            done()
                        });
                    } else {
                        lock.take();
                    }
                    storing.join().unwrap().unwrap();
                });
                assert_eq!(reloaded.load(Ordering::Relaxed), starts, "{name}");
                assert!(home.has("moves"), "{name}");
            }
        }
    }

    /// No daemon, one that crashed and left its socket, and one whose approval inbox alone failed.
    #[test]
    fn a_daemon_that_holds_no_old_url_stops_nothing() {
        for case in ["none", "crashed", "inbox"] {
            let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
            match case {
                "crashed" => drop(UnixListener::bind(&home.paths.ctl_sock).unwrap()),
                "inbox" => daemon(&home.paths, |request| match request {
                    CtlRequest::Reload => failed(inbox::ERROR_CODE),
                    _ => done(),
                }),
                _ => {}
            }
            for (name, store) in stores(&home) {
                store().unwrap();
                assert!(home.has("moves"), "{case}: {name}");
            }
        }
    }

    /// A home whose path is too long for a socket has no daemon, unless one was started by a
    /// shorter name for that home.
    #[test]
    fn a_home_too_deep_for_a_socket_has_no_daemon() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let deep = dir.path().join("d".repeat(120));
        let paths = StatePaths::from_root(deep.clone(), None);
        paths.ensure_dirs().unwrap();
        ask_daemon(&paths, CtlRequest::Ping).unwrap();
        let short = dir.path().join("s");
        std::os::unix::fs::symlink(&deep, &short).unwrap();
        daemon(&StatePaths::from_root(short, None), |_| done());
        ask_daemon(&paths, CtlRequest::Ping).unwrap_err();
    }

    /// A disk that fills up after the config is saved.
    #[test]
    fn a_credential_that_cannot_be_stored_names_its_route() {
        let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
        home.forbid("INSERT");
        for (name, store) in stores(&home) {
            let said = store().unwrap_err();
            for part in ["disk is full", "'moves' has its new URL", "Do this again"] {
                assert!(said.contains(part), "{name}: no {part} in: {said}");
            }
            assert!(!home.has("moves"), "{name}");
        }
    }

    #[test]
    fn a_busy_config_is_said_plainly() {
        let said = "another latch command is changing the config; try again";
        assert_eq!(AddError::from(LockError::Busy).to_string(), said);
        let import = crate::import::ImportError::from(LockError::Busy);
        assert_eq!(import.to_string(), said);
    }

    /// Every command that changes the config loads it once the one before has saved it.
    #[test]
    fn a_command_waits_for_one_that_changes_the_config() {
        let home = Home::new(&config(&[("moves", "https://a.example")]), &[]);
        let servers = home.paths.root.join("mcporter.json");
        std::fs::write(
            &servers,
            r#"{"mcpServers": {"moves": {"command": "true"}}}"#,
        )
        .unwrap();
        let paths = home.paths.clone();
        let import = move || {
            let done = crate::import::import_mcporter(&paths, &servers);
            done.map(|_| ()).map_err(|e| e.to_string())
        };
        let [add, restore] = stores(&home);
        for (n, (name, change)) in [add, restore, ("import", Box::new(import))]
            .into_iter()
            .enumerate()
        {
            let lock = ConfigLock::take(&home.paths).unwrap();
            std::thread::scope(|scope| {
                let changing = scope.spawn(change);
                std::thread::sleep(Duration::from_millis(300));
                assert!(!changing.is_finished(), "{name} did not wait");
                let mut now = UserConfig::load(&home.paths.config_file).unwrap();
                let other = now.routes["moves"].clone();
                now.routes.insert(format!("other{n}"), other);
                now.save(&home.paths.config_file).unwrap();
                drop(lock);
                changing.join().unwrap().unwrap();
            });
            let now = UserConfig::load(&home.paths.config_file).unwrap();
            assert!(
                now.routes.contains_key(&format!("other{n}")),
                "{name} undid it"
            );
        }
    }
}
