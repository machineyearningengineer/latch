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
#[path = "new_url_tests.rs"]
pub(crate) mod tests;
