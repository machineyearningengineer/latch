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
use serde::{Deserialize, Serialize, Serializer};
use tokio::net::UnixStream;
use url::Url;

use crate::action_card::escape_controls;
use crate::config::{ConfigError, StatePaths, UserConfig};
use crate::custody::CustodyError;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::{LOCK_RETRY, lock_file};
use crate::daemon::inbox;
use crate::daemon::ipc::{CtlRequest, CtlResponse, IpcError, send_ctl};
use crate::daemon_lock::running_daemon_pid;
use crate::store::{Store, StoreError};
use crate::tool_rules::marked_mcp;
use crate::upstream::base_url;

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

/// Why a route and its credential were not saved.
#[derive(Debug, thiserror::Error)]
pub enum AddError {
    #[error("invalid route name '{0}': {1}")]
    InvalidRoute(String, String),
    #[error("empty secret provided")]
    EmptySecret,
    #[error("missing --url or --preset for route '{0}'")]
    MissingEndpoint(String),
    #[error("unknown preset '{0}'")]
    UnknownPreset(String),
    /// Without the URL, which can have a secret in it.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("no matching environment variable for route '{0}' in {1}")]
    MissingEnvVar(String, String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Locked(#[from] LockError),
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error(
        "config error: {saving}. The credential of {routes} is lost too: it was deleted first, and could not be put back ({why}). Enter its key again, or log in again"
    )]
    NotPutBack {
        saving: Box<ConfigError>,
        routes: String,
        why: Box<StoreError>,
    },
    /// The daemon runs and does not answer. Nothing was changed.
    #[error(
        "the running daemon does not answer ({0}), so nothing was changed. It may be starting or stopping: try again shortly. If it still does not answer, run: {app} up --restart",
        app = latch_kernel::brand::APP_NAME
    )]
    DaemonStuck(String),
    /// The config was saved, and then the credential could not be stored.
    #[error("{0}")]
    NotStored(String),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("custody error: {0}")]
    Custody(#[from] CustodyError),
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

/// Marks a route that someone signed in to as an MCP server, unless its config or its URL says
/// so already: a login is found and made as MCP servers have it.
pub(crate) fn note_mcp(paths: &StatePaths, route: &str) -> Result<(), ConfigError> {
    let _lock = ConfigLock::take(paths).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut cfg = UserConfig::load(&paths.config_file)?;
    let Some(route) = cfg.routes.get_mut(route) else {
        return Ok(());
    };
    let url = route.url.as_deref().unwrap_or_default();
    let mcp = marked_mcp(route.mcp, &route.kind, url);
    if mcp == route.mcp {
        return Ok(());
    }
    route.mcp = mcp;
    cfg.save(&paths.config_file)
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

/// Another URL that came for a route, without a key or login for it.
/// JSON has both URLs without what may be a secret in them, and empty if they can't be read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewUrl {
    pub route: String,
    /// The URL the saved key or login is for.
    #[serde(serialize_with = "as_shown")]
    pub kept: String,
    #[serde(serialize_with = "as_shown")]
    pub offered: String,
    /// The config that came with it.
    #[serde(skip)]
    incoming: UserConfig,
    /// Whether a yes adds it to the default routes too, as an import does.
    #[serde(skip)]
    pub(crate) by_default: bool,
}

impl NewUrl {
    /// Takes the route as it came. Its saved key or login goes to the new URL from then on, so only
    /// a person may say so. A running daemon has the old one until it reloads.
    pub(crate) fn take(&self, paths: &StatePaths) -> Result<(), String> {
        let _lock = ConfigLock::take(paths).map_err(|e| e.to_string())?;
        // Its error can quote the file, and so a secret in it.
        let mut config = UserConfig::load(&paths.config_file)
            .map_err(|_| "the config here can't be read".to_owned())?;
        let now = config.routes.get(&self.route).and_then(|r| r.url.as_ref());
        if now.is_some_and(|url| *url != self.kept) {
            return Err(format!("route '{}' was changed meanwhile", self.route));
        }
        copy_route(&mut config, &self.incoming, &self.route);
        // An empty list means all routes.
        let defaults = &mut config.defaults.routes;
        if self.by_default && !defaults.is_empty() && !defaults.contains(&self.route) {
            defaults.push(self.route.clone());
        }
        config.save(&paths.config_file).map_err(|e| e.to_string())
    }
}

/// Whether both are the same URL. How the host is written, a default port and a missing path make no
/// difference. One that can't be read is the same as itself only.
pub(crate) fn same_url(a: &str, b: &str) -> bool {
    a == b || matches!((Url::parse(a), Url::parse(b)), (Ok(a), Ok(b)) if a == b)
}

/// Makes `route` in `to` what it is in `from`, with its OIDC exchange, if any.
pub(crate) fn copy_route(to: &mut UserConfig, from: &UserConfig, route: &str) {
    match from.routes.get(route) {
        Some(config) => to.routes.insert(route.to_owned(), config.clone()),
        None => to.routes.remove(route),
    };
    match from.oidc_exchange.get(route) {
        Some(oidc) => to.oidc_exchange.insert(route.to_owned(), oidc.clone()),
        None => to.oidc_exchange.remove(route),
    };
}

/// Leaves each of `routes` in `after` as it is in `before`, if it came in `incoming` with another URL
/// and a key or login is saved for it here.
pub(crate) fn keep_urls<'a>(
    store: &Store,
    owner_id: [u8; 16],
    (before, after): (&UserConfig, &mut UserConfig),
    incoming: &UserConfig,
    routes: impl IntoIterator<Item = &'a String>,
) -> Result<Vec<NewUrl>, StoreError> {
    let mut url_kept = Vec::new();
    for route in routes {
        let offered = after.routes.get(route).and_then(|r| r.url.clone());
        let Some(offered) = offered else { continue };
        let Some(account) = store.get_account(owner_id, route)? else {
            continue;
        };
        // Whatever kind the route comes as: a later change of the kind asks nothing. One held for a
        // move that is not confirmed may be used here again.
        let saved =
            store.get_secret(account.id)?.is_some() || store.fence_of(account.id)?.is_some();
        // Where the config here has no URL for it, the store still has the origin it was for.
        let own = before.routes.get(route).and_then(|own| own.url.clone());
        if !saved || own.as_ref().is_some_and(|own| same_url(own, &offered)) {
            continue;
        }
        copy_route(after, before, route);
        url_kept.push(NewUrl {
            route: route.clone(),
            kept: own.unwrap_or(account.destination_origin),
            offered,
            incoming: incoming.clone(),
            by_default: false,
        });
    }
    Ok(url_kept)
}

/// `url` as it is used, so that its host can't look like another one, and without what may be a
/// secret in it. None if it can't be read.
pub(crate) fn shown(url: &str) -> Option<String> {
    const HIDDEN: &str = "***";
    let mut url = base_url(url)?;
    if !url.username().is_empty() || url.password().is_some() {
        url.set_username(HIDDEN).ok()?;
        url.set_password(None).ok()?;
    }
    if let Some(query) = url.query() {
        let parts = query.split('&').map(|part| match part.split_once('=') {
            // With nothing but `=` after it, the name may be a secret in base64.
            Some((name, value)) if !only_equals(value) => format!("{name}={HIDDEN}"),
            _ => HIDDEN.to_owned(),
        });
        let parts = parts.collect::<Vec<_>>().join("&");
        url.set_query(Some(&parts));
    }
    if url.fragment().is_some() {
        url.set_fragment(Some(HIDDEN));
    }
    Some(escape_controls(url.as_str()))
}

/// Whether `value` is no more than `=` signs, escaped or not.
fn only_equals(value: &str) -> bool {
    let value = value.replace("%3D", "=").replace("%3d", "=");
    value.chars().all(|c| c == '=')
}

fn as_shown<S: Serializer>(url: &str, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(&shown(url).unwrap_or_default())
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
