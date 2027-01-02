//! Home: the one machine that holds the logins agents on other machines use (`latch home`).
//!
//! Another machine reaches it over SSH and keeps no login or key (`crate::home`).
//!
//! `home.json` in the state directory says where home is, if not here. `home-shared` says that
//! other machines have used the logins here, so that every approval needs an enrolled key.
//! `home-routes.json` has the names of home's routes, as it last said them.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use latch_kernel::brand::APP_NAME;
use serde::{Deserialize, Serialize};

use super::home_move::{Phase, Record, What, name_of};
use super::{Store, StoreError, presence};

const FILE: &str = "home.json";
const NAMES: &str = "home-routes.json";
const SHARED: &str = "home-shared";
/// The directory of the sockets that lead to home, apart from the daemon's lock, which says
/// nothing about home.
pub(crate) const LINKS: &str = "home";

/// The code of an error about home itself: nothing ran, here or there.
pub(crate) const CODE: &str = "home";

/// Where home is, if not here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "home", rename_all = "kebab-case")]
pub(crate) enum Home {
    /// Its agents use the logins on another machine.
    At {
        /// The SSH destination, as a person typed it.
        ssh: String,
        /// That machine's [`Store::machine_id`].
        machine_id: String,
    },
    /// Its logins moved to a machine it has no SSH destination for.
    Moved { to: String, machine_id: String },
}

impl Home {
    /// Its SSH destination, or its name if it has none here.
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::At { ssh: name, .. } | Self::Moved { to: name, .. } => name,
        }
    }

    pub(crate) fn machine_id(&self) -> &str {
        match self {
            Self::At { machine_id, .. } | Self::Moved { machine_id, .. } => machine_id,
        }
    }
}

/// Where the home of `root` is. A file that can't be read is an error: it may say that home is elsewhere.
pub(crate) fn load(root: &Path) -> Result<Option<Home>, String> {
    let path = root.join(FILE);
    let unreadable = |e: &dyn std::fmt::Display| format!("cannot read {}: {e}", path.display());
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| unreadable(&e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unreadable(&e)),
    }
}

/// The names of home's routes, and the machine that said them.
#[derive(Serialize, Deserialize)]
struct Names {
    machine_id: String,
    routes: BTreeSet<String>,
}

/// The names of home's routes, as it last said them. None if it has not, or if they can't be read.
pub(crate) fn names(root: &Path) -> Option<BTreeSet<String>> {
    let home = load(root).ok()??;
    let names: Names = serde_json::from_slice(&std::fs::read(root.join(NAMES)).ok()?).ok()?;
    (names.machine_id == home.machine_id()).then_some(names.routes)
}

/// What to tell a person about a route here that is not used, as home has one of its name.
pub(crate) fn taken(route: &str) -> String {
    format!(
        "home has a route '{route}' too, so the one on this machine is not used. To use both, rename one"
    )
}

/// Why agents must not be answered from this machine, if its home is elsewhere.
pub(crate) fn elsewhere(root: &Path) -> Option<String> {
    let why = where_else(root)?;
    Some(match load(root) {
        Ok(Some(Home::Moved { .. })) => {
            format!("{why}. To use them from this machine: {APP_NAME} home <user@host>")
        }
        _ => why,
    })
}

/// Where the logins are, if not here.
pub(crate) fn where_else(root: &Path) -> Option<String> {
    match load(root) {
        Ok(None) => None,
        Ok(Some(Home::At { ssh, .. })) => Some(format!("the logins are on {ssh}, not here")),
        Ok(Some(Home::Moved { to, .. })) => Some(format!("the logins moved from here to {to}")),
        Err(why) => Some(why),
    }
}

/// This machine's name, for a person to read.
pub(crate) fn this_machine() -> String {
    let name = rustix::system::uname();
    let name = name.nodename().to_string_lossy();
    let name = crate::action_card::escape_controls(&name);
    if name.is_empty() {
        "another machine".to_owned()
    } else {
        name
    }
}

/// Held while what this machine is changes, so that a connection from another machine and a
/// command here can't undo each other's change.
pub(crate) struct Changing {
    root: PathBuf,
    _file: std::fs::File,
}

impl Changing {
    pub(crate) fn take(root: &Path) -> Result<Self, String> {
        let lock = || {
            let file = std::fs::File::create(root.join("locks").join("home.lock"))?;
            file.lock()?;
            Ok(file)
        };
        let file = lock().map_err(|e: std::io::Error| format!("cannot lock home: {e}"))?;
        Ok(Self {
            root: root.to_owned(),
            _file: file,
        })
    }

    pub(crate) fn save(&self, home: Option<&Home>) -> Result<(), String> {
        let path = self.root.join(FILE);
        let Some(home) = home else {
            return remove(&path);
        };
        let bytes = serde_json::to_vec_pretty(home).map_err(|e| e.to_string())?;
        write(&path, &bytes)
    }

    pub(crate) fn save_names(
        &self,
        machine_id: &str,
        routes: &BTreeSet<String>,
    ) -> Result<(), String> {
        let names = Names {
            machine_id: machine_id.to_owned(),
            routes: routes.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&names).map_err(|e| e.to_string())?;
        write(&self.root.join(NAMES), &bytes)
    }

    /// Another machine is about to use the logins here. Fails if they are elsewhere.
    pub(crate) fn share(&self) -> Result<(), String> {
        if let Some(why) = elsewhere(&self.root) {
            return Err(why);
        }
        if shared(&self.root) {
            return Ok(());
        }
        let path = self.root.join(SHARED);
        write(&path, b"")
    }

    /// This machine is home, to its own agents alone.
    pub(crate) fn withdraw(&self) -> Result<(), String> {
        remove(&self.root.join(FILE))?;
        remove(&self.root.join(SHARED))
    }
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let next = path.with_extension("next");
    let write = || {
        remove(&next).map_err(std::io::Error::other)?;
        let mut options = std::fs::OpenOptions::new();
        let mut file = options
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&next)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&next, path)?;
        std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
    };
    write().map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn remove(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// `latch home off`: this machine is home, to its own agents alone, and takes part in no move.
/// Says so.
pub(crate) fn off(changing: &Changing, db: &Path, now_ms: i64) -> Result<String, String> {
    let root = &changing.root;
    let (was, was_shared) = (load(root), shared(root));
    let mut store = Store::open(db).map_err(|e| e.to_string())?;
    let ended = end_move(&mut store, now_ms).map_err(|e| e.to_string())?;
    changing.withdraw()?;
    let mut said = "home is this machine".to_owned();
    if was_shared && !matches!(was, Ok(Some(_))) {
        said.push_str(", for its own agents. A machine that connects again is still let in: to stop it, remove its key from ~/.ssh/authorized_keys");
    }
    if let Some((record, keys)) = ended {
        let other = if store.machine_id().is_ok_and(|me| me == record.from.id) {
            record.to
        } else {
            record.from
        };
        said.push_str(&format!(
            "\nthe move of home with {} is ended here, as it was. Run this there too: {APP_NAME} home off. Logins that are held stay so until `{APP_NAME} custody` settles them",
            crate::action_card::escape_controls(&other.name)
        ));
        if !keys.is_empty() {
            said.push_str(&format!(
                "\nthese API keys are here, and may be on both machines: {}. A key works from both until it is replaced at its provider",
                keys.join(", ")
            ));
        }
    }
    Ok(said)
}

/// The move that was under way, and the routes whose API keys are here and may be there too.
fn end_move(store: &mut Store, now_ms: i64) -> Result<Option<(Record, Vec<String>)>, StoreError> {
    let (me, owner) = (store.machine_id()?, store.ensure_local_owner(now_ms)?);
    let receiving = store.receive()?;
    let Some(mut record) = receiving.home_move()?.filter(Record::under_way) else {
        return Ok(None);
    };
    let mut keys = Vec::new();
    for (route, item) in &record.routes {
        // A key that came is the one that arrived. One that leaves is copied once it is offered.
        let copied = if record.to.id == me {
            item.arrived.as_ref()
        } else {
            item.had.as_ref().filter(|_| record.phase != Phase::Begun)
        };
        let now = receiving
            .credential(owner, route)?
            .and_then(|now| now.sealed);
        let now = now.map(|sealed| name_of(&sealed));
        if item.what == What::Key && now.is_some() && now.as_ref() == copied {
            keys.push(route.clone());
        }
    }
    record.phase = Phase::Ended;
    receiving.put_home_move(&record)?;
    receiving.commit()?;
    Ok(Some((record, keys)))
}

/// Whether `sock` leads to another machine, whose files are not here.
pub(crate) fn leads_away(sock: &Path) -> bool {
    sock.parent().and_then(Path::file_name) == Some(LINKS.as_ref())
}

/// Whether other machines have used the logins here.
pub(crate) fn shared(root: &Path) -> bool {
    root.join(SHARED).try_exists().unwrap_or(true)
}

/// Why a router here runs nothing: one started before its home moved may still be asked.
pub(crate) fn refuse(root: &Path) -> Option<String> {
    elsewhere(root).map(|why| format!("{why}. Restart this agent to use them"))
}

/// How a person enrolls a key that approves, on a machine of any kind.
pub(crate) fn how_to_enroll() -> String {
    format!("`{APP_NAME} up --setup` (a phone), or on a Mac `{APP_NAME} gate --enroll` (Touch ID)")
}

/// Fails if other machines use the logins of `db` and no key that approves is enrolled. Which
/// machine a call came from is not asked: a process can hide that, so every approval here needs
/// a signature that no agent can make.
pub(crate) fn ensure_enrolled(db: Option<&Path>) -> Result<(), StoreError> {
    let Some(db) = db else { return Ok(()) };
    let Some(root) = db.parent() else {
        return Ok(());
    };
    if (shared(root) || load(root).is_err()) && presence::load(db)?.is_none() {
        return Err(StoreError::NotEnrolled(how_to_enroll()));
    }
    Ok(())
}

#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
