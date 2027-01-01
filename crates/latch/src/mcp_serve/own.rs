//! This machine's own routes, beside those of a home elsewhere ([`crate::config::Own`]). Each
//! request goes to one of the two by its route, and runs there under the rules of that machine.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use latch_kernel::RouteScope;

use super::Serve;
use super::backend::{SessionLink, Side};
use super::discovery::{Found, fetch_all_visible_tools};
use crate::config::{Own, StatePaths, UserConfig};
use crate::crypto::load_or_create_master_key;
use crate::daemon::{ipc::is_daemon_alive, remote::learn};
use crate::pipe::mcp::McpRouter;
use crate::store::home;

/// This machine, while home is another one.
pub(super) struct Here {
    paths: StatePaths,
    /// This process's, if no daemon runs here.
    router: Option<Arc<McpRouter>>,
    link: SessionLink,
    now: Mutex<Now>,
}

struct Now {
    own: Own,
    /// Why home could not be asked when it last was.
    down: Option<String>,
}

impl Here {
    pub(super) async fn open(
        (paths, own): (StatePaths, Own),
        routes: Option<&Vec<String>>,
        scope: &RouteScope,
        agent: Option<String>,
    ) -> Result<Self, String> {
        let (router, link) = if is_daemon_alive(&paths.data_sock).await {
            (None, SessionLink::later(&paths, routes, agent, true)?)
        } else {
            let key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
                .map_err(|e| e.to_string())?;
            let router = McpRouter::new(paths.clone(), key).map_err(|e| e.to_string())?;
            let link = SessionLink::open(&paths, Some(&router), routes, scope, agent).await?;
            (Some(router), link.for_own())
        };
        let now = Mutex::new(Now { own, down: None });
        Ok(Self {
            paths,
            router,
            link,
            now,
        })
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn side(&self) -> Side<'_> {
        Side {
            paths: &self.paths,
            router: self.router.as_ref(),
            link: &self.link,
        }
    }

    /// Reads again which routes are this machine's own, after home was asked for its names.
    fn renew(&self, down: Option<String>) -> BTreeSet<String> {
        let own = UserConfig::load(&self.paths.config_file)
            .ok()
            .and_then(|c| c.own(&self.paths.root, &self.paths.db_file).ok());
        let mut now = self.now();
        now.down = down;
        if let Some(own) = own {
            for route in own.taken.difference(&now.own.taken) {
                eprintln!("latch: {}", home::taken(route));
            }
            now.own = own;
        }
        now.own.routes.clone()
    }
}

/// Where a script runs.
pub(super) struct Script<'a> {
    pub(super) side: Side<'a>,
    /// The routes it may use there.
    pub(super) allowed: Option<Vec<String>>,
    /// What its searches leave out.
    pub(super) note: Option<String>,
}

impl Serve {
    pub(super) fn home(&self) -> Side<'_> {
        Side {
            paths: &self.paths,
            router: self.local_router.as_ref(),
            link: &self.link,
        }
    }

    /// This machine's own first, if it has any beside home's.
    pub(super) fn sides(&self) -> Vec<Side<'_>> {
        let here = self.here.iter().map(Here::side);
        here.chain([self.home()]).collect()
    }

    /// Where `route` is used.
    pub(super) fn side(&self, route: &str) -> Side<'_> {
        match &self.here {
            Some(here) if here.now().own.routes.contains(route) => here.side(),
            _ => self.home(),
        }
    }

    /// Why home's routes are missing, if they are.
    pub(super) fn down(&self) -> Option<String> {
        self.here.as_ref()?.now().down.clone()
    }

    /// Where `script` runs. Its calls and searches can't leave that machine.
    pub(super) fn script(&self, script: &str) -> Result<Script<'_>, String> {
        let mut at_home = Script {
            side: self.home(),
            allowed: self.effective_servers.clone(),
            note: None,
        };
        let Some(here) = &self.here else {
            return Ok(at_home);
        };
        let own = here.now().own.routes.clone();
        let names = home::names(&self.paths.root).unwrap_or_default();
        let words = script.split(|c: char| !(c.is_ascii_alphanumeric() || "_-".contains(c)));
        let named: BTreeSet<_> = words
            .filter_map(|w| Some(w.split_once("__")?.0.to_owned()))
            .collect();
        // Whoever searches in a script has to hear what was not searched.
        let note = |text: String| script.contains("search").then_some(text);
        let allowed = self.allowed(&own);
        let Some(ours) = named.intersection(&own).next() else {
            if let Some(one) = allowed.first() {
                let all = allowed.iter().map(String::as_str).collect::<Vec<_>>();
                at_home.note = note(format!(
                    "This script ran at home, and latch.search covered home only. Not searched: {}, on this machine. A script that names one of their tools, such as {one}__<tool>, runs here and searches here.",
                    all.join(", ")
                ));
            }
            return Ok(at_home);
        };
        if let Some(theirs) = named.intersection(&names).next() {
            return Err(format!(
                "A script runs on one machine, and this one uses two: {ours} is on this machine and {theirs} at home. Nothing ran. Use a script for each, or call the tools one by one."
            ));
        }
        Ok(Script {
            side: here.side(),
            allowed: Some(allowed.into_iter().collect()),
            note: note(format!(
                "This script ran on this machine, as it names a tool of {ours}, and latch.search covered this machine only. A script that names no tool of this machine runs at home and searches there."
            )),
        })
    }

    fn allowed(&self, own: &BTreeSet<String>) -> BTreeSet<String> {
        match &self.allowed_set {
            Some(all) => own & all,
            None => own.clone(),
        }
    }

    /// The tools of both. If home can't be asked, its routes count as ones that did not answer.
    pub(super) async fn fetch(&self) -> Result<Found, String> {
        let (all, blocked) = (self.allowed_set.as_ref(), &self.repo_blocked);
        let Some(here) = &self.here else {
            return fetch_all_visible_tools(self.home(), all, blocked).await;
        };
        let own = here.renew(learn(&self.paths).await.err());
        let (ours, theirs) = (self.allowed(&own), all.map(|all| all - &own));
        let at_home = async {
            match self.down() {
                Some(why) => Err(why),
                None => fetch_all_visible_tools(self.home(), theirs.as_ref(), blocked).await,
            }
        };
        let of_here = fetch_all_visible_tools(here.side(), Some(&ours), blocked);
        let (at_home, of_here) = tokio::join!(at_home, of_here);
        if ours.is_empty() {
            return at_home;
        }
        let missing = |routes: BTreeSet<String>| (Vec::new(), Some(routes.into_iter().collect()));
        let (mut tools, mut unavailable) = at_home.unwrap_or_else(|why| {
            here.now().down = Some(why);
            let names = home::names(&self.paths.root).unwrap_or_default();
            missing(theirs.map_or_else(|| names.clone(), |theirs| &theirs & &names))
        });
        let (more, lacking) = of_here.unwrap_or_else(|_| missing(ours));
        tools.extend(more);
        unavailable = unavailable.zip(lacking).map(|(a, b)| [a, b].concat());
        Ok((tools, unavailable))
    }
}
