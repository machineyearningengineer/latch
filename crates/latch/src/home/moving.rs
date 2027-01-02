//! `latch home move`: moves every login, API key and route to another machine, and makes it home.
//!
//! The command runs on one of the two machines and asks each [`End`] for one step. A third one
//! could read every credential that passes through it. Both keep a [`Record`] of the move:
//!
//! 1. Everything is looked at, and what stands in the way is named. Then both begin.
//! 2. The routes and API keys are copied. Every server without a login must work there.
//! 3. The logins move as `latch send --move-oauth` moves them: each is held here, decided there
//!    once, and deleted here only when the other machine says it has it.
//! 4. Each login is checked there, by listing tools.
//! 5. The new home records that it has taken over. The old one deletes its API keys.
//!
//! A step that fails before 5 turns the move back, and everything returns the same way. A
//! connection that breaks leaves it as it is, and the same command goes on from the record.

use std::collections::BTreeMap;
use std::time::Duration;

use latch_kernel::brand::APP_NAME;
use uuid::Uuid;

use super::end::{Ask, Checked, End, Has, Key, Look, Said, read_line};
use super::plan::{Options, ensure_fit, home_is, only_begun, plan, points_to, under_way};
use super::serve::write_line;
use super::ssh::{self, By, Remote, Role};
use super::this_machine;
use crate::action_card::escape_controls;
use crate::config::StatePaths;
use crate::store::home::{Home, elsewhere, how_to_enroll, load};
use crate::store::home_move::{Item, Machine, Phase, Record, What};

/// Longest one step takes: a server that starts for the first time, and a login being refreshed.
const STEP: Duration = Duration::from_secs(150);

/// Why a step was not done.
enum Stop {
    /// The machine said so.
    Failed(String),
    /// Nobody knows whether it was: the connection broke.
    Cut(String),
}

impl Stop {
    fn why(self) -> String {
        match self {
            Self::Failed(why) | Self::Cut(why) => why,
        }
    }
}

/// One machine of the move.
struct Side {
    name: String,
    /// Its SSH destination. None for this machine.
    ssh: Option<String>,
    at: At,
}

enum At {
    Here(Box<End>),
    There(Box<Remote>),
}

impl Side {
    async fn here(paths: &StatePaths) -> Result<Self, String> {
        let end = End::open(paths.clone()).await;
        let end = end.map_err(|why| format!("this machine can't take part: {why}"))?;
        Ok(Self {
            name: this_machine(),
            ssh: None,
            at: At::Here(Box::new(end)),
        })
    }

    async fn there(ssh: &str, by: By) -> Result<Self, String> {
        let remote = ssh::connect(ssh, Role::End, by).await?;
        if let Some(why) = &remote.hello.refused {
            return Err(format!("{ssh} can't take part: {}", escape_controls(why)));
        }
        Ok(Self {
            name: ssh.to_owned(),
            ssh: Some(ssh.to_owned()),
            at: At::There(Box::new(remote)),
        })
    }

    async fn ask(&mut self, ask: Ask) -> Result<Said, Stop> {
        let said = match &mut self.at {
            At::Here(end) => end.answer(ask).await,
            At::There(remote) => {
                let exchange = async {
                    write_line(&mut remote.input, &ask).await.ok()?;
                    read_line(&mut remote.output).await
                };
                let said = tokio::time::timeout(STEP, exchange).await;
                let Ok(Some(said)) = said else {
                    // Whatever it says later answers nothing.
                    let _ = remote.child.kill().await;
                    let why = format!("the connection to {} was lost", self.name);
                    return Err(Stop::Cut(why));
                };
                said
            }
        };
        match said {
            Said::Failed { why } => {
                let why = format!("{}: {}", self.name, first_line(&why));
                Err(Stop::Failed(why))
            }
            said => Ok(said),
        }
    }

    async fn look(&mut self, key: &Key) -> Result<Look, Stop> {
        match self.ask(Ask::Look { key: key.clone() }).await? {
            // Names are printed, and go back in what is asked next.
            Said::Looked(mut look) => {
                let moving = look.moving.as_mut().is_none_or(Record::clean);
                if moving && names(look.routes.keys()) {
                    Ok(*look)
                } else {
                    Err(self.confused())
                }
            }
            _ => Err(self.confused()),
        }
    }

    async fn check(&mut self, routes: Vec<String>) -> Result<BTreeMap<String, Checked>, Stop> {
        if routes.is_empty() {
            return Ok(BTreeMap::new());
        }
        match self.ask(Ask::Check { routes }).await? {
            Said::Checked { routes } => Ok(routes),
            _ => Err(self.confused()),
        }
    }

    async fn done(&mut self, ask: Ask) -> Result<(), Stop> {
        match self.ask(ask).await? {
            Said::Done => Ok(()),
            _ => Err(self.confused()),
        }
    }

    fn confused(&self) -> Stop {
        Stop::Failed(format!("{} gave an answer that does not fit", self.name))
    }

    /// Connects again after the connection broke.
    async fn again(&mut self) {
        if let (At::There(remote), Some(ssh)) = (&mut self.at, &self.ssh)
            && !matches!(remote.child.try_wait(), Ok(None))
            && let Ok(side) = Self::there(ssh, By::Agent).await
        {
            *self = side;
        }
    }
}

/// Whether each is the name of a route, and so safe to print.
fn names<'a>(mut names: impl Iterator<Item = &'a String>) -> bool {
    names.all(|name| latch_kernel::RouteKey::parse(name).is_ok())
}

fn first_line(text: &str) -> String {
    escape_controls(text.lines().next().unwrap_or_default())
}

/// Moves home to `to`: an SSH destination, or this machine if there is none.
pub(crate) async fn run(
    paths: &StatePaths,
    to: Option<&str>,
    options: &Options,
) -> Result<(), String> {
    let home = load(&paths.root)?;
    let store = crate::store::Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    let recorded = store.home_move().map_err(|e| e.to_string())?;
    let me = store.machine_id().map_err(|e| e.to_string())?;
    drop(store);
    let recorded = recorded.filter(|r| r.under_way() && r.to.id == me);
    // Whose logins move, and the machine this one was told of.
    let source = match (&home, to) {
        (Some(Home::At { ssh, .. }), Some(to)) if ssh != to => {
            return Err(format!(
                "the logins are on {ssh}, and a machine between the two could read every login that moves. Run on {ssh}: {APP_NAME} home move {to}\nor on {to}, once it uses {ssh} as its home: {APP_NAME} home move here"
            ));
        }
        (Some(Home::Moved { .. }), _) => {
            return Err(elsewhere(&paths.root).unwrap_or_default());
        }
        (_, Some(_)) => None,
        (Some(Home::At { ssh, .. }), None) => Some(ssh.clone()),
        (None, None) => match recorded.and_then(|r| r.ssh) {
            Some(ssh) => Some(ssh),
            None => {
                return Err(format!(
                    "this machine is home already. To take over from another one, name it first: {APP_NAME} home <user@host>"
                ));
            }
        },
    };
    let told = home.as_ref().map(|home| home.machine_id().to_owned());
    let (from, to) = match (&source, to) {
        (Some(ssh), _) => (
            Side::there(ssh, By::Person).await?,
            Side::here(paths).await?,
        ),
        (None, Some(ssh)) => (
            Side::here(paths).await?,
            Side::there(ssh, By::Person).await?,
        ),
        (None, None) => return Err("there is no machine to move to".to_owned()),
    };
    let mut pair = Pair { from, to };
    let key = Key::new()?;
    let (mut old, new) = pair.look(&key).await.map_err(Stop::why)?;
    let other = if source.is_some() {
        (&pair.from, &old)
    } else {
        (&pair.to, &new)
    };
    if told.is_some_and(|told| told != other.1.machine_id) {
        return Err(format!(
            "{} is not the machine it was. If that is right: {APP_NAME} home {0}",
            other.0.name
        ));
    }
    ensure_fit((&pair.from.name, &old), (&pair.to.name, &new))?;
    println!("from {} to {}", pair.from.name, pair.to.name);
    if let Some(id) = only_begun(&old, &new) {
        if !options.dry_run {
            let ended = pair.from.done(Ask::Finish { id }).await;
            ended.map_err(Stop::why)?;
        }
        if let Some(begun) = &mut old.moving {
            begun.phase = Phase::Ended;
        }
    }
    let ends = ((&*pair.from.name, &old), (&*pair.to.name, &new));
    match under_way(ends.0, ends.1) {
        Ok(None) => {}
        Ok(Some(record)) => return pair.resume(record, options).await,
        Err(why) => return Err(format!("{why}\n{}", home_is(ends.0, ends.1))),
    }
    pair.start((&old, &new), &key, options).await
}

/// The machine that has the logins, and the one that gets them.
struct Pair {
    from: Side,
    to: Side,
}

fn row(look: &Look, name: &str, what: What, state: &str) {
    let what = match what {
        What::Settings if look.routes.get(name).is_some_and(|r| r.signs_in) => "no login",
        What::Settings => "no key",
        What::Key => "API key",
        What::Login => "login",
    };
    println!("  {name:<22} {what:<8} {state}");
}

fn state(checked: Option<&Checked>) -> String {
    match checked {
        Some(Checked::Works) => "works".to_owned(),
        Some(Checked::NoLogin) => "needs a login".to_owned(),
        Some(Checked::Fails(why)) => format!("fails: {}", first_line(why)),
        None => "not tried: it lists no tools".to_owned(),
    }
}

/// The names of `routes` whose tools the daemon on either machine can list.
fn checkable<'a>(look: &Look, routes: impl Iterator<Item = (&'a String, What)>) -> Vec<String> {
    let lists = |(name, what): &(&String, What)| {
        let route = look.routes.get(*name);
        // Nobody signed in to it: there is nothing to check.
        route.is_some_and(|r| r.lists && !(r.signs_in && *what == What::Settings))
    };
    routes.filter(lists).map(|(name, _)| name.clone()).collect()
}

impl Pair {
    async fn look(&mut self, key: &Key) -> Result<(Look, Look), Stop> {
        Ok((self.from.look(key).await?, self.to.look(key).await?))
    }

    /// Step 1, and then the rest.
    async fn start(
        &mut self,
        (old, new): (&Look, &Look),
        key: &Key,
        options: &Options,
    ) -> Result<(), String> {
        let nothing = |wrong: &[String]| {
            let lines = wrong.iter().map(|why| format!("\n  {why}"));
            format!("nothing was moved:{}", lines.collect::<String>())
        };
        let plan = plan(old, new, options).map_err(|wrong| nothing(&wrong))?;
        let from = &self.from.name;
        if !plan.local.is_empty() {
            let local = plan.local.join(", ");
            println!(
                "these run on {from}, and latch stores nothing for them. They stay there, for its own agents: {local}"
            );
        }
        if !plan.taken.is_empty() {
            let (to, taken) = (&self.to.name, plan.taken.join(", "));
            println!(
                "these are on both, and agents on {from} will use the ones on {to}. To use both, rename one: {taken}"
            );
        }
        if plan.routes.is_empty() {
            let (from, to) = (&self.from.name, &self.to.name);
            if points_to(old.home.as_ref(), &new.machine_id) {
                println!("home is already {to}. Nothing was moved");
                return Ok(());
            }
            return Err(format!(
                "there is nothing to move. To use the logins on {to}, run on {from}: {APP_NAME} home <user@host>"
            ));
        }
        if !new.enrolled {
            let why = format!(
                "no key that approves is enrolled on {}, so calls that need approval would be refused there. Run there first: {}",
                self.to.name,
                how_to_enroll()
            );
            if !options.dry_run && !options.no_approver {
                let why = format!("{why}. To move without one, add --no-approver");
                return Err(nothing(&[why]));
            }
            println!("{why}");
        }
        if let Some(ssh) = &self.to.ssh {
            // Agents connect by themselves. Better found out now than when home has moved.
            let agents = ssh::connect(ssh, Role::Serve, By::Agent).await;
            let agents = agents
                .map_err(|why| format!("nothing was moved: agents here can't use {ssh}. {why}"))?;
            if agents.hello.machine_id != new.machine_id {
                let why = format!("{ssh} is one machine for you and another one for agents");
                return Err(nothing(&[why]));
            }
        }
        let routes = || plan.routes.iter().map(|(name, what)| (name, *what));
        let asked = checkable(old, routes());
        let checked = self.from.check(asked.clone()).await;
        let checked = checked.map_err(|why| nothing(&[why.why()]))?;
        let name = &self.from.name;
        let bad: Vec<_> = asked
            .iter()
            .map(|route| (route, checked.get(route)))
            .filter(|(_, checked)| *checked != Some(&Checked::Works))
            .map(|(route, checked)| match checked {
                Some(Checked::NoLogin) => format!("the login for '{route}' does not work. Log in again on {name}: {APP_NAME} login {route}, or leave it out with --without {route}"),
                _ => format!("'{route}' does not work on {name} ({}). Mend it, or leave it out with --without {route}", checked.map_or_else(|| "no answer".to_owned(), |c| state(Some(c)))),
            })
            .collect();
        if !bad.is_empty() {
            return Err(nothing(&bad));
        }
        if !plan.changed.is_empty() {
            println!("these get {name}'s settings: {}", plan.changed.join(", "));
        }
        if !plan.stay.is_empty() {
            println!(
                "these stay on {name}, where agents can no longer use them: {}",
                plan.stay.join(", ")
            );
        }
        if options.dry_run {
            for (name, what) in &plan.routes {
                row(old, name, *what, &state(checked.get(name)));
            }
            println!("nothing was moved (dry run)");
            return Ok(());
        }

        let item = |what: &What| Item {
            what: *what,
            transfer: Uuid::now_v7(),
            back: Uuid::now_v7(),
            offered: false,
            had: None,
            arrived: None,
        };
        let routes = plan.routes.iter().map(|(n, what)| (n.clone(), item(what)));
        let record = Record {
            id: Uuid::now_v7(),
            from: Machine {
                id: old.machine_id.clone(),
                name: self.from.name.clone(),
            },
            to: Machine {
                id: new.machine_id.clone(),
                name: self.to.name.clone(),
            },
            ssh: None,
            phase: Phase::Begun,
            routes: routes.collect(),
            settings: BTreeMap::new(),
        };
        let begin = |look: &Look, ssh: &Option<String>| Ask::Begin {
            key: key.clone(),
            record: Record {
                ssh: ssh.clone(),
                ..record.clone()
            },
            seen: Box::new(look.clone()),
        };
        let (asked, other) = (begin(old, &self.to.ssh), begin(new, &self.from.ssh));
        let began = self.from.done(asked).await;
        began.map_err(|why| nothing(&[why.why()]))?;
        if let Err(why) = self.to.done(other).await {
            if matches!(why, Stop::Failed(_)) {
                let _ = self.from.done(Ask::Finish { id: record.id }).await;
            }
            return Err(format!(
                "{}\n{}",
                nothing(&[why.why()]),
                self.where_now(&record).await
            ));
        }
        self.go(record).await
    }

    /// Goes on with a move that was cut. Its record says what moves.
    async fn resume(&mut self, record: Record, options: &Options) -> Result<(), String> {
        println!("an earlier move was cut. This goes on with it");
        if options.dry_run {
            println!("{}", self.where_now(&record).await);
            return Ok(());
        }
        let moves = options
            .without
            .iter()
            .find(|n| record.routes.contains_key(*n));
        if let (Some(name), Phase::Moving) = (moves, record.phase) {
            let why = format!("'{name}' was to move, and is now left out");
            return self.undo(&record, why).await;
        }
        self.go(record).await
    }

    async fn go(&mut self, record: Record) -> Result<(), String> {
        let mut stopped = match record.phase {
            Phase::Taken => None,
            Phase::Back => {
                return self
                    .undo(&record, "an earlier move failed".to_owned())
                    .await;
            }
            _ => self.carry(&record).await.err(),
        };
        // An answer that was lost may have been the last one. Each part may be done by now.
        for _ in 0..2 {
            match stopped {
                Some(Stop::Failed(why)) => return self.undo(&record, why).await,
                Some(Stop::Cut(_)) => match self.now(&record).await {
                    Some((Phase::Taken, _) | (Phase::Ended, true)) => {}
                    _ => break,
                },
                None => {}
            }
            stopped = match self.complete(&record).await {
                Ok(()) => return Ok(()),
                // From here it only goes on.
                Err(why) => Some(Stop::Cut(why.why())),
            };
        }
        let why = stopped.map(Stop::why).unwrap_or_default();
        Err(format!("{why}\n{}", self.where_now(&record).await))
    }

    /// The new home's phase, asked again, and whether the old one uses it.
    async fn now(&mut self, record: &Record) -> Option<(Phase, bool)> {
        self.from.again().await;
        self.to.again().await;
        let key = Key::new().ok()?;
        let moving = self.to.look(&key).await.ok()?.moving;
        let phase = moving.filter(|r| r.id == record.id)?.phase;
        let old = self.from.look(&key).await;
        let moved = old.is_ok_and(|old| points_to(old.home.as_ref(), &record.to.id));
        Some((phase, moved))
    }

    /// Steps 2 to 5: everything is on the new home, was checked there, and it has taken over.
    async fn carry(&mut self, record: &Record) -> Result<(), Stop> {
        let key = Key::new().map_err(Stop::Failed)?;
        let old = self.from.look(&key).await?;
        let routes = record.routes.iter().map(|(name, item)| (name, item.what));
        let (logins, others): (Vec<_>, Vec<_>) = routes.partition(|(_, w)| *w == What::Login);
        for (routes, are_logins) in [(others, false), (logins, true)] {
            if routes.is_empty() {
                continue;
            }
            let names = routes.iter().map(|(name, _)| (*name).clone()).collect();
            transfer(&mut self.from, &mut self.to, record.id, names, are_logins).await?;
            let asked = checkable(&old, routes.iter().copied());
            let checked = self.to.check(asked.clone()).await?;
            for (name, what) in &routes {
                let checked = checked.get(*name);
                if asked.contains(*name) && checked != Some(&Checked::Works) {
                    return Err(Stop::Failed(format!(
                        "the check of '{name}' on {} failed: {}",
                        self.to.name,
                        checked.map_or_else(|| "no answer".to_owned(), |c| state(Some(c)))
                    )));
                }
                row(&old, name, *what, &state(checked));
            }
        }
        // What a person changed on the old home during the move would be lost there.
        let (old, new) = self.look(&key).await?;
        let fits = |(name, item): &(&String, &Item)| {
            let (Some(was), Some(is)) = (old.routes.get(*name), new.routes.get(*name)) else {
                return false;
            };
            old.settings.get(*name) == new.settings.get(*name)
                && match item.what {
                    What::Settings => was.has == Has::Nothing,
                    What::Key => was.has == is.has,
                    What::Login => was.has == Has::Nothing && matches!(is.has, Has::Login(_)),
                }
        };
        let changed = record.routes.iter().filter(|route| !fits(route));
        let changed: Vec<_> = changed.map(|(name, _)| name.as_str()).collect();
        if !changed.is_empty() {
            let changed = changed.join(", ");
            return Err(Stop::Failed(format!(
                "these changed during the move: {changed}"
            )));
        }
        self.to.done(Ask::Commit { id: record.id }).await
    }

    /// Ends a move that went through.
    async fn complete(&mut self, record: &Record) -> Result<(), Stop> {
        let id = record.id;
        let home = match (&self.from.ssh, &self.to.ssh) {
            (None, Some(ssh)) => Home::At {
                ssh: ssh.clone(),
                machine_id: record.to.id.clone(),
            },
            // How the old home reaches the new one is not known here.
            _ => Home::Moved {
                to: self.to.name.clone(),
                machine_id: record.to.id.clone(),
            },
        };
        let key = Key::new().map_err(Stop::Failed)?;
        // If it can't say now, the old home asks it when an agent there first uses it.
        let new = self.to.look(&key).await;
        let routes = new.map(Look::names).unwrap_or_default();
        let retire = Ask::Retire { id, home, routes };
        let Said::Retired { left } = self.from.ask(retire).await? else {
            return Err(self.from.confused());
        };
        if !names(left.iter()) {
            return Err(self.from.confused());
        }
        self.to.done(Ask::Finish { id }).await?;
        if !left.is_empty() {
            println!(
                "{} still has credentials that did not move, and that agents can no longer use: {}",
                self.from.name,
                left.join(", ")
            );
        }
        let to = match &self.to.ssh {
            Some(ssh) => ssh,
            None => "this machine",
        };
        println!("home is now {to}. Restart agents that were running");
        Ok(())
    }

    /// Turns the move back: every login that arrived returns, and every key that did is deleted.
    async fn undo(&mut self, record: &Record, why: String) -> Result<(), String> {
        self.from.again().await;
        self.to.again().await;
        let back = self.back(record).await;
        let failed = match back {
            Ok(()) => None,
            Err(stop) => match (self.now(record).await, stop) {
                // The same command ran twice at once, and the other one is through.
                (Some((Phase::Taken | Phase::Ended, true)), _) => {
                    println!(
                        "home is now {}. Another run of this command moved it",
                        self.to.name
                    );
                    return Ok(());
                }
                // The answer that was lost may have been the last one.
                (Some((Phase::Ended, _)), Stop::Cut(_)) => None,
                (_, stop) => Some(stop.why()),
            },
        };
        let now = match failed {
            None => self.returned(record).await,
            Some(why) => format!(
                "Taking everything back failed too: {why}\n{}",
                self.where_now(record).await
            ),
        };
        Err(format!("{why}\n{now}"))
    }

    async fn back(&mut self, record: &Record) -> Result<(), Stop> {
        let id = record.id;
        let Said::Decided { decided } = self.to.ask(Ask::TurnBack { id }).await? else {
            return Err(self.to.confused());
        };
        let took = |item: &Item| {
            let decision = decided.get(&item.transfer);
            decision == Some(&crate::store::custody_moves::Decision::Took)
        };
        let there = record.routes.iter().filter(|(_, item)| took(item));
        let there: Vec<_> = there.map(|(name, _)| name.clone()).collect();
        self.from.done(Ask::Undo { id, decided }).await?;
        if !there.is_empty() {
            transfer(&mut self.to, &mut self.from, id, there, true).await?;
        }
        self.from.done(Ask::Finish { id }).await?;
        self.to.done(Ask::Finish { id }).await
    }

    /// What a move that was turned back left, as both machines are now.
    async fn returned(&mut self, record: &Record) -> String {
        let looks = match Key::new() {
            Ok(key) => self.look(&key).await.map_err(Stop::why),
            Err(why) => Err(why),
        };
        let (old, new) = match looks {
            Ok(looks) => looks,
            Err(why) => return format!("The move was turned back. {why}"),
        };
        let (from, to) = (&self.from.name, &self.to.name);
        let delete = format!("To delete that one, run there: {APP_NAME} revoke");
        let settle = format!("To settle it, run there: {APP_NAME} custody");
        let mut all = true;
        let mut lines = String::new();
        for (name, item) in &record.routes {
            let here = old.routes.get(name).map_or(&Has::Nothing, |r| &r.has);
            let there = new.routes.get(name).map_or(&Has::Nothing, |r| &r.has);
            let theirs = new.moving.as_ref().and_then(|r| r.routes.get(name));
            let had = theirs.is_some_and(|item| item.had.is_some());
            all &= item.what != What::Login
                || (matches!(here, Has::Login(_)) && *there == Has::Nothing);
            let line = match (item.what, here, there) {
                (What::Settings, ..) => continue,
                (What::Key, Has::Nothing, _) => format!("the key was deleted on {from} meanwhile"),
                (What::Login, Has::Nothing, Has::Login(_)) => {
                    format!(
                        "on {to} alone. To log in on {from}, run there: {APP_NAME} login {name}"
                    )
                }
                (What::Login, Has::Nothing, Has::Held) => format!("held on {to}. {settle}"),
                (What::Login, Has::Held, _) => format!("held on {from}. {settle}"),
                (What::Login, Has::Nothing, _) => place(here, there, (from, to)),
                (_, _, Has::Nothing) if had => {
                    format!("{to} had its own, which was replaced as asked and is gone")
                }
                (_, _, Has::Nothing) => continue,
                (What::Login, _, Has::Held) => {
                    format!("on {from}, and another one held on {to}. {settle}")
                }
                (What::Login, ..) => {
                    format!("on {from}, and another one on {to}. {delete} {name}")
                }
                (What::Key, ..) => format!("{to} has its own, which stays"),
            };
            lines.push_str(&format!("\n  {name:<22} {line}"));
        }
        let back = if all {
            format!("Every login is back on {from}. No key of it stays on {to}, but the routes do")
        } else {
            format!("The move was turned back. The routes stay on {to}")
        };
        let still = home_is((from, &old), (to, &new));
        format!("{back}, unused\n{still}{lines}")
    }

    /// Where home and each login are after a move that was cut, and what to do about it.
    async fn where_now(&mut self, record: &Record) -> String {
        self.from.again().await;
        self.to.again().await;
        let Ok(key) = Key::new() else {
            return String::new();
        };
        let (old, new) = (
            self.from.look(&key).await.ok(),
            self.to.look(&key).await.ok(),
        );
        let (from, to) = (&self.from.name, &self.to.name);
        let mut text = match (&old, &new) {
            (Some(old), Some(new)) => home_is((from, old), (to, new)),
            (Some(old), None) if points_to(old.home.as_ref(), &record.to.id) => {
                format!("home is {to}")
            }
            (Some(_), None) => format!("home is still {from}"),
            (None, _) => format!("{from} can't be asked now, so it may be home or have moved"),
        };
        let has = |look: &Option<Look>, name: &String| {
            let look = look.as_ref()?;
            let route = look.routes.get(name);
            Some(route.map_or(Has::Nothing, |r| r.has.clone()))
        };
        for (name, item) in &record.routes {
            if item.what != What::Login {
                continue;
            }
            let place = match (has(&old, name), has(&new, name)) {
                (Some(here), Some(there)) => place(&here, &there, (from, to)),
                (Some(Has::Login(_)), None) => format!("on {from}"),
                (Some(Has::Held), None) => format!("held on {from} until the move is settled"),
                (None, Some(Has::Login(_))) => format!("on {to}"),
                (Some(_), None) => format!("on {to}"),
                (None, _) => format!("on {from} or held there"),
            };
            text.push_str(&format!("\n  {name:<22} {place}"));
        }
        let cut = match (&old, &new) {
            (Some(old), Some(new)) if only_begun(old, new).is_none() => {
                under_way((from, old), (to, new)).map(|cut| cut.is_some())
            }
            _ => Ok(true),
        };
        let advice = match cut {
            Ok(true) => "\nRun the same command again to go on".to_owned(),
            Ok(false) => String::new(),
            Err(why) => format!("\n{why}"),
        };
        text + &advice
    }
}

/// Where a login is, by what each machine has.
fn place(here: &Has, there: &Has, (from, to): (&str, &str)) -> String {
    match (here, there) {
        (Has::Held, Has::Login(_)) => format!("on {to}, and held on {from} until it is settled"),
        (Has::Held, _) => format!("held on {from} until the move is settled"),
        (Has::Nothing, Has::Login(_)) => format!("on {to}"),
        (Has::Nothing, Has::Held) => format!("held on {to} until the move is settled"),
        (Has::Nothing, _) => "on neither machine: log in again".to_owned(),
        _ => format!("on {from}"),
    }
}

/// Moves `routes` from one side to the other, with their logins or their API keys.
async fn transfer(
    from: &mut Side,
    to: &mut Side,
    id: Uuid,
    mut routes: Vec<String>,
    logins: bool,
) -> Result<(), Stop> {
    let key = Key::new().map_err(Stop::Failed)?;
    if logins {
        // Taken there, and never offered by the record here: an older one was put back, and the
        // login here is another. It would be deleted for the answer about the first.
        let (record, took) = (from.look(&key).await?.moving, to.look(&key).await?.took);
        let record = record.as_ref();
        let offered = |name: &String| {
            record
                .and_then(|r| r.routes.get(name))
                .is_some_and(|i| i.offered)
        };
        routes.retain(|name| offered(name) || !took.contains(name));
        if routes.is_empty() {
            return Ok(());
        }
    }
    let offer = Ask::Offer {
        key: key.clone(),
        id,
        routes,
        logins,
    };
    let Said::Offered { sealed } = from.ask(offer).await? else {
        return Err(from.confused());
    };
    let (ack, arrived) = match to.ask(Ask::Take { key, id, sealed }).await {
        Ok(Said::Taken { ack, error }) => {
            let error = error.map(|why| format!("{}: {}", to.name, first_line(&why)));
            (
                Some(ack),
                error.map_or(Ok(()), |why| Err(Stop::Failed(why))),
            )
        }
        Ok(_) => (None, Err(to.confused())),
        Err(why) => (None, Err(why)),
    };
    // Asked whatever happened there: with no answer, the logins stay held.
    let settled = from.done(Ask::Settle { ack }).await;
    arrived?;
    settled
}
