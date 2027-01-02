//! What a move of home would do, and what stands in its way, from what both machines have.

use std::collections::{BTreeMap, BTreeSet};

use latch_kernel::brand::APP_NAME;
use uuid::Uuid;

use super::arriving::EXCHANGE;
use super::end::{Has, Look};
use crate::action_card::escape_controls;
use crate::store::home::Home;
use crate::store::home_move::{Phase, Record, What};

#[derive(Debug, Default)]
pub(crate) struct Options {
    pub(crate) dry_run: bool,
    /// Routes that stay.
    pub(crate) without: BTreeSet<String>,
    /// A login, key or setting from home takes the place of another one there.
    pub(crate) replace: bool,
    /// Go on though nobody can approve on the new home.
    pub(crate) no_approver: bool,
}

/// What a move does, by route.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Plan {
    pub(super) routes: BTreeMap<String, What>,
    /// Routes there that get other settings, and profiles, scopes and presets.
    pub(super) changed: Vec<String>,
    /// Logins and keys that stay on the old home.
    pub(super) stay: Vec<String>,
    /// The old home's own routes, which stay there and are used there.
    pub(super) local: Vec<String>,
    /// Routes that would be, and the new home has one of the same name.
    pub(super) taken: Vec<String>,
}

/// What `name` has set up in another way there, if it is there.
fn differs<'a>(from: &'a Look, to: &'a Look, name: &str) -> Option<Vec<&'a str>> {
    let (here, there) = (from.settings.get(name)?, to.settings.get(name)?);
    let all: BTreeSet<_> = here.keys().chain(there.keys()).collect();
    let other = all.into_iter().filter(|k| here.get(*k) != there.get(*k));
    let other: Vec<_> = other.map(String::as_str).collect();
    (!other.is_empty()).then_some(other)
}

pub(super) fn plan(from: &Look, to: &Look, options: &Options) -> Result<Plan, Vec<String>> {
    let mut plan = Plan::default();
    let missing = options.without.iter();
    let missing = missing.filter(|name| !from.routes.contains_key(*name));
    let mut wrong: Vec<String> = missing
        .map(|name| format!("there is no route '{name}' to leave out"))
        .collect();
    let other = |name: &str, what: &[&str]| {
        let text = format!(
            "the other machine has other settings for {name} ({}). Use --replace to replace them",
            what.join(", ")
        );
        escape_controls(&text)
    };
    // Home is there already. What has no credential went with it, or was left on purpose, and may
    // have been changed or removed there since.
    let again = points_to(from.home.as_ref(), &to.machine_id)
        && from
            .moving
            .as_ref()
            .is_some_and(|r| r.to.id == to.machine_id);
    for (name, here) in &from.routes {
        if again && here.has == Has::Nothing {
            continue;
        }
        if here.local && here.has == Has::Nothing {
            let there = to.settings.contains_key(name);
            let list = if there {
                &mut plan.taken
            } else {
                &mut plan.local
            };
            list.push(name.clone());
            continue;
        }
        let set_up = from.settings.get(name);
        if options.without.contains(name) || set_up.is_none() {
            if here.has != Has::Nothing {
                plan.stay.push(name.clone());
            }
            continue;
        }
        let without = format!("or leave it out with --without {name}");
        if set_up.is_some_and(|s| s.contains_key(EXCHANGE)) {
            wrong.push(format!(
                "'{name}' gets cloud credentials with its machine's own issuer, which can't move. Set it up there, {without}"
            ));
        }
        if here.misfit {
            wrong.push(format!(
                "'{name}' has a credential that does not fit its kind. Correct its kind in the config, {without}"
            ));
        }
        let what = match &here.has {
            Has::Nothing => What::Settings,
            Has::Key(_) => What::Key,
            Has::Login(_) => What::Login,
            Has::Held => {
                wrong.push(format!(
                    "the login for '{name}' is held for another machine. Settle that first (`{APP_NAME} custody`), {without}"
                ));
                continue;
            }
        };
        let there = to.routes.get(name);
        let other_settings = differs(from, to, name);
        match there.map_or(&Has::Nothing, |r| &r.has) {
            Has::Nothing => {}
            Has::Held => wrong.push(format!(
                "the other machine holds a login for '{name}' that a third one may have. Settle that first there (`{APP_NAME} custody`), {without}"
            )),
            same if what == What::Key && *same == here.has => {}
            _ if what == What::Settings && other_settings.is_some() => wrong.push(format!(
                "the other machine has a credential for its own '{name}', which is set up in another way. Change one of the two, {without}"
            )),
            _ if what == What::Settings || options.replace => {}
            _ => wrong.push(format!(
                "the other machine has its own credential for '{name}'. Use --replace to replace it, {without}"
            )),
        }
        if let Some(what) = other_settings {
            plan.changed.push(name.clone());
            if !options.replace {
                let other = other(&format!("'{name}'"), &what);
                wrong.push(format!("{other}, {without}"));
            }
        }
        plan.routes.insert(name.clone(), what);
    }
    // These go along with any route.
    let shared = from.settings.keys();
    let shared = shared.filter(|name| !plan.routes.is_empty() && !from.routes.contains_key(*name));
    for name in shared {
        if let Some(what) = differs(from, to, name) {
            plan.changed.push(escape_controls(name));
            if !options.replace {
                let other = other(name, &what);
                wrong.push(format!("{other}, or make the two the same"));
            }
        }
    }
    if wrong.is_empty() {
        Ok(plan)
    } else {
        Err(wrong)
    }
}

pub(super) fn points_to(home: Option<&Home>, id: &str) -> bool {
    home.is_some_and(|home| home.machine_id() == id)
}

/// Fails unless home can move between the two, as each says what it is.
pub(super) fn ensure_fit(from: (&str, &Look), to: (&str, &Look)) -> Result<(), String> {
    if from.1.machine_id == to.1.machine_id {
        return Err(format!("{} and {} are the same machine", from.0, to.0));
    }
    for ((name, look), other) in [(from, to.1), (to, from.1)] {
        if look.home.is_some() && !points_to(look.home.as_ref(), &other.machine_id) {
            return Err(format!(
                "{name} has its own home elsewhere. Run there first: {APP_NAME} home off"
            ));
        }
    }
    Ok(())
}

/// The move `from` recorded and the other one takes no part in: nothing was sent, so it is void.
pub(super) fn only_begun(from: &Look, to: &Look) -> Option<Uuid> {
    let begun = from.moving.as_ref().filter(|r| {
        r.phase == Phase::Begun && r.from.id == from.machine_id && r.to.id == to.machine_id
    })?;
    let known = to.moving.as_ref();
    let known = known.is_some_and(|r| r.id == begun.id && r.under_way());
    (!known).then_some(begun.id)
}

/// The move between the two that was cut, if any. An error if one of them is in another one, or
/// if it was ended on one of them alone.
pub(super) fn under_way(from: (&str, &Look), to: (&str, &Look)) -> Result<Option<Record>, String> {
    let (old, new) = (from.1.moving.as_ref(), to.1.moving.as_ref());
    let busy = |(name, look): (&str, &Look), record: &Record| {
        Err(format!("{name}: {}", record.busy(&look.machine_id)))
    };
    let ours = |r: &Record| r.from.id == from.1.machine_id && r.to.id == to.1.machine_id;
    let active = old.filter(|r| r.under_way());
    let Some(record) = new.filter(|r| r.under_way()) else {
        return match active {
            None => Ok(None),
            Some(record) if ours(record) => Err(ended_alone(to.0, from.0)),
            Some(record) => busy(from, record),
        };
    };
    if !ours(record) {
        return busy(to, record);
    }
    if let Some(other) = active.filter(|r| r.id != record.id) {
        return busy(from, other);
    }
    // The old home ends first when the move goes through, and last when it is turned back.
    let known = old.is_some_and(|r| r.id == record.id);
    let moved = points_to(from.1.home.as_ref(), &to.1.machine_id);
    if known && (active.is_some() || record.phase == Phase::Back || moved) {
        Ok(Some(record.clone()))
    } else {
        Err(ended_alone(from.0, to.0))
    }
}

pub(super) fn ended_alone(ended: &str, other: &str) -> String {
    format!(
        "an earlier move was cut, and then ended on {ended} alone (`{APP_NAME} home off`). End it on {other} too: {APP_NAME} home off. Then `{APP_NAME} custody` shows the logins that are held"
    )
}

pub(super) fn home_is(from: (&str, &Look), to: (&str, &Look)) -> String {
    if points_to(from.1.home.as_ref(), &to.1.machine_id) {
        format!("home is {}", to.0)
    } else {
        format!("home is still {}", from.0)
    }
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
