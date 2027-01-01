//! What a move of home would do, and what stands in its way, from what both machines have.

use std::collections::{BTreeMap, BTreeSet};

use latch_kernel::brand::APP_NAME;

use super::end::{Has, Look};
use crate::store::home::Home;
use crate::store::home_move::{Phase, Record, What};

#[derive(Debug, Default)]
pub(crate) struct Options {
    pub(crate) dry_run: bool,
    /// Routes that stay.
    pub(crate) without: BTreeSet<String>,
    /// A login or key from home takes the place of another one there.
    pub(crate) replace: bool,
    /// Go on though nobody can approve on the new home.
    pub(crate) no_approver: bool,
}

/// What a move does, by route.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Plan {
    pub(super) routes: BTreeMap<String, What>,
    /// Routes there that get other settings.
    pub(super) changed: Vec<String>,
    /// Logins and keys that stay on the old home.
    pub(super) stay: Vec<String>,
}

pub(super) fn plan(from: &Look, to: &Look, options: &Options) -> Result<Plan, Vec<String>> {
    let mut plan = Plan::default();
    let missing = options.without.iter();
    let missing = missing.filter(|name| !from.routes.contains_key(*name));
    let mut wrong: Vec<String> = missing
        .map(|name| format!("there is no route '{name}' to leave out"))
        .collect();
    for (name, here) in &from.routes {
        if options.without.contains(name) || here.settings.is_none() {
            if here.has != Has::Nothing {
                plan.stay.push(name.clone());
            }
            continue;
        }
        let without = format!("or leave it out with --without {name}");
        if here.exchange {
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
        let other_settings =
            there.is_some_and(|r| r.settings.is_some() && r.settings != here.settings);
        match there.map_or(&Has::Nothing, |r| &r.has) {
            Has::Nothing => {}
            Has::Held => wrong.push(format!(
                "the other machine holds a login for '{name}' that a third one may have. Settle that first there (`{APP_NAME} custody`), {without}"
            )),
            same if what == What::Key && *same == here.has => {}
            _ if what == What::Settings && other_settings => wrong.push(format!(
                "the other machine has a credential for its own '{name}', which is set up in another way. Change one of the two, {without}"
            )),
            _ if what == What::Settings || options.replace => {}
            _ => wrong.push(format!(
                "the other machine has its own credential for '{name}'. Use --replace to replace it, {without}"
            )),
        }
        if other_settings {
            plan.changed.push(name.clone());
        }
        plan.routes.insert(name.clone(), what);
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

/// The move between the two that was cut, if any. An error if one of them is in another one.
pub(super) fn under_way(from: (&str, &Look), to: (&str, &Look)) -> Result<Option<Record>, String> {
    let (old, new) = (from.1.moving.as_ref(), to.1.moving.as_ref());
    let active = |r: Option<&Record>| r.filter(|r| r.under_way()).cloned();
    let ours = |r: &Record| r.from.id == from.1.machine_id && r.to.id == to.1.machine_id;
    let still = home_is(from, to);
    match (active(old), active(new)) {
        (None, None) => Ok(None),
        (old_one, Some(record)) if ours(&record) => match (old_one, old) {
            (Some(other), _) if other.id != record.id => Err(format!(
                "{}: {}\n{still}",
                from.0,
                other.busy(&from.1.machine_id)
            )),
            (_, Some(known))
                if known.id == record.id
                    && (known.under_way() || record.phase != Phase::Moving) =>
            {
                Ok(Some(record))
            }
            _ => Err(ended_alone(from.0, to.0)),
        },
        // It never began there.
        (Some(record), None) if ours(&record) && record.phase == Phase::Begun => Ok(Some(record)),
        (Some(record), None) if ours(&record) => Err(ended_alone(to.0, from.0)),
        (Some(record), _) => Err(format!(
            "{}: {}\n{still}",
            from.0,
            record.busy(&from.1.machine_id)
        )),
        (_, Some(record)) => Err(format!(
            "{}: {}\n{still}",
            to.0,
            record.busy(&to.1.machine_id)
        )),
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
