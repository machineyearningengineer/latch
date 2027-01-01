//! `latch custody [take-back <route> [--yes]]`: logins held here because a move to another
//! machine was not confirmed.

use std::process::ExitCode;

use latch_kernel::brand::APP_NAME;

use crate::config::{RouteConfig, RouteKind, StatePaths, UserConfig};
use crate::custody::moving::{how_to_settle, take_back};
use crate::custody::oauth::now_unix_ms;
use crate::process::ensure_not_inside_lease;
use crate::store::{Store, StoreError};

/// A route whose login is held.
pub(super) struct Held {
    pub(super) route: String,
    /// What settles it, in words.
    pub(super) settle: String,
    /// The route takes a login. If not, its kind changed since, and neither a move nor a new login
    /// ends the hold.
    login: bool,
}

/// `config` is the file as it is now. The store has a route's kind from when a daemon last loaded
/// it, and a move or a login needs both to say `oauth2`. None if the file can't be read, which must
/// not keep a login held.
pub(super) fn held(store: &Store, config: Option<&UserConfig>) -> Result<Vec<Held>, StoreError> {
    let owner = store.ensure_local_owner(now_unix_ms())?;
    let mut held = Vec::new();
    for (route, fence) in store.fences(owner)? {
        let account = store.get_account(owner, &route)?;
        let oauth2 = Some(RouteKind::Oauth2);
        let login = account.is_some_and(|a| a.parsed_kind() == oauth2)
            && config.is_none_or(|config| {
                config.routes.get(&route).and_then(RouteConfig::parsed_kind) == oauth2
            });
        // That move knows its login, whatever kind the route has now.
        let login = login || store.home_move_of(&fence)?.is_some();
        let settle = if login {
            how_to_settle(store, &fence, &route)
        } else {
            format!(
                "`{APP_NAME} revoke {route}` if the other machine has it, or `{APP_NAME} custody take-back {route}` if not"
            )
        };
        held.push(Held {
            route,
            settle,
            login,
        });
    }
    Ok(held)
}

pub(super) async fn command(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let yes = args.iter().any(|a| a == "--yes");
    let words: Vec<&String> = args.iter().filter(|a| *a != "--yes").collect();
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match words.as_slice() {
        [] => list(&paths),
        [verb, route] if *verb == "take-back" => end_hold(&paths, route, yes).await,
        _ => {
            eprintln!("usage: {APP_NAME} custody [take-back <route> [--yes]]");
            ExitCode::from(2)
        }
    }
}

fn read_held(paths: &StatePaths) -> Result<Vec<Held>, StoreError> {
    let config = UserConfig::load(&paths.config_file).ok();
    held(&Store::open(&paths.db_file)?, config.as_ref())
}

fn list(paths: &StatePaths) -> ExitCode {
    let held = if paths.db_file.is_file() {
        read_held(paths)
    } else {
        Ok(Vec::new())
    };
    match held {
        Ok(held) if held.is_empty() => println!("no login is held"),
        Ok(held) => {
            println!("held, as a move to another machine was not confirmed:");
            for Held { route, settle, .. } in &held {
                println!("  {route}: settle with {settle}");
            }
            let route = if held.iter().all(|held| held.login) {
                "<route>"
            } else {
                "<oauth2 route>"
            };
            if held.iter().any(|held| held.login) {
                println!(
                    "if the other machine is gone for good: {APP_NAME} login {route}, or {APP_NAME} custody take-back {route}"
                );
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

async fn end_hold(paths: &StatePaths, route: &String, yes: bool) -> ExitCode {
    let held = read_held(paths);
    let held = match held {
        Ok(held) => held.into_iter().find(|held| held.route == *route),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(Held { settle, login, .. }) = held else {
        eprintln!("error: '{route}' is not held");
        return ExitCode::from(1);
    };
    if !yes {
        let safe = if login { "login" } else { "revoke" };
        eprintln!(
            "the other machine may have the login for '{route}'. If it does and you use it here too, both refresh the same token, and the provider may end the login on both.\n\
             If that machine still works, settle the move with {settle}.\n\
             If it is gone for good, {APP_NAME} {safe} {route} is the safe way.\n\
             To use the held login here anyway: {APP_NAME} custody take-back {route} --yes"
        );
        return ExitCode::from(2);
    }
    match take_back(paths, route).await {
        Ok(true) => {
            println!("'{route}' may be used here again. Do not use it on the other machine");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("error: '{route}' is not held");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
