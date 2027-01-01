//! `latch add <service>`: see [`crate::add::service`].

use std::process::ExitCode;

use crate::add::service;
use crate::config::StatePaths;

/// Adds the service `name` and signs in to it. None if no catalogue has it.
pub(super) async fn add(
    paths: &StatePaths,
    name: &str,
    given: Option<&str>,
    no_open: bool,
) -> Option<ExitCode> {
    let added = match service::add(paths, name, given, super::relay::person()).await {
        Ok(added) => added?,
        Err(why) => {
            eprintln!("error: {why}");
            return Some(ExitCode::from(1));
        }
    };
    let route = &added.route;
    if !added.before {
        super::reload_running(paths);
        println!("added route '{route}'");
    }
    let Some(agreed) = &added.agreed else {
        return Some(ExitCode::SUCCESS);
    };
    let code = super::sign_in(std::slice::from_ref(route), no_open, Some(agreed)).await;
    if code != ExitCode::SUCCESS {
        eprintln!("'{route}' is added, but not signed in. To carry on, run the same command again");
    }
    Some(code)
}
