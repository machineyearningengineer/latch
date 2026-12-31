//! What `latch restore` and `latch receive` ask before a saved key or login goes to a new URL.

use super::relay::person;
use crate::action_card::escape_controls;
use crate::config::StatePaths;
use crate::custody::is_yes;
use crate::local_clone::LocalRestoreReport;

/// Asks about each route whose saved key or login would go to a new URL. A yes takes the route as it
/// came. False if nobody was there to ask, or if one could not be taken.
pub(super) fn ask(paths: &StatePaths, report: &mut LocalRestoreReport, as_json: bool) -> bool {
    let ask = !as_json && person();
    let mut settled = true;
    for new in std::mem::take(&mut report.url_kept) {
        // A route and its URL are another machine's words.
        let route = escape_controls(&new.route);
        eprintln!(
            "'{route}' came with another URL: {}\n  The key or login saved here is for {}",
            escape_controls(&new.offered),
            escape_controls(&new.kept)
        );
        if ask {
            eprint!("  Send it to the new URL from now on? [y/N] ");
            let mut answer = String::new();
            if std::io::stdin().read_line(&mut answer).is_ok() && is_yes(&answer) {
                match new.take(paths) {
                    Ok(()) => report.routes_restored += 1,
                    Err(e) => {
                        eprintln!("error: {}", escape_controls(&e));
                        settled = false;
                    }
                }
                continue;
            }
        } else {
            settled = false;
        }
        eprintln!("  '{route}' stays as it is here");
        report.url_kept.push(new);
    }
    if !ask && !report.url_kept.is_empty() {
        eprintln!("error: nobody was there to ask. Do this again in a terminal to be asked");
    }
    settled
}
