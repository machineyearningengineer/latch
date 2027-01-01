//! What `latch restore` and `latch receive` ask before a saved key or login goes to a new URL.

use url::Url;

use super::relay::person;
use crate::action_card::escape_controls;
use crate::config::{StatePaths, UserConfig};
use crate::custody::is_yes;
use crate::local_clone::LocalRestoreReport;

/// `url` as it is used, so that its host can't look like another one. One that can't be read goes
/// nowhere, and is shown with whatever is not plain ASCII escaped.
fn shown(url: &str) -> String {
    match Url::parse(url) {
        Ok(url) => escape_controls(url.as_str()),
        Err(_) => url.escape_default().to_string(),
    }
}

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
            shown(&new.offered),
            shown(&new.kept)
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
        let config = UserConfig::load(&paths.config_file);
        if config.is_ok_and(|config| config.routes.contains_key(&new.route)) {
            eprintln!("  '{route}' stays as it is here");
        } else {
            eprintln!("  '{route}' is left out, as the config here does not have it");
        }
        report.url_kept.push(new);
    }
    if !ask && !report.url_kept.is_empty() {
        eprintln!("error: nobody was there to ask. Do this again in a terminal to be asked");
    }
    settled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_shown_as_it_is_used() {
        for (came, said) in [
            // The first letter is Cyrillic.
            (
                "https://\u{430}pple.example/",
                "https://xn--pple-43d.example/",
            ),
            (
                "https://evil.example\\@old.example/",
                "https://evil.example/@old.example/",
            ),
            ("  https://new.example/a b  ", "https://new.example/a%20b"),
            (
                "https://new.example/\u{200f}\u{200e}\u{61c}\u{202e}",
                "https://new.example/%E2%80%8F%E2%80%8E%D8%9C%E2%80%AE",
            ),
            // These can't be read.
            (
                "https://old.example:\u{200f}x",
                "https://old.example:\\u{200f}x",
            ),
            ("old\u{1b}\\", "old\\u{1b}\\\\"),
        ] {
            assert_eq!(shown(came), said);
        }
        assert_eq!(
            escape_controls("a\u{200e}\u{200f}\u{61c}"),
            "a\\u{200e}\\u{200f}\\u{61c}"
        );
    }
}
