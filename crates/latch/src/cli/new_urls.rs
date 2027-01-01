//! What `latch restore`, `latch receive` and `latch import` ask before a saved key or login goes to a
//! new URL.

use latch_kernel::brand::APP_NAME;

use super::relay::person;
use crate::action_card::escape_controls;
use crate::config::{StatePaths, UserConfig};
use crate::custody::is_yes;
use crate::custody::new_url::{NewUrl, reload_daemon, same_url, shown};

/// Asks about each route whose saved key or login would go to a new URL. A yes takes the route as it
/// came, out of `kept`, and counts it in `taken`. False if nobody was there to ask, if one could not
/// be read or taken, or if the daemon could not load it.
pub(super) fn ask(
    paths: &StatePaths,
    kept: &mut Vec<NewUrl>,
    taken: &mut usize,
    as_json: bool,
) -> bool {
    let ask = !as_json && person();
    let mut settled = true;
    let mut unasked = false;
    for new in std::mem::take(kept) {
        // A route and its URL are another machine's words.
        let route = escape_controls(&new.route);
        let (offered, own) = (shown(&new.offered), shown(&new.kept));
        let unread = "one that can't be read";
        eprintln!(
            "'{route}' came with another URL: {}\n  The key or login saved here is for {}",
            offered.as_deref().unwrap_or(unread),
            own.as_deref().unwrap_or(unread)
        );
        if offered.is_some() && offered == own && !same_url(&new.offered, &new.kept) {
            eprintln!("  They differ in a part that is not shown");
        }
        if offered.is_none() {
            // Nothing can be sent there, so there is nothing to ask.
            settled = false;
        } else if ask {
            eprint!("  Send it to the new URL from now on? [y/N] ");
            let mut answer = String::new();
            if std::io::stdin().read_line(&mut answer).is_ok() && is_yes(&answer) {
                if let Err(e) = new.take(paths) {
                    eprintln!("error: {}", escape_controls(&e));
                    settled = false;
                    kept.push(new);
                    continue;
                }
                *taken += 1;
                if let Err(why) = reload_daemon(paths) {
                    let why = escape_controls(&why);
                    eprintln!(
                        "error: the running daemon still uses the old URL of '{route}' ({why}). Run: {APP_NAME} up --restart"
                    );
                    settled = false;
                }
                continue;
            }
        } else {
            settled = false;
            unasked = true;
        }
        match UserConfig::load(&paths.config_file) {
            Ok(config) if config.routes.contains_key(&new.route) => {
                eprintln!("  '{route}' stays as it is here");
            }
            Ok(_) => {
                eprintln!("  '{route}' is left out, as the config here does not have it");
            }
            Err(_) => eprintln!("  '{route}' was not changed. The config here can't be read"),
        }
        kept.push(new);
    }
    if unasked {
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
        ] {
            assert_eq!(shown(came).as_deref(), Some(said));
        }
        for came in [
            "https://old.example:\u{200f}x",
            "old\u{1b}\\",
            "https://",
            "mailto:a",
        ] {
            assert_eq!(shown(came), None, "{came}");
        }
        assert_eq!(
            escape_controls("a\u{200e}\u{200f}\u{61c}"),
            "a\\u{200e}\\u{200f}\\u{61c}"
        );
    }
}
