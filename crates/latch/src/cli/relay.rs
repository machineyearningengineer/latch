//! Browser Relay's part of `latch up --setup`: the agents get a browser through latch's one MCP
//! server, latch decides what they may do in it, and the phone that pairs with the inbox can
//! open the viewer too. Without Browser Relay installed there is nothing to do.
//!
//! Running setup is the person's yes to this, so it first says what it is about to turn on and how
//! to undo it. Where nobody can read that, nothing is turned on.
//!
//! Relay changes its own settings (`browser-relay up --latch <key>`), under the same rule. latch
//! takes from its answer the host's key, which it trusts because this command
//! ran it here, and never an address: the viewer's is this machine's own Tailscale name (SEAM C4).

use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::process::Stdio;

use latch_kernel::{RouteKey, brand};
use serde::Deserialize;
use serde_json::json;

use super::{agents, browser};
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::oauth::now_unix_ms;
use crate::daemon::inbox::{PORT, Settings};
use crate::process::{find_on_path, scrubbed_command};
use crate::provider::hosts::relay_host;
use crate::store::Store;

const COMMAND: &str = "browser-relay";
const ROUTE: &str = "browser";
/// Relay's name for the browser it starts unless told otherwise.
const IDENTITY: &str = "default";
const GRANT_DAYS: i64 = 30;

/// What Relay needs of the person's session: its service, its paths and its test settings.
const SESSION_ENV: [&str; 6] = [
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CONFIG_HOME",
    "BROWSER_RELAY_FULL",
    "BROWSER_RELAY_AGENT",
    "BROWSER_RELAY_MOCK_KEYCHAIN",
];

/// Set where an agent runs the commands, even when it gives them a terminal.
const AGENT_ENV: [&str; 6] = [
    brand::LEASE_ENV,
    "BROWSER_RELAY_AGENT",
    "CLAUDECODE",
    "CODEX_SANDBOX",
    "CODEX_THREAD_ID",
    "CURSOR_AGENT",
];

/// The one line `browser-relay up --latch` writes to its standard output.
#[derive(Deserialize)]
struct Answer {
    host_key: String,
    origin: Option<String>,
    /// A one-use link that pairs a device with the viewer, while none is paired.
    pair: Option<String>,
    restart: bool,
}

/// What setup says of the browser, and the link that pairs the phone with the viewer.
#[derive(Default)]
pub(super) struct Browser {
    pub(super) lines: Vec<Result<String, String>>,
    pub(super) pair: Option<String>,
}

impl Browser {
    /// The browser is in place. `ended` are the agents whose access ended or was taken away.
    fn say(&mut self, ended: Vec<&str>) {
        self.lines
            .push(Ok("Browser Relay, through latch".to_owned()));
        for agent in ended {
            self.lines.push(Ok(format!(
                "{agent} may not use it any more. To allow it: latch browser grant {agent} --identity {IDENTITY}"
            )));
        }
    }
}

/// Whether a person is at a terminal and reads what this says.
fn person() -> bool {
    let agent = AGENT_ENV.iter().any(|key| std::env::var_os(key).is_some());
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal() && !agent
}

/// What this run is about to turn on, for whom, and how to undo it.
fn notice(first: bool, new: &[&str]) -> String {
    let mut does = Vec::new();
    let mut undo = Vec::new();
    if first {
        does.push(
            "turn on Browser Relay's action policy, so a risky step in this browser waits for your yes"
                .to_owned(),
        );
        does.push("put latch in charge of what agents can do in this browser".to_owned());
    }
    if new.is_empty() {
        does.push("give no agent access yet, as there is none to add".to_owned());
    } else {
        let agents = new.join(", ");
        does.push(format!(
            "give these agents access to this browser for {GRANT_DAYS} days: {agents}"
        ));
        undo.extend(
            new.iter()
                .map(|a| format!("latch browser revoke agent {a}")),
        );
    }
    if first {
        undo.push(format!("{COMMAND} latch off"));
        undo.push(format!("{COMMAND} policy off"));
    }
    format!(
        "\nBROWSER CONTROL\nThis is about to:\n  {}\nTo undo it, run:\n  {}\n\n",
        does.join("\n  "),
        undo.join("\n  ")
    )
}

/// Puts Browser Relay behind latch. `None` when it is not installed.
pub(super) fn set_up(paths: &StatePaths, home: &Path) -> Option<Browser> {
    let program = find_on_path(COMMAND)?;
    let mut browser = Browser::default();
    let done = join(paths, home, &program, &mut browser);
    browser.lines.extend(done.err().map(Err));
    Some(browser)
}

fn join(
    paths: &StatePaths,
    home: &Path,
    program: &Path,
    browser: &mut Browser,
) -> Result<(), String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let store = Store::open(&paths.db_file).map_err(|e| text(&e))?;
    store.ensure_browser_tables().map_err(|e| text(&e))?;
    let mut config = UserConfig::load(&paths.config_file).map_err(|e| text(&e))?;
    let ours = config.routes.values().any(|route| route.lease_channel);
    if !ours && config.routes.contains_key(ROUTE) {
        return Err(format!(
            "not set up: {} already has a route named {ROUTE}. Rename it, then run: latch up --setup",
            paths.config_file.display()
        ));
    }
    let now = now_unix_ms();
    let first = !ours || store.relay_hosts().map_err(|e| text(&e))?.is_empty();
    let (new, ended) = agents(&store, &agents::here(home), now).map_err(|e| text(&e))?;
    let adds = first || !new.is_empty();
    if !person() {
        if adds {
            let what = if first {
                "browser control is not turned on".to_owned()
            } else {
                format!("{} may not use the browser yet", new.join(", "))
            };
            return Err(format!(
                "{what}, as a person has to read what that does first. In a terminal, run: latch up --setup"
            ));
        }
        // Relay's part needs a person too, and nothing of latch's is left to do.
        browser.say(ended);
        return Ok(());
    }
    if adds {
        // Before the first change. If it cannot be shown, there is none.
        std::io::stderr()
            .write_all(notice(first, &new).as_bytes())
            .map_err(|e| {
                format!("browser control is not turned on, as this cannot be shown: {e}")
            })?;
    }
    let key = browser::key(paths, &store).map_err(|e| text(&e))?;
    let answer = ask(program, &key)?;

    let host = relay_host(&answer.host_key, now)
        .ok_or("Browser Relay gave no usable key. Update it, then run: latch up --setup")?;
    store.trust_relay_host(&host).map_err(|e| text(&e))?;
    for agent in new {
        let grant = browser::grant_for(agent, IDENTITY, GRANT_DAYS, now);
        store.insert_agent_grant(&grant).map_err(|e| text(&e))?;
    }
    // Last, so a run that fails before it is a run that starts over.
    if !ours {
        config.routes.insert(ROUTE.to_owned(), route(program)?);
        config.save(&paths.config_file).map_err(|e| text(&e))?;
    }

    browser.say(ended);
    browser.lines.extend(view(paths, &answer).map(Err));
    if answer.restart {
        browser.lines.push(Err(format!(
            "restart it to finish, which closes its tabs: {COMMAND} down, then: latch up --setup"
        )));
    }
    browser.pair = answer.pair.filter(|link| {
        let viewer = answer.origin.as_deref().unwrap_or_default();
        viewer.starts_with("https://") && link.starts_with(&format!("{viewer}/#"))
    });
    Ok(())
}

/// Has Relay hand its decisions to latch. The person reads what it says; latch reads its answer.
fn ask(program: &Path, key: &str) -> Result<Answer, String> {
    let env = SESSION_ENV
        .iter()
        .filter_map(|&key| Some((key, std::env::var_os(key)?)));
    let out = scrubbed_command(program, env)
        .map_err(|e| e.to_string())?
        .args(["up", "--latch", key])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("Browser Relay did not start: {e}"))?;
    let said = String::from_utf8_lossy(&out.stdout);
    let answer = said.lines().last().map(serde_json::from_str);
    match answer {
        Some(Ok(answer)) if out.status.success() => Ok(answer),
        _ => Err(format!(
            "not set up, as {COMMAND} up --latch did not work. If it is an older version, update it. Then run: latch up --setup"
        )),
    }
}

fn route(program: &Path) -> Result<RouteConfig, String> {
    RouteKey::parse(ROUTE).map_err(|e| e.to_string())?;
    serde_json::from_value(json!({
        "kind": "stdio",
        "lifecycle": "keep-alive",
        "command": program,
        "args": ["mcp"],
        "lease_channel": true,
        // Relay asks latch about each step, so latch's own gate on the tool would ask twice.
        "allow_destructive": true,
        // A step that waits for the person: ten minutes, and Relay's own minute to answer.
        "silence_secs": 660,
    }))
    .map_err(|e| e.to_string())
}

/// The agents to let in, which never had a grant, and those whose grant ended or was taken away:
/// that stands.
fn agents(
    store: &Store,
    agents: &[&'static str],
    now: i64,
) -> Result<(Vec<&'static str>, Vec<&'static str>), crate::store::StoreError> {
    let (mut new, mut ended) = (Vec::new(), Vec::new());
    for &agent in agents {
        match store.agent_grant(agent)? {
            Some(grant) if grant.live(now) => {}
            Some(_) => ended.push(agent),
            None => new.push(agent),
        }
    }
    Ok((new, ended))
}

/// Links human steps to the viewer when it is where Tailscale serves it on this machine.
/// Returns what the person has to do otherwise.
fn view(paths: &StatePaths, answer: &Answer) -> Option<String> {
    let by_hand = format!(
        "steps only you can do have no link. Set \"viewer\" in {} to the viewer's https address",
        paths.root.join("inbox.json").display()
    );
    let mut settings = Settings::load(&paths.root).ok()??;
    if settings.viewer.is_some() {
        return None;
    }
    let here = settings.origin.strip_suffix(&format!(":{PORT}"));
    match (&answer.origin, here) {
        (Some(origin), Some(here)) if settings.served && origin == here => {
            settings.viewer = Some(origin.clone());
            settings.save(&paths.root).err()
        }
        _ => Some(by_hand),
    }
}

/// For `latch doctor`: Browser Relay is here, but agents do not reach it through latch.
pub(super) fn missing(paths: &StatePaths) -> Option<String> {
    find_on_path(COMMAND)?;
    let config = UserConfig::load(&paths.config_file).ok()?;
    let store = Store::open(&paths.db_file).ok()?;
    store.ensure_browser_tables().ok()?;
    let route = config.routes.values().any(|route| route.lease_channel);
    let trusted = !store.relay_hosts().ok()?.is_empty();
    (!route || !trusted).then(|| {
        "Browser Relay is installed, but agents do not reach it through latch (in a terminal, run: latch up --setup)"
            .to_owned()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::store::BrowserRevoke;

    #[test]
    fn the_route_loads_and_a_revoked_agent_stays_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = UserConfig::default();
        config.routes.insert(
            ROUTE.to_owned(),
            route(Path::new("/opt/browser-relay")).unwrap(),
        );
        config.save(&path).unwrap();
        let route = &UserConfig::load(&path).unwrap().routes[ROUTE];
        assert!(route.lease_channel && route.allow_destructive);

        let store = Store::open_in_memory().unwrap();
        store.ensure_browser_tables().unwrap();
        let both = ["codex", "cursor"];
        assert_eq!(agents(&store, &both, 1).unwrap(), (both.to_vec(), vec![]));
        for agent in both {
            let grant = browser::grant_for(agent, IDENTITY, GRANT_DAYS, 1);
            store.insert_agent_grant(&grant).unwrap();
        }
        assert_eq!(agents(&store, &both, 2).unwrap(), (vec![], vec![]));
        store
            .revoke_browser(BrowserRevoke::Agent("codex"), 3)
            .unwrap();
        assert_eq!(agents(&store, &both, 4).unwrap(), (vec![], vec!["codex"]));
    }

    #[test]
    fn the_notice_says_what_changes_for_whom_and_how_to_undo_it() {
        let all = notice(true, &["codex", "cursor"]);
        for part in [
            "turn on Browser Relay's action policy",
            "put latch in charge of what agents can do in this browser",
            "for 30 days: codex, cursor\n",
            "latch browser revoke agent codex\n",
            "latch browser revoke agent cursor\n",
            "browser-relay latch off\n",
            "browser-relay policy off\n",
        ] {
            assert!(all.contains(part), "no '{part}' in: {all}");
        }
        let one = notice(false, &["cursor"]);
        assert!(one.contains("for 30 days: cursor\n"), "{one}");
        assert!(!one.contains("policy"), "{one}");
        assert!(notice(true, &[]).contains("no agent access yet"));
    }
}
