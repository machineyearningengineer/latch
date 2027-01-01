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
use serde::de::DeserializeOwned;
use serde_json::json;

use super::doctor::command_exists;
use super::{agents, browser};
use crate::browser::provider::hosts::relay_host;
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::new_url::ConfigLock;
use crate::custody::oauth::now_unix_ms;
use crate::daemon::inbox::{PORT, Settings};
use crate::process::{find_on_path, scrubbed_command};
use crate::store::Store;

const COMMAND: &str = "browser-relay";
const ROUTE: &str = "browser";
/// Relay's name for the browser it starts unless told otherwise.
const IDENTITY: &str = "default";
const GRANT_DAYS: i64 = 30;

/// What Relay needs of the person's session: its service, its paths and its test settings.
const SESSION_ENV: [&str; 8] = [
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_CONFIG_HOME",
    "BROWSER_RELAY_FULL",
    "BROWSER_RELAY_SHELL",
    "BROWSER_RELAY_PAIR_ORIGIN",
    "BROWSER_RELAY_AGENT",
    "BROWSER_RELAY_MOCK_KEYCHAIN",
];

/// Set where an agent runs the commands, even when it gives them a terminal. Relay has the same
/// list (`agentRuns` in its cli.ts). An agent that sets none is not known.
const AGENT_ENV: [&str; 9] = [
    brand::LEASE_ENV,
    "BROWSER_RELAY_AGENT",
    "CLAUDECODE",
    "CODEX_SANDBOX",
    "CODEX_THREAD_ID",
    "CURSOR_AGENT",
    "GEMINI_CLI",
    "OPENCODE",
    "AI_AGENT",
];

/// The one line `browser-relay up --latch KEY --check` writes: what is on, changing nothing.
#[derive(Deserialize)]
struct State {
    /// None until it first runs.
    host_key: Option<String>,
    origin: Option<String>,
    /// The action policy, this latch and a running service are all in place.
    on: bool,
    /// What a run would turn on, in Relay's words, and the commands that undo it. A viewer that
    /// is not open yet is here too, and does not count for `on`.
    does: Vec<String>,
    undo: Vec<String>,
}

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
pub(super) fn person() -> bool {
    let agent = AGENT_ENV.iter().any(|key| std::env::var_os(key).is_some());
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal() && !agent
}

/// What is on before this run.
struct Now {
    relay: State,
    /// Relay's key is pinned here.
    trusted: bool,
    /// The agents' server has the browser, and its command is still there.
    routed: bool,
}

/// What Relay says is on, which changes nothing.
fn check(program: &Path, key: &str, quiet: bool) -> Result<State, String> {
    ask(program, &["up", "--latch", key, "--check"], quiet)
}

/// Whether Relay works without latch and has no route here, which is how the person has it. One
/// that is on leaves its decisions to latch, so there a missing route is a fault.
fn on_its_own(relay: &State, config: &UserConfig) -> bool {
    !relay.on && !config.routes.values().any(|route| route.lease_channel)
}

impl Now {
    fn find(store: &Store, config: &UserConfig, relay: State) -> Result<Self, String> {
        let mut trusted = false;
        if let Some(host) = relay.host_key.as_deref().and_then(|k| relay_host(k, 0)) {
            let known = store.relay_host(&host.kid).map_err(|e| e.to_string())?;
            trusted = known.is_some();
            if store.device_revoked(&host.kid).map_err(|e| e.to_string())? {
                return Err(format!(
                    "this machine's Browser Relay was untrusted, and its key {} stays so. To use it again, give it a new key: {COMMAND} down, rm ~/.browser-relay/host.key, then: latch up --setup",
                    host.kid
                ));
            }
        }
        let routed = routed(config);
        Ok(Self {
            relay,
            trusted,
            routed,
        })
    }

    const fn on(&self) -> bool {
        self.relay.on && self.trusted && self.routed
    }
}

/// Whether a route has Relay, and its command is still there.
fn routed(config: &UserConfig) -> bool {
    config.routes.values().any(|route| {
        let command = route.command.as_deref();
        route.lease_channel && command.is_none_or(command_exists)
    })
}

/// What this run is about to turn on, for whom, and how to undo it, or `None` if it turns nothing
/// on. `before` are the agents that have a grant already, with the days it has left: they get in
/// once this is on. `config` is where the route is.
fn notice(now: &Now, new: &[&str], before: &[(String, i64)], config: &Path) -> Option<String> {
    let mut does = now.relay.does.clone();
    let mut undo: Vec<String> = new
        .iter()
        .map(|a| format!("latch browser revoke agent {a}"))
        .collect();
    undo.extend(now.relay.undo.iter().cloned());
    if !(now.trusted && now.routed) {
        does.push("let agents reach this browser through latch".to_owned());
        undo.push(format!(
            "remove its route ({ROUTE}) from {}, then: latch up --restart",
            config.display()
        ));
    }
    if !new.is_empty() {
        let agents = new.join(", ");
        does.push(format!(
            "give these agents access to this browser for {GRANT_DAYS} days: {agents}"
        ));
    }
    if !now.on() && !before.is_empty() {
        let agents: Vec<String> = before
            .iter()
            .map(|(agent, days)| {
                let s = if *days == 1 { "" } else { "s" };
                format!("{agent} ({days} day{s} left)")
            })
            .collect();
        does.push(format!(
            "let in the agents you gave access before: {}",
            agents.join(", ")
        ));
    } else if !now.on() && new.is_empty() {
        does.push("give no agent access yet, as there is none to add".to_owned());
    }
    (!does.is_empty()).then(|| {
        format!(
            "\nBROWSER CONTROL\nThis is about to:\n  {}\nTo undo it:\n  {}\n\n",
            does.join("\n  "),
            undo.join("\n  ")
        )
    })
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
    let config = UserConfig::load(&paths.config_file).map_err(|e| text(&e))?;
    let name = config.routes.iter().find(|(_, route)| route.lease_channel);
    let name = name.map(|(name, _)| name.clone());
    let key = browser::key(paths, &store).map_err(|e| text(&e))?;
    let relay = check(program, &key, false)?;
    if on_its_own(&relay, &config) && !person() {
        browser.lines.push(Ok(ON_ITS_OWN.to_owned()));
        return Ok(());
    }
    if name.is_none() && config.routes.contains_key(ROUTE) {
        return Err(name_taken(paths));
    }
    let at = now_unix_ms();
    let now = Now::find(&store, &config, relay)?;
    let (new, ended) = agents(&store, &agents::here(home), at).map_err(|e| text(&e))?;
    if !person() {
        if !now.on() || !new.is_empty() {
            let what = if now.on() {
                format!("{} may not use the browser yet", new.join(", "))
            } else {
                "browser control is not turned on".to_owned()
            };
            return Err(format!(
                "{what}, as a person has to read what that does first. In a terminal, run: latch up --setup"
            ));
        }
        // Relay's part needs a person too, and nothing of latch's is left to do.
        browser.say(ended);
        let view = view(paths, now.relay.origin.as_deref());
        browser.lines.extend(view.map(|_| Err(NO_LINK.to_owned())));
        return Ok(());
    }
    let before = store.list_agent_grants(at).map_err(|e| text(&e))?;
    let before: Vec<_> = before
        .into_iter()
        .filter(|grant| grant.covers(IDENTITY))
        .map(|grant| {
            let days = (grant.expires_at_ms - at + browser::DAY_MS - 1) / browser::DAY_MS;
            (grant.agent, days)
        })
        .collect();
    if let Some(notice) = notice(&now, &new, &before, &paths.config_file) {
        // Before the first change. If it cannot be shown, there is none.
        std::io::stderr()
            .write_all(notice.as_bytes())
            .map_err(|e| {
                format!("browser control is not turned on, as this cannot be shown: {e}")
            })?;
    }
    let answer: Answer = ask(program, &["up", "--latch", &key], false)?;
    let host = relay_host(&answer.host_key, at)
        .ok_or("Browser Relay gave no usable key. Update it, then run: latch up --setup")?;
    let take = || -> Result<(), String> {
        store.trust_relay_host(&host).map_err(|e| text(&e))?;
        for agent in new {
            let grant = browser::grant_for(agent, IDENTITY, GRANT_DAYS, at);
            store.insert_agent_grant(&grant).map_err(|e| text(&e))?;
        }
        if now.routed {
            return Ok(());
        }
        // Last, so a run that fails before it is a run that starts over.
        save_route(paths, program)
    };
    take().map_err(|e| {
        format!(
            "{e}. Browser Relay already leaves its decisions to latch. To finish, run: latch up --setup"
        )
    })?;

    browser.say(ended);
    let view = view(paths, answer.origin.as_deref());
    browser.lines.extend(view.map(Err));
    if answer.restart {
        browser.lines.push(Err(format!(
            "restart it to finish, which closes its tabs: {COMMAND} down, then: latch up --setup"
        )));
    }
    // Only a link to the viewer the inbox opens too, which is on this machine.
    let viewer = Settings::load(&paths.root).ok().flatten();
    let viewer = viewer.and_then(|settings| settings.viewer);
    browser.pair = answer.pair.filter(|link| {
        viewer.is_some()
            && viewer == answer.origin
            && viewer.is_some_and(|viewer| link.starts_with(&format!("{viewer}/#")))
    });
    Ok(())
}

fn name_taken(paths: &StatePaths) -> String {
    format!(
        "not set up: {} already has a route named {ROUTE}. Rename it, then run: latch up --setup",
        paths.config_file.display()
    )
}

/// Adds Relay's route, or gives it the command it has now if its own is gone. Looks again at what is
/// there: the person may have taken their time.
fn save_route(paths: &StatePaths, program: &Path) -> Result<(), String> {
    let _lock = ConfigLock::take(paths).map_err(|e| e.to_string())?;
    let mut config = UserConfig::load(&paths.config_file).map_err(|e| e.to_string())?;
    if routed(&config) {
        return Ok(());
    }
    let taken = config.routes.contains_key(ROUTE);
    match config.routes.values_mut().find(|route| route.lease_channel) {
        // Its command is gone; the rest is the person's.
        Some(route) => route.command = Some(program.display().to_string()),
        None if taken => return Err(name_taken(paths)),
        None => {
            config.routes.insert(ROUTE.to_owned(), route(program)?);
        }
    }
    config.save(&paths.config_file).map_err(|e| e.to_string())
}

/// Runs Relay and reads its one line. The person reads the rest, unless `quiet`.
fn ask<T: DeserializeOwned>(program: &Path, args: &[&str], quiet: bool) -> Result<T, String> {
    let env = SESSION_ENV
        .iter()
        .filter_map(|&key| Some((key, std::env::var_os(key)?)));
    let out = scrubbed_command(program, env)
        .map_err(|e| e.to_string())?
        .args(args)
        .stdin(if quiet {
            Stdio::null()
        } else {
            Stdio::inherit()
        })
        .stderr(if quiet {
            Stdio::null()
        } else {
            Stdio::inherit()
        })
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

/// See [`on_its_own`].
const ON_ITS_OWN: &str = "Browser Relay is not behind latch. To let agents use its browser through latch, a person has to read what that does first. In a terminal, run: latch up --setup";

/// The viewer's address is not this machine's, as after a new name, or not taken up yet.
const NO_LINK: &str =
    "steps only you can do have no link to the viewer. In a terminal, run: latch up --setup";

/// Links human steps to the viewer when it is where Tailscale serves it on this machine.
/// Returns what the person has to do otherwise.
fn view(paths: &StatePaths, origin: Option<&str>) -> Option<String> {
    let by_hand = format!(
        "steps only you can do have no link. Set \"viewer\" in {} to the viewer's https address",
        paths.root.join("inbox.json").display()
    );
    let mut settings = Settings::load(&paths.root).ok()??;
    if settings.viewer.is_some() {
        return None;
    }
    let here = settings.origin.strip_suffix(&format!(":{PORT}"));
    match (origin, here) {
        (Some(origin), Some(here)) if settings.served && origin == here => {
            settings.viewer = Some(origin.to_owned());
            settings.save(&paths.root).err()
        }
        _ => Some(by_hand),
    }
}

/// For `latch doctor`: Browser Relay is here, but agents do not reach it through latch. A note if
/// it is [`on_its_own`], and otherwise an error, also if it does not say.
pub(super) fn missing(paths: &StatePaths) -> Option<Result<String, String>> {
    let program = find_on_path(COMMAND)?;
    let config = UserConfig::load(&paths.config_file).ok()?;
    let store = Store::open(&paths.db_file).ok()?;
    store.ensure_browser_tables().ok()?;
    let key = browser::key(paths, &store).ok()?;
    let relay = check(&program, &key, true);
    if relay.as_ref().is_ok_and(|relay| on_its_own(relay, &config)) {
        return Some(Ok(ON_ITS_OWN.to_owned()));
    }
    match relay.and_then(|relay| Now::find(&store, &config, relay)) {
        Ok(now) if now.on() => {
            let settings = Settings::load(&paths.root).ok()??;
            let unlinked = settings.served && settings.viewer.is_none();
            (unlinked && now.relay.origin.is_some()).then(|| Err(NO_LINK.to_owned()))
        }
        Err(e) => Some(Err(format!("Browser Relay is installed, but {e}"))),
        Ok(_) => Some(Err(
            "Browser Relay is installed, but agents do not reach it through latch (in a terminal, run: latch up --setup)"
                .to_owned(),
        )),
    }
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

    /// As with a route the person adds while they read what this turns on.
    #[test]
    fn a_route_whose_command_is_there_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), None);
        paths.ensure_dirs().unwrap();
        let own = dir.path().join("own-relay");
        std::fs::write(&own, "").unwrap();
        save_route(&paths, &own).unwrap();
        let before = std::fs::read_to_string(&paths.config_file).unwrap();
        save_route(&paths, Path::new("/opt/browser-relay")).unwrap();
        let after = std::fs::read_to_string(&paths.config_file).unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn the_route_waits_for_a_command_that_changes_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), None);
        paths.ensure_dirs().unwrap();
        let lock = ConfigLock::take(&paths).unwrap();
        std::thread::scope(|scope| {
            let saving = scope.spawn(|| save_route(&paths, Path::new("/opt/browser-relay")));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!saving.is_finished(), "it did not wait");
            let other = "[routes.other]\nkind = \"http\"\nurl = \"https://other.example\"\n";
            std::fs::write(&paths.config_file, other).unwrap();
            drop(lock);
            saving.join().unwrap().unwrap();
        });
        let now = UserConfig::load(&paths.config_file).unwrap();
        assert!(now.routes.contains_key("other") && now.routes.contains_key(ROUTE));
    }

    /// Another command may add a route of that name while the person reads.
    #[test]
    fn a_route_of_the_same_name_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().join("s"), None);
        paths.ensure_dirs().unwrap();
        let own = "[routes.browser]\nkind = \"http\"\nurl = \"https://own.example\"\n";
        std::fs::write(&paths.config_file, own).unwrap();
        let said = save_route(&paths, Path::new("/opt/browser-relay")).unwrap_err();
        assert!(said.contains("already has a route named browser"), "{said}");
        assert_eq!(std::fs::read_to_string(&paths.config_file).unwrap(), own);
        // Its own route gets the command it has now.
        std::fs::write(&paths.config_file, "").unwrap();
        for program in ["/opt/browser-relay", "/usr/bin/browser-relay"] {
            save_route(&paths, Path::new(program)).unwrap();
            let now = UserConfig::load(&paths.config_file).unwrap();
            assert_eq!(now.routes[ROUTE].command.as_deref(), Some(program));
        }
    }

    fn now(on: bool, does: &[&str], undo: &[&str]) -> Now {
        let text = |lines: &[&str]| lines.iter().map(|&l| l.to_owned()).collect();
        let relay = State {
            host_key: None,
            origin: None,
            on,
            does: text(does),
            undo: text(undo),
        };
        Now {
            relay,
            trusted: on,
            routed: on,
        }
    }

    #[test]
    fn the_notice_says_what_changes_for_whom_and_how_to_undo_it() {
        let config = Path::new("/c.toml");
        let before = [("codex".to_owned(), 12), ("own".to_owned(), 1)];
        let off = now(false, &["turn on the policy"], &["policy off"]);
        let all = notice(&off, &["cursor"], &before, config).unwrap();
        for part in [
            "about to:\n  turn on the policy\n  let agents reach this browser through latch\n",
            "for 30 days: cursor\n",
            "gave access before: codex (12 days left), own (1 day left)\n",
            "To undo it:\n  latch browser revoke agent cursor\n  policy off\n  remove its route (browser) from /c.toml",
        ] {
            assert!(all.contains(part), "no '{part}' in: {all}");
        }
        assert!(!all.contains("no agent access yet"), "{all}");
        let none = notice(&off, &[], &[], config).unwrap();
        assert!(none.contains("no agent access yet"), "{none}");

        let on = now(true, &[], &[]);
        assert_eq!(notice(&on, &[], &before, config), None);
        let one = notice(&on, &["cursor"], &before, config).unwrap();
        assert!(one.contains("about to:\n  give these"), "{one}");
        assert!(!one.contains("codex"), "{one}");
        // Only the viewer is not open yet.
        let viewer = now(true, &["open its viewer"], &["close it"]);
        let viewer = notice(&viewer, &[], &before, config).unwrap();
        assert!(
            viewer.contains("about to:\n  open its viewer\nTo undo it:\n  close it\n"),
            "{viewer}"
        );
    }
}
