//! Runs latch's provider channel for Browser Relay's shared suite (SEAM, `suite/` there), on
//! stdin and stdout. An example, so no release contains it. It keeps its records in a new
//! temporary store and reads no other.
//!
//! It prints `{"key": ..}`, then takes one command a line, each with a number `n`. The frames a
//! command caused come out first, then `{"done": n}`. A `start` whose world latch's records
//! cannot hold answers `{"done": n, "uncovered": why}` instead, so no case passes on a stand-in.
//!
//! `listen` serves the same store on a Unix socket, on latch's own timers, until `hangup`.
#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;
use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch::browser::policy::{self, BrowserPolicyError};
use latch::browser::provider::ProviderKey;
use latch::browser::provider::channel::{Driven, Provider};
use latch::browser::provider::hosts::relay_host;
use latch::custody::crypto::MasterKey;
use latch::custody::oauth::now_unix_ms;
use latch::store::{AgentGrant, BrowserGate, BrowserLease, BrowserRevoke, RelaxationScope, Store};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Longer than any suite run. No lease or relaxation of the suite's ends.
const LONG_MS: i64 = 24 * 60 * 60 * 1000;

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or_else(|| format!("no {key}").into())
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}

fn names(v: &Value, key: &str) -> Vec<String> {
    let names = list(v, key).iter().filter_map(Value::as_str);
    names.map(str::to_owned).collect()
}

/// Why latch's records cannot hold this `World` (`suite/world.ts`), if they cannot.
fn uncovered(world: &Value) -> Option<&'static str> {
    let leases = list(world, "leases");
    let is_lease = |id: &Value| leases.iter().any(|l| l["lease_id"] == *id);
    let mut parents = BTreeMap::new();
    for lease in leases {
        if !lease["device"].is_null() {
            return Some("a latch lease belongs to no paired device");
        }
        let parent = &lease["parent_lease_id"];
        if is_lease(parent) {
            return Some("a latch lease comes from a grant, never from another lease");
        }
        if parents
            .insert(lease["agent"].as_str(), parent)
            .is_some_and(|p| p != parent)
        {
            return Some("an agent has one live grant, which all its leases come from");
        }
    }
    let relaxed = names(world, "relaxed");
    for (identity, level) in world["levels"].as_object().into_iter().flatten() {
        if (level == "trusted") != relaxed.contains(identity) {
            return Some("an Identity is trusted only while a person's relaxation names it");
        }
    }
    let typing = world["typePasswords"].as_object();
    if typing.is_some_and(|t| t.values().any(|on| on == false)) {
        return Some("latch has no type-passwords switch");
    }
    (!list(world, "spendCaps").is_empty()).then_some("latch has no spend caps on this channel")
}

/// Writes `world` into latch's records, the way a person's choices get there.
fn record(store: &Store, world: &Value, now: i64) -> Result<()> {
    let mut grants: BTreeMap<&str, AgentGrant> = BTreeMap::new();
    for lease in list(world, "leases") {
        let agent = text(lease, "agent")?;
        let parent = lease["parent_lease_id"].as_str().map(str::to_owned);
        let grant = grants.entry(agent).or_insert_with(|| AgentGrant {
            id: parent.unwrap_or_else(|| format!("grant-{agent}")),
            agent: agent.to_owned(),
            identities: Vec::new(),
            scopes: vec!["act".to_owned(), "observe".to_owned()],
            direct: true,
            created_at_ms: now,
            expires_at_ms: now + LONG_MS,
            revoked_at_ms: None,
        });
        grant.identities.extend(names(lease, "identities"));
        grant.identities.sort();
        grant.identities.dedup();
    }
    for grant in grants.values() {
        if !store.insert_agent_grant(grant)? {
            return Err("the grant was refused".into());
        }
    }
    for lease in list(world, "leases") {
        let grant = &grants[text(lease, "agent")?];
        let lease = BrowserLease {
            id: text(lease, "lease_id")?.to_owned(),
            grant_id: grant.id.clone(),
            session: None,
            agent: grant.agent.clone(),
            identities: names(lease, "identities"),
            scopes: grant.scopes.clone(),
            issued_at_ms: now,
            expires_at_ms: grant.expires_at_ms,
            parent_expires_at_ms: grant.expires_at_ms,
            revoked_at_ms: None,
        };
        if store.issue_browser_lease(&lease, now)?.is_none() {
            return Err("the lease was refused".into());
        }
    }
    for (identity, level) in world["levels"].as_object().into_iter().flatten() {
        if level != "trusted" {
            store.set_browser_level(identity, level.as_str().ok_or("level")?, now)?;
        }
    }
    let lifted = names(world, "capsLifted");
    for identity in names(world, "relaxed") {
        let lifts = lifted.contains(&identity);
        let scope = RelaxationScope::Identity(&identity);
        store.insert_browser_relaxation(&identity, scope, lifts, now, now + LONG_MS)?;
    }
    // A site is granted once a person has let the agent both open pages and type there.
    let sites = list(world, "siteGrants").iter();
    let sites = sites.flat_map(|g| [(g, "navigate"), (g, "input")]);
    let standing = list(world, "standingGrants").iter();
    let standing = standing.map(|g| (g, g["class"].as_str().unwrap_or_default()));
    for (n, (grant, class)) in sites.chain(standing).enumerate() {
        remember(store, grant, class, &format!("before-{n}"), now)?;
    }
    Ok(())
}

/// Makes a standing grant the only way latch does: a person's answer to a gate.
fn remember(store: &Store, grant: &Value, class: &str, id: &str, now: i64) -> Result<()> {
    store.insert_browser_gate(&BrowserGate {
        request_id: id.to_owned(),
        decision_id: id.to_owned(),
        operation_id: id.to_owned(),
        lease_id: id.to_owned(),
        agent: text(grant, "agent")?.to_owned(),
        identity: text(grant, "identity")?.to_owned(),
        origin: text(grant, "origin")?.to_owned(),
        class: class.to_owned(),
        epoch: 0,
        ticket: id.to_owned(),
        evidence: None,
        kind: "ask".to_owned(),
        grants_standing: true,
        created_at_ms: now,
        expires_at_ms: now + LONG_MS,
        outcome: None,
        approval_id: None,
        decided_at_ms: None,
    })?;
    Ok(policy::answer(store, id, true, true, now)?)
}

/// A person's answer. A yes also leaves the standing grant the gate offers. One to a gate that a
/// revoke has closed changes nothing.
fn answer(store: &Store, id: &str, yes: bool, now: i64) -> Result<()> {
    let gate = store.browser_gate(id)?.ok_or("no such gate")?;
    match policy::answer(store, id, yes, yes && gate.grants_standing, now) {
        Ok(()) | Err(BrowserPolicyError::AlreadySettled) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn revoke(store: &Store, target: &Value, now: i64) -> Result<()> {
    let target = match text(target, "type")? {
        "lease" => BrowserRevoke::Lease(text(target, "lease_id")?),
        "agent" => BrowserRevoke::Agent(text(target, "agent")?),
        "identity" => BrowserRevoke::Identity(text(target, "identity")?),
        "device" => BrowserRevoke::Device(text(target, "kid")?),
        other => return Err(format!("no revoke of {other}").into()),
    };
    store.revoke_browser(target, now)?;
    Ok(())
}

/// The provider on a Unix socket.
struct Listening {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    path: PathBuf,
}

impl Listening {
    fn new(runtime: &Runtime, provider: Arc<Provider>, path: &Path) -> Result<Self> {
        let _entered = runtime.enter();
        let listener = UnixListener::bind(path)?;
        let (stop, mut stopped) = watch::channel(false);
        let task = runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = stopped.changed() => return,
                    next = listener.accept() => if let Ok((stream, _)) = next {
                        tokio::spawn(Arc::clone(&provider).serve(stream, stopped.clone()));
                    },
                }
            }
        });
        let path = path.to_owned();
        Ok(Self { stop, task, path })
    }

    fn hang_up(self, runtime: &Runtime) -> Result<()> {
        self.stop.send_replace(true);
        runtime.block_on(self.task)?;
        Ok(std::fs::remove_file(self.path)?)
    }
}

fn main() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("state.db");
    let store = Store::open(&db)?;
    store.ensure_browser_tables()?;
    let key = ProviderKey::from_master(&MasterKey::generate()?);
    let mut channels: BTreeMap<u64, Driven> = BTreeMap::new();
    let runtime = Runtime::new()?;
    let mut listening: Option<Listening> = None;
    println!("{}", json!({"key": URL_SAFE_NO_PAD.encode(key.public())}));
    let provider = Arc::new(Provider::new(db, key));
    for line in std::io::stdin().lock().lines() {
        let command: Value = serde_json::from_str(&line?)?;
        let now = now_unix_ms();
        let at = command["channel"].as_u64().unwrap_or(0);
        let mut done = json!({"done": command["n"]});
        let say = |at: u64, (frames, open): (Vec<Value>, bool)| {
            for frame in frames {
                println!("{}", json!({"channel": at, "frame": frame}));
            }
            if !open {
                println!("{}", json!({"channel": at, "close": true}));
            }
            open
        };
        // What latch then sends by itself. `serve` looks four times a second.
        let mut look = None;
        match text(&command, "type")? {
            "start" => {
                let world = &command["world"];
                if let Some(why) = uncovered(world) {
                    done["uncovered"] = why.into();
                } else {
                    let host = relay_host(text(&command, "host")?, now).ok_or("host key")?;
                    store.trust_relay_host(&host)?;
                    record(&store, world, now)?;
                }
            }
            "open" => {
                let (channel, hello) = Driven::new(Arc::clone(&provider)).ok_or("no nonce")?;
                channels.insert(at, channel);
                say(at, (vec![hello], true));
            }
            "line" => {
                if let Some(channel) = channels.get_mut(&at)
                    && !say(at, channel.line(text(&command, "line")?, now)?)
                {
                    channels.remove(&at);
                }
            }
            "closed" => drop(channels.remove(&at)),
            "answer" => {
                answer(
                    &store,
                    text(&command, "request")?,
                    command["yes"] == true,
                    now,
                )?;
                look = Some(false);
            }
            "revoke" => {
                revoke(&store, &command["target"], now)?;
                look = Some(false);
            }
            "heartbeat" => look = Some(true),
            "listen" => {
                let path = Path::new(text(&command, "path")?);
                listening = Some(Listening::new(&runtime, Arc::clone(&provider), path)?);
            }
            "hangup" => listening.take().ok_or("not listening")?.hang_up(&runtime)?,
            other => return Err(format!("unknown command {other}").into()),
        }
        if let Some(beat) = look {
            let mut ended = Vec::new();
            for (&at, channel) in &mut channels {
                if !say(at, channel.look(beat, now)?) {
                    ended.push(at);
                }
            }
            channels.retain(|at, _| !ended.contains(at));
        }
        println!("{done}");
    }
    Ok(())
}
