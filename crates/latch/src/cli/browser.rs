//! `latch browser`: what a person lets an agent do in browsers, which relay hosts may ask latch,
//! and cutting either off.

use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use uuid::Uuid;

use super::hub::resolve_hub_state_dir;
use crate::config::StatePaths;
use crate::custody::crypto::load_or_create_master_key;
use crate::custody::oauth::now_unix_ms;
use crate::pipe::mcp::session::valid_agent;
use crate::process::ensure_not_inside_lease;
use crate::provider::{ProviderKey, hosts::relay_host};
use crate::store::{AgentGrant, BrowserRevoke, Store, identity_prefix};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const DEFAULT_DAYS: i64 = 30;
const MAX_DAYS: i64 = 365;
/// The most Identities a signed lease can name (`seam/v1`), so the most a grant does.
const MAX_IDENTITIES: usize = 64;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn command(args: &[String], hub: bool) -> ExitCode {
    match run(args, hub) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String], hub: bool) -> Result<()> {
    ensure_not_inside_lease()?;
    let paths = if hub {
        StatePaths::from_root(resolve_hub_state_dir(args), None)
    } else {
        StatePaths::resolve()?
    };
    let db = &paths.db_file;
    let mut rest: Vec<&str> = Vec::new();
    let mut it = args.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        if hub && arg == "--state-dir" {
            it.next().ok_or("missing state directory")?;
        } else {
            rest.push(arg);
        }
    }
    let now = now_unix_ms();
    match rest.as_slice() {
        [] => list(&open(db)?, now),
        ["grant", agent, options @ ..] => {
            let grant = parse_grant(agent, options, now)?;
            if !open(db)?.insert_agent_grant(&grant)? {
                return Err(format!(
                    "{agent} already has a grant. Revoke it first: latch{} browser revoke agent {agent}",
                    if hub { " hub" } else { "" }
                )
                .into());
            }
            println!("granted {}", grant.id);
            if grant.identities.iter().any(|i| identity_prefix(i).is_some()) {
                println!("{agent} may use {}", identities(&grant));
            }
            Ok(())
        }
        ["revoke", kind, name] => {
            let target = match *kind {
                "lease" => BrowserRevoke::Lease(name),
                "agent" if valid_agent(name) => BrowserRevoke::Agent(name),
                "identity" if valid_identity(name) => BrowserRevoke::Identity(name),
                "agent" | "identity" => return Err(format!("invalid {kind} name '{name}'").into()),
                _ => return Err(format!("cannot revoke a '{kind}'").into()),
            };
            if matches!(target, BrowserRevoke::Lease(_)) && !valid_id(name) {
                return Err(format!("invalid lease or grant ID '{name}'").into());
            }
            let revoked = open(db)?.revoke_browser(target, now)?;
            println!(
                "revoked {kind} {name}: {} live grants and leases",
                revoked.cut
            );
            for (agent, prefix) in revoked.prefixes {
                println!(
                    "removed {prefix} from {agent}'s grant; its leases for other Identities it \
                     covered can last up to an hour"
                );
            }
            Ok(())
        }
        // A Hub does not answer relay hosts yet.
        ["key"] if !hub => {
            println!("{}", key(&paths, &open(db)?)?);
            Ok(())
        }
        ["trust", key] if !hub => {
            let host = relay_host(key, now).ok_or("not a relay host's public key")?;
            let added = open(db)?.trust_relay_host(&host)?;
            println!(
                "{} {}",
                if added { "trusted" } else { "already trusted" },
                host.kid
            );
            Ok(())
        }
        ["untrust", kid] if !hub => {
            let store = open(db)?;
            if store.relay_host(kid)?.is_none() {
                return Err(format!("no trusted relay host has key ID '{kid}'").into());
            }
            store.revoke_browser(BrowserRevoke::Device(kid), now)?;
            println!("no longer trusted: {kid}");
            Ok(())
        }
        _ => Err(
            "usage: browser [grant <agent> --identity <a,b,prefix*> [--observe] [--direct] [--days <n>] \
             | revoke <lease|agent|identity> <name> | key | trust <relay host public key> \
             | untrust <key ID>]"
                .into(),
        ),
    }
}

/// The key a relay host knows latch by.
pub(super) fn key(paths: &StatePaths, store: &Store) -> Result<String> {
    let key_file = paths.master_key_override.as_deref();
    let master = load_or_create_master_key(&paths.root, key_file)?;
    store.verify_or_seed_master_key(&master)?;
    Ok(URL_SAFE_NO_PAD.encode(ProviderKey::from_master(&master).public()))
}

/// Acting and observing on one Identity, for an agent latch starts the browser for.
pub(super) fn grant_for(agent: &str, identity: &str, days: i64, now: i64) -> AgentGrant {
    AgentGrant {
        id: Uuid::now_v7().simple().to_string(),
        agent: agent.to_owned(),
        identities: vec![identity.to_owned()],
        scopes: vec!["act".to_owned(), "observe".to_owned()],
        direct: false,
        created_at_ms: now,
        expires_at_ms: now + days * DAY_MS,
        revoked_at_ms: None,
    }
}

fn open(db: &std::path::Path) -> Result<Store> {
    let store = Store::open(db)?;
    store.ensure_browser_tables()?;
    Ok(store)
}

fn list(store: &Store, now: i64) -> Result<()> {
    let grants = store.list_agent_grants(now)?;
    if grants.is_empty() {
        println!("no browser grants");
    }
    for g in grants {
        println!(
            "{}  {}  identities {}  {}{}  expires in {} days",
            g.id,
            g.agent,
            identities(&g),
            g.scopes.join(","),
            if g.direct { "  direct" } else { "" },
            (g.expires_at_ms - now + DAY_MS - 1) / DAY_MS,
        );
    }
    for host in store.relay_hosts()? {
        println!("relay host {}", host.kid);
    }
    Ok(())
}

/// The exact names, then each prefix in words.
fn identities(grant: &AgentGrant) -> String {
    let exact = grant.exact_identities();
    let mut parts = Vec::new();
    if !exact.is_empty() {
        parts.push(exact.join(","));
    }
    let prefixes = grant.identities.iter().filter_map(|i| identity_prefix(i));
    parts.extend(
        prefixes.map(|p| format!("every Identity starting with {p}, including later ones")),
    );
    parts.join(" and ")
}

fn parse_grant(agent: &str, options: &[&str], now: i64) -> Result<AgentGrant> {
    if !valid_agent(agent) {
        return Err(format!("invalid agent name '{agent}'").into());
    }
    let (mut identities, mut observe, mut direct, mut days) =
        (Vec::<String>::new(), false, false, DEFAULT_DAYS);
    let mut it = options.iter();
    while let Some(option) = it.next() {
        match *option {
            "--identity" => {
                for name in it.next().ok_or("missing Identity")?.split(',') {
                    if name.contains('*') && !identity_prefix(name).is_some_and(valid_identity) {
                        return Err(format!(
                            "invalid Identity prefix '{name}': '*' goes only at the end, after at \
                             least one character"
                        )
                        .into());
                    }
                    if !valid_identity(identity_prefix(name).unwrap_or(name)) {
                        return Err(format!("invalid Identity name '{name}'").into());
                    }
                    if !identities.iter().any(|i| i == name) {
                        identities.push(name.to_owned());
                    }
                }
            }
            "--observe" => observe = true,
            "--direct" => direct = true,
            "--days" => days = it.next().ok_or("missing number of days")?.parse()?,
            other => return Err(format!("unexpected argument '{other}'").into()),
        }
    }
    if identities.is_empty() {
        return Err("name at least one browser Identity with --identity".into());
    }
    if identities.len() > MAX_IDENTITIES {
        return Err(format!("a grant names at most {MAX_IDENTITIES} Identities").into());
    }
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(format!("--days must be 1 to {MAX_DAYS}").into());
    }
    let scopes: &[&str] = if observe {
        &["observe"]
    } else {
        &["act", "observe"]
    };
    Ok(AgentGrant {
        id: Uuid::now_v7().simple().to_string(),
        agent: agent.to_owned(),
        identities,
        scopes: scopes.iter().map(|&s| s.to_owned()).collect(),
        direct,
        created_at_ms: now,
        expires_at_ms: now + days * DAY_MS,
        revoked_at_ms: None,
    })
}

/// `IdentityName` and `Id` of `seam/v1`.
fn valid_identity(name: &str) -> bool {
    matches(
        name,
        63,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit(),
        b"-",
    )
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

fn matches(name: &str, max: usize, first: fn(u8) -> bool, also: &[u8]) -> bool {
    (1..=max).contains(&name.len())
        && name.bytes().next().is_some_and(first)
        && name.bytes().all(|c| first(c) || also.contains(&c))
}
