//! `latch doctor [--hubs] [--tools]`: local daemon, custody, approval inbox, route, Hub lease, and
//! optional live Hub and upstream tool checks.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch_kernel::{RouteScope, brand, decode_lease_chain};

use super::mcp::fetch_tools_via_daemon_or_local;
use crate::compat::{IPC_PROTOCOL_VERSION, current_version};
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::crypto::load_or_create_master_key_with_backend;
use crate::custody::oauth::now_unix_ms;
use crate::daemon::ipc::{DataRequest, DataResponse, send_data};
use crate::daemon::update::{Updates, scheduled};
use crate::pipe::tunnel::{PairedHubSession, load_sealed_hub_session, probe_hub_health};
use crate::store::Store;

pub async fn cmd_doctor(args: &[String]) -> ExitCode {
    let check_hubs = args.iter().any(|a| a == "--hubs");
    let check_tools = args.iter().any(|a| a == "--tools");
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut issues = 0usize;
    let cli_ver = current_version();
    match send_data(&paths.data_sock, &DataRequest::Ping).await {
        Ok(DataResponse::Pong {
            version: ver,
            ipc_protocol: ipc_proto,
            schema,
            ..
        }) => {
            if let Some(daemon) = schema {
                let cli = crate::store::schema::SCHEMA_VERSION;
                if daemon != cli {
                    println!(
                        "schema:  daemon v{daemon}, CLI v{cli}. Check both installed builds before restarting."
                    );
                    issues += 1;
                } else {
                    println!("schema:  v{cli} (daemon and CLI)");
                }
            } else {
                println!("schema:  daemon does not report schema support");
            }
            let ver_label = ver.as_deref().unwrap_or("unknown");
            let proto = ipc_proto.unwrap_or(1);
            println!("daemon:  running (v{ver_label}, ipc v{proto})");
            if proto != IPC_PROTOCOL_VERSION {
                println!(
                    "  error: daemon ipc v{proto} != cli ipc v{IPC_PROTOCOL_VERSION} (run: {} up --restart)",
                    brand::APP_NAME
                );
                issues += 1;
            } else if ver.as_deref() != Some(cli_ver) {
                println!(
                    "  note: daemon v{ver_label} != cli v{cli_ver} (compatible; run '{} up --restart' when convenient)",
                    brand::APP_NAME
                );
            }
        }
        Err(crate::daemon::ipc::IpcError::DaemonUnavailable) => {
            println!("daemon:  stopped or unreachable")
        }
        Err(err) => {
            println!("daemon:  failed to query ({err})");
            issues += 1;
        }
        Ok(_) => {
            println!("daemon:  unexpected reply to ping");
            issues += 1;
        }
    }
    println!("cli:     v{cli_ver}");
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match home.as_deref().and_then(scheduled) {
        Some(Updates::On(channel)) => println!("updates: {channel}"),
        Some(Updates::Stopped(why)) => {
            println!("updates: stopped, {why}");
            issues += 1;
        }
        None => {}
    }
    println!("state:   {}", paths.root.display());
    // Agents here need nothing stored here then.
    let away = crate::store::home::elsewhere(&paths.root);
    if let Some(why) = &away {
        println!("home:    {why}");
        for line in super::home::own(&paths) {
            println!("  {line}");
        }
    }

    let loaded_key = match load_or_create_master_key_with_backend(
        &paths.root,
        paths.master_key_override.as_deref(),
    ) {
        Ok(loaded) => {
            println!("custody: {}", loaded.backend);
            Some(loaded)
        }
        Err(e) => {
            println!("custody: error ({e})");
            issues += 1;
            None
        }
    };

    issues += super::setup::doctor(&paths).await;

    match UserConfig::load(&paths.config_file) {
        Ok(cfg) => {
            println!("routes:  {}", cfg.routes.len());
            let store = match Store::open(&paths.db_file) {
                Ok(s) => Some(s),
                Err(e) => {
                    println!("store:   error ({e})");
                    issues += 1;
                    None
                }
            };
            if let (Some(s), Some(loaded)) = (store.as_ref(), loaded_key.as_ref())
                && let Err(e) = s.verify_or_seed_master_key(&loaded.key)
            {
                println!("key:     error ({e})");
                issues += 1;
            }
            let owner_id = store
                .as_ref()
                .and_then(|s| s.ensure_local_owner(now_unix_ms()).ok());

            let held = match store.as_ref().map(|s| super::custody::held(s, Some(&cfg))) {
                Some(Ok(held)) => held,
                Some(Err(e)) => {
                    println!("custody: error ({e})");
                    issues += 1;
                    Vec::new()
                }
                None => Vec::new(),
            };
            for super::custody::Held { route, settle, .. } in &held {
                println!(
                    "  {route}: login held, as a move to another machine was not confirmed (settle with {settle})"
                );
                issues += 1;
            }

            let own = cfg.own(&paths.root, &paths.db_file).unwrap_or_default();
            let own = own.routes;
            for (name, route) in &cfg.routes {
                match route.parsed_kind() {
                    Some(crate::config::RouteKind::Stdio) => {
                        if let Some(cmd) = route.command.as_deref()
                            && !command_exists(cmd)
                        {
                            println!("  {name}: missing command binary ({cmd})");
                            issues += 1;
                        }
                    }
                    Some(crate::config::RouteKind::ApiKey) => {
                        if let (Some(s), Some(oid)) = (store.as_ref(), owner_id) {
                            let has_key = s
                                .get_account(oid, name)
                                .ok()
                                .flatten()
                                .and_then(|a| s.get_secret(a.id).ok().flatten())
                                .is_some();
                            if !has_key && away.is_none() {
                                println!(
                                    "  {name}: API key missing (run: {} add {name} --web)",
                                    brand::APP_NAME
                                );
                                issues += 1;
                            }
                        }
                    }
                    Some(crate::config::RouteKind::Oauth2) => {
                        if let (Some(s), Some(oid)) = (store.as_ref(), owner_id) {
                            let account = s.get_account(oid, name).ok().flatten();
                            let has_tok = account
                                .as_ref()
                                .and_then(|a| s.get_secret(a.id).ok().flatten())
                                .is_some();
                            if let Some(failed) =
                                account.and_then(|a| s.failed_renewal(a.id).ok().flatten())
                            {
                                let when = if failed.needs_login {
                                    ""
                                } else {
                                    "if this goes on, "
                                };
                                println!(
                                    "  {name}: login not renewed, {} ({when}run: {} login {name})",
                                    failed.why,
                                    brand::APP_NAME
                                );
                                issues += 1;
                            }
                            if !has_tok && away.is_none() && !held.iter().any(|h| h.route == *name)
                            {
                                println!(
                                    "  {name}: auth required (run: {} login {name})",
                                    brand::APP_NAME
                                );
                                issues += 1;
                            }
                        }
                    }
                    Some(crate::config::RouteKind::Http | crate::config::RouteKind::Mcp) | None => {
                    }
                }
                for env_name in &route.require_env {
                    if std::env::var_os(env_name).is_none() {
                        println!("  {name}: missing required env {env_name}");
                        issues += 1;
                    }
                }
                if check_tools && (away.is_none() || own.contains(name)) {
                    issues += check_tool_names(&paths, name, route).await;
                }
            }
            if let Some(s) = store.as_ref()
                && let Ok(hubs) = s.list_paired_hubs(64)
                && !hubs.is_empty()
            {
                println!("hubs:    {}", hubs.len());
                let now_ms = u64::try_from(now_unix_ms()).unwrap_or(0);
                for h in hubs {
                    let session = loaded_key.as_ref().and_then(|lk| {
                        load_sealed_hub_session(&paths.root, &lk.key, &h.alias)
                            .ok()
                            .flatten()
                    });
                    if check_hubs {
                        let ca_pem = session
                            .as_ref()
                            .and_then(|sess| sess.ca_cert_pem.clone())
                            .map(String::into_bytes);
                        match probe_hub_health(&h.endpoint, ca_pem.as_deref()).await {
                            Ok(info) => {
                                let hv = info.version.as_deref().unwrap_or("0.1.0");
                                let hp = info.protocol.unwrap_or(1);
                                let min_p = info.min_protocol.unwrap_or(hp);
                                let max_p = info.max_protocol.unwrap_or(hp);
                                let proto_ok =
                                    (min_p..=max_p).contains(&crate::compat::HUB_PROTOCOL_VERSION);
                                if !proto_ok {
                                    issues += 1;
                                }
                                let skew = if !proto_ok {
                                    format!(
                                        "; INCOMPATIBLE protocol (cli v{}, hub supports v{min_p}..=v{max_p})",
                                        crate::compat::HUB_PROTOCOL_VERSION
                                    )
                                } else if info.version.as_deref() != Some(cli_ver) {
                                    format!("; cli v{cli_ver} compatible")
                                } else {
                                    String::new()
                                };
                                println!(
                                    "  {} -> {} (v{hv}, proto v{hp}, kx={}, {} routes{skew})",
                                    h.alias,
                                    h.endpoint,
                                    info.kx,
                                    info.routes.len()
                                );
                            }
                            Err(e) => {
                                println!("  {} -> {} (unreachable: {e})", h.alias, h.endpoint);
                                issues += 1;
                            }
                        }
                    } else {
                        println!("  {} -> {}", h.alias, h.endpoint);
                    }
                    if let Some(sess) = &session {
                        issues += check_hub_lease(sess, now_ms);
                    }
                }
            }
        }
        Err(e) => {
            println!("config: error ({e})");
            issues += 1;
        }
    }

    if issues == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// A Hub lease lasting longer than this is reported as wide.
const WIDE_LEASE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Counts an expired or unreadable Hub session lease as an issue, and notes one that is wide: it
/// runs longer than a week, or reaches every route with no budget and is not read-only.
fn check_hub_lease(sess: &PairedHubSession, now_ms: u64) -> usize {
    let alias = &sess.alias;
    let bounds = URL_SAFE_NO_PAD
        .decode(&sess.lease_chain_b64)
        .ok()
        .and_then(|raw| decode_lease_chain(&raw).ok())
        .and_then(|chain| chain.effective_bounds().ok());
    let Some((expires_ms, budget, routes, read_only)) = bounds else {
        println!("  {alias}: lease unreadable");
        return 1;
    };
    if expires_ms <= now_ms {
        println!("  {alias}: lease expired (pair again or load a new grant)");
        return 1;
    }
    if expires_ms - now_ms > WIDE_LEASE_MS {
        let days = (expires_ms - now_ms) / (24 * 60 * 60 * 1_000);
        println!("  note: {alias} lease runs {days} more days");
    } else if matches!(routes, RouteScope::All) && budget.is_none() && !read_only {
        println!("  note: {alias} lease reaches every route with no budget");
    }
    0
}

/// Counts as an issue the tool names a route's config uses (`gate_tools`, `ungated_operations`,
/// `ungated_listing`, `ungated_limits`, `argument_rules`, `[actions]`) that its upstream's `tools/list` does not have.
async fn check_tool_names(paths: &StatePaths, name: &str, route: &RouteConfig) -> usize {
    if !matches!(route.kind.as_str(), "stdio" | "http" | "oauth2") {
        return 0;
    }
    let mut named: BTreeSet<&str> = route
        .gate_tools
        .iter()
        .chain(route.ungated_operations.keys())
        .chain(route.ungated_listing.iter())
        .chain(route.ungated_limits.keys())
        .chain(route.argument_rules.iter().filter_map(|r| r.tool.as_ref()))
        .chain(route.actions.keys().filter(|k| !k.contains(' ')))
        .map(String::as_str)
        .collect();
    // Blocked tools are hidden from the listing, so they cannot be checked against it.
    for blocked in &route.blocked_tools {
        named.remove(blocked.as_str());
    }
    if named.is_empty() {
        return 0;
    }
    match fetch_tools_via_daemon_or_local(paths, name, false).await {
        Ok(tools) => {
            let listed: HashSet<&str> = tools.iter().map(|t| t.tool.as_str()).collect();
            let missing: Vec<&str> = named.into_iter().filter(|n| !listed.contains(n)).collect();
            if missing.is_empty() {
                return 0;
            }
            println!("  {name}: not in tools/list: {}", missing.join(", "));
            1
        }
        Err((_, e)) => {
            println!("  {name}: tools/list failed ({e})");
            1
        }
    }
}

pub(super) fn command_exists(cmd: &str) -> bool {
    let p = PathBuf::from(cmd);
    if p.components().count() > 1 {
        return p.is_file();
    }
    crate::process::find_on_path(cmd).is_some()
}
