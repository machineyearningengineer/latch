//! Quiet, literal CLI command dispatch for `latch`.

mod hub;
mod hub_ops;
mod m2;
mod mcp;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use latch_kernel::brand;

use crate::cli::hub::{cmd_grant, cmd_hub, cmd_up_oidc, cmd_up_pair};
use crate::cli::m2::{cmd_add, cmd_approve, cmd_gate, cmd_run, cmd_trust};
use crate::cli::mcp::{cmd_mcp, fetch_routes_via_daemon_or_local, print_route_table};
use crate::config::{StatePaths, UserConfig};
use crate::custody::crypto::{load_or_create_master_key, load_or_create_master_key_with_backend};
use crate::custody::oauth::{now_unix_ms, run_interactive_login};
use crate::custody::{InteractiveBrowserPrompt, OAuthStaticConfig};
use crate::daemon::ipc::{
    CtlRequest, CtlResponse, DataRequest, DataResponse, is_daemon_alive, send_ctl, send_data,
};
use crate::daemon::{render_launch_agent_plist, render_systemd_user_unit, run_daemon};
use crate::import::{default_mcporter_path, import_mcporter};
use crate::process::{ensure_not_inside_lease, scrubbed_command};
use crate::store::Store;

/// Dispatches CLI arguments and returns a clean exit code.
pub async fn dispatch(args: Vec<String>) -> ExitCode {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::SUCCESS;
    };

    match cmd {
        "-V" | "--version" | "version" => {
            let _ = writeln!(
                io::stdout(),
                "{} {}",
                brand::APP_NAME,
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "up" => cmd_up(&args[1..]).await,
        "import" => cmd_import(&args[1..]).await,
        "mcp" => cmd_mcp(&args[1..]).await,
        "login" => cmd_login(&args[1..]).await,
        "doctor" => cmd_doctor().await,
        "logs" | "log" => cmd_logs(&args[1..]).await,
        "top" => cmd_top(&args[1..]).await,
        "revoke" => cmd_revoke(&args[1..]).await,
        "trust" => cmd_trust(&args[1..]).await,
        "add" => cmd_add(&args[1..]).await,
        "gate" => cmd_gate(&args[1..]).await,
        "approve" => cmd_approve(&args[1..]).await,
        "run" => cmd_run(&args[1..]).await,
        "grant" => cmd_grant(&args[1..]).await,
        "hub" => cmd_hub(&args[1..]).await,
        other => {
            eprintln!("{}: unknown command '{other}'", brand::APP_NAME);
            print_usage();
            ExitCode::from(2)
        }
    }
}

async fn cmd_up(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--oidc") {
        return cmd_up_oidc(args).await;
    }
    if let Some(target) = args.first().filter(|a| a.contains('@')) {
        return cmd_up_pair(target, &args[1..]).await;
    }

    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if args.iter().any(|a| a == "--foreground") {
        return match run_daemon(paths).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    if args.iter().any(|a| a == "--stop") {
        return match send_ctl(&paths.ctl_sock, &CtlRequest::Shutdown).await {
            Ok(CtlResponse::Ok { message }) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Ok(CtlResponse::Error { message, .. }) => {
                eprintln!("error: {message}");
                ExitCode::from(1)
            }
            Ok(CtlResponse::Pong { .. } | CtlResponse::LeaseMinted { .. }) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }

    if args.iter().any(|a| a == "--install-agent") {
        if let Err(err) = ensure_not_inside_lease() {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
        let Ok(exe) = std::env::current_exe() else {
            eprintln!("error: cannot locate current binary path");
            return ExitCode::from(1);
        };
        let Some(home) = std::env::var_os("HOME") else {
            eprintln!("error: HOME is not set");
            return ExitCode::from(1);
        };
        if cfg!(target_os = "macos") {
            let agent_dir = PathBuf::from(home).join("Library/LaunchAgents");
            if let Err(e) = std::fs::create_dir_all(&agent_dir) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            let plist_path = agent_dir.join(format!("dev.{}.daemon.plist", brand::APP_NAME));
            let plist = render_launch_agent_plist(&exe, &paths.root);
            if let Err(e) = std::fs::write(&plist_path, plist) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            println!("wrote {}", plist_path.display());
            let loaded = scrubbed_command("launchctl", Vec::<(&str, &str)>::new())
                .ok()
                .and_then(|mut c| {
                    c.args(["load", "-w"])
                        .arg(&plist_path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .ok()
                })
                .is_some_and(|s| s.success());
            if loaded {
                println!("loaded and started launch agent");
            } else {
                println!("load with: launchctl load -w {}", plist_path.display());
            }
        } else {
            let unit_dir = PathBuf::from(home).join(".config/systemd/user");
            if let Err(e) = std::fs::create_dir_all(&unit_dir) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            let unit_path = unit_dir.join(format!("{}.service", brand::APP_NAME));
            let unit = render_systemd_user_unit(&exe);
            if let Err(e) = std::fs::write(&unit_path, unit) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            println!("wrote {}", unit_path.display());
            let svc = format!("{}.service", brand::APP_NAME);
            let enabled = scrubbed_command("systemctl", Vec::<(&str, &str)>::new())
                .ok()
                .and_then(|mut c| {
                    c.args(["--user", "enable", "--now", &svc])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .ok()
                })
                .is_some_and(|s| s.success());
            if enabled {
                println!("enabled and started {svc}");
            } else {
                println!("enable with: systemctl --user enable --now {svc}");
            }
        }
        return ExitCode::SUCCESS;
    }

    if is_daemon_alive(&paths.data_sock).await {
        println!("daemon running");
        return ExitCode::SUCCESS;
    }

    let Ok(exe) = std::env::current_exe() else {
        eprintln!("error: cannot locate current binary path");
        return ExitCode::from(1);
    };
    let mut extra_env = Vec::new();
    let home_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
    if let Some(val) = std::env::var_os(&home_key) {
        extra_env.push((home_key, val.to_string_lossy().into_owned()));
    }
    let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());
    if let Some(val) = std::env::var_os(&key_env) {
        extra_env.push((key_env, val.to_string_lossy().into_owned()));
    }
    let http_port_env = format!("{}_HTTP_PORT", brand::APP_NAME.to_ascii_uppercase());
    if let Some(val) = std::env::var_os(&http_port_env) {
        extra_env.push((http_port_env, val.to_string_lossy().into_owned()));
    }

    if let Err(e) = paths.ensure_dirs() {
        eprintln!("error: {e}");
        return ExitCode::from(1);
    }
    let err_log_path = paths.root.join("daemon.err.log");
    let err_stdio = std::fs::File::create(&err_log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let mut cmd = match scrubbed_command(&exe, extra_env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    cmd.args(["up", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(err_stdio);

    if let Err(e) = cmd.spawn() {
        eprintln!("error: failed starting daemon: {e}");
        return ExitCode::from(1);
    }

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if is_daemon_alive(&paths.data_sock).await {
            println!("daemon started");
            return ExitCode::SUCCESS;
        }
    }

    if let Ok(detail) = std::fs::read_to_string(&err_log_path)
        && !detail.trim().is_empty()
    {
        eprintln!("error: daemon failed to start: {}", detail.trim());
    } else {
        eprintln!("error: daemon did not become ready in time");
    }
    ExitCode::from(1)
}

async fn cmd_import(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(source) = args.first().map(String::as_str) else {
        eprintln!("usage: {} import mcporter [path]", brand::APP_NAME);
        return ExitCode::from(2);
    };
    if source != "mcporter" {
        eprintln!("error: unsupported import source '{source}' (expected 'mcporter')");
        return ExitCode::from(2);
    }
    let src_path = match args.get(1) {
        Some(p) => PathBuf::from(p),
        None => match default_mcporter_path() {
            Some(p) => p,
            None => {
                eprintln!("error: HOME is not set");
                return ExitCode::from(1);
            }
        },
    };
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match import_mcporter(&paths, &src_path) {
        Ok(report) => {
            if is_daemon_alive(&paths.data_sock).await {
                let _ = send_ctl(&paths.ctl_sock, &CtlRequest::Reload).await;
            }
            println!(
                "imported {} routes from {}",
                report.imported.len(),
                src_path.display()
            );
            for (name, reason) in report.skipped {
                eprintln!("skipped {name}: {reason}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_login(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(route) = args.first() else {
        eprintln!("usage: {} login <server>", brand::APP_NAME);
        return ExitCode::from(2);
    };
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = paths.ensure_dirs() {
        eprintln!("error: {e}");
        return ExitCode::from(1);
    }

    let cfg = match UserConfig::load(&paths.config_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(route_cfg) = cfg.routes.get(route) else {
        eprintln!("error: route '{route}' not found");
        return ExitCode::from(1);
    };
    if route_cfg.kind != "oauth2" {
        eprintln!(
            "error: route '{route}' does not use OAuth ({})",
            route_cfg.kind
        );
        return ExitCode::from(1);
    }
    let Some(url) = route_cfg.url.as_deref() else {
        eprintln!("error: route '{route}' is missing a URL");
        return ExitCode::from(1);
    };

    let master_key =
        match load_or_create_master_key(&paths.root, paths.master_key_override.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };
    let mut store = match Store::open(&paths.db_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let owner_id = match store.ensure_local_owner(now_unix_ms()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let account = match store.get_account(owner_id, route) {
        Ok(Some(a)) => a,
        Ok(None) => {
            let config_json = serde_json::to_string(route_cfg).unwrap_or_else(|_| "{}".to_owned());
            match store.upsert_account(&crate::store::UpsertAccount {
                owner_id,
                route_key: route,
                kind: &route_cfg.kind,
                destination_origin: &route_cfg.destination_origin(),
                issuer: None,
                token_origin: None,
                config_json: &config_json,
                now_ms: now_unix_ms(),
            }) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let static_cfg = route_cfg
        .oauth
        .clone()
        .unwrap_or_else(OAuthStaticConfig::default);
    let prompt = InteractiveBrowserPrompt;

    match run_interactive_login(
        &mut store,
        &master_key,
        &account,
        url,
        &static_cfg,
        &prompt,
        route_cfg.allows_loopback(),
    )
    .await
    {
        Ok(_) => {
            println!("signed in to {route}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_doctor() -> ExitCode {
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut issues = 0usize;
    let daemon_up = is_daemon_alive(&paths.data_sock).await;
    println!("daemon:  {}", if daemon_up { "running" } else { "stopped" });
    println!("state:   {}", paths.root.display());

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

    match UserConfig::load(&paths.config_file) {
        Ok(cfg) => {
            println!("routes:  {}", cfg.routes.len());
            let store = Store::open(&paths.db_file).ok();
            if let (Some(s), Some(loaded)) = (store.as_ref(), loaded_key.as_ref())
                && let Err(e) = s.verify_or_seed_master_key(&loaded.key)
            {
                println!("key:     error ({e})");
                issues += 1;
            }
            let owner_id = store
                .as_ref()
                .and_then(|s| s.ensure_local_owner(now_unix_ms()).ok());

            for (name, route) in &cfg.routes {
                if route.kind == "stdio"
                    && let Some(cmd) = route.command.as_deref()
                    && !command_exists(cmd)
                {
                    println!("  {name}: missing command binary ({cmd})");
                    issues += 1;
                }
                if route.kind == "oauth2"
                    && let (Some(s), Some(oid)) = (store.as_ref(), owner_id)
                {
                    let has_tok = s
                        .get_account(oid, name)
                        .ok()
                        .flatten()
                        .and_then(|a| s.get_secret(a.id).ok().flatten())
                        .is_some();
                    if !has_tok {
                        println!(
                            "  {name}: auth required (run: {} login {name})",
                            brand::APP_NAME
                        );
                        issues += 1;
                    }
                }
                for env_name in &route.require_env {
                    if std::env::var_os(env_name).is_none() {
                        println!("  {name}: missing required env {env_name}");
                        issues += 1;
                    }
                }
            }
            if let Some(s) = store.as_ref()
                && let Ok(hubs) = s.list_paired_hubs(64)
                && !hubs.is_empty()
            {
                println!("hubs:   {}", hubs.len());
                for h in hubs {
                    println!("  {} -> {}", h.alias, h.endpoint);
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

async fn cmd_logs(args: &[String]) -> ExitCode {
    let Some(route) = args.first() else {
        eprintln!(
            "usage: {} log <route> [--limit N] [--stderr]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let mut limit = 50usize;
    if let Some(pos) = args.iter().position(|a| a == "--limit")
        && let Some(raw) = args.get(pos + 1)
        && let Ok(parsed) = raw.parse::<usize>()
    {
        limit = parsed;
    }
    let stderr_only = args.iter().any(|a| a == "--stderr");

    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if !stderr_only
        && let Ok(store) = Store::open(&paths.db_file)
        && let Ok(events) =
            store.list_recent_events_by_route(route, i64::try_from(limit).unwrap_or(50))
    {
        for ev in events {
            let model_str = ev.model.as_deref().unwrap_or("-");
            println!(
                "{}\tstatus={}\tlatency={}us\tmodel={}\tcost_micros={}",
                ev.route, ev.status, ev.latency_us, model_str, ev.cost_micros
            );
        }
    }

    if is_daemon_alive(&paths.data_sock).await
        && let Ok(DataResponse::Logs { lines }) = send_data(
            &paths.data_sock,
            &DataRequest::Logs {
                route: route.clone(),
                limit,
            },
        )
        .await
    {
        for line in lines {
            println!("{line}");
        }
    }
    ExitCode::SUCCESS
}

async fn cmd_top(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if is_daemon_alive(&paths.data_sock).await
        && let Ok(DataResponse::Top { snapshot }) =
            send_data(&paths.data_sock, &DataRequest::Top).await
    {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".to_owned())
            );
            return ExitCode::SUCCESS;
        }
        println!(
            "pid={}  keep-alive={}  routes={}{}",
            snapshot.pid,
            snapshot.active_keepalive,
            snapshot.routes.len(),
            snapshot
                .http_addr
                .as_deref()
                .map(|a| format!("  http={a}"))
                .unwrap_or_default()
        );
        print_route_table(&snapshot.routes);
        if !snapshot.active_leases.is_empty() || snapshot.hourly_spend_micros > 0 {
            println!(
                "\nactive leases ({}, spend {}):",
                snapshot.active_leases.len(),
                latch_kernel::format_money_micros(snapshot.hourly_spend_micros, "USD")
            );
            for l in &snapshot.active_leases {
                let cap = l
                    .budget_micros
                    .map(|c| latch_kernel::format_money_micros(c, "USD"))
                    .unwrap_or_else(|| "uncapped".to_owned());
                println!(
                    "  {}  routes={}  spent={}  cap={}",
                    l.id,
                    l.routes.join(","),
                    latch_kernel::format_money_micros(l.spent_micros, "USD"),
                    cap
                );
            }
        }
        if !snapshot.pending_gates.is_empty() {
            println!("\npending gates:");
            for g in &snapshot.pending_gates {
                println!("  {}  {}  {}", g.id, g.route, g.summary);
            }
        }
        if !snapshot.recent_events.is_empty() {
            println!("\nrecent calls:");
            for ev in snapshot.recent_events.iter().take(10) {
                println!(
                    "  {:<22} status={}  {}us",
                    ev.route, ev.status, ev.latency_us
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    match fetch_routes_via_daemon_or_local(&paths).await {
        Ok(routes) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&routes).unwrap_or_else(|_| "[]".to_owned())
                );
            } else {
                println!("daemon stopped  routes={}", routes.len());
                print_route_table(&routes);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_revoke(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(target) = args.first() else {
        eprintln!("usage: {} revoke <route>", brand::APP_NAME);
        return ExitCode::from(2);
    };
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if is_daemon_alive(&paths.data_sock).await {
        return match send_ctl(
            &paths.ctl_sock,
            &CtlRequest::Revoke {
                target: target.clone(),
            },
        )
        .await
        {
            Ok(CtlResponse::Ok { message }) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Ok(CtlResponse::Error { message, .. }) => {
                eprintln!("error: {message}");
                ExitCode::from(1)
            }
            Ok(CtlResponse::Pong { .. } | CtlResponse::LeaseMinted { .. }) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    match Store::open(&paths.db_file) {
        Ok(store) => {
            let owner = store.ensure_local_owner(now_unix_ms()).ok();
            let s = store
                .delete_upstream_session(target, "default")
                .unwrap_or(false);
            let k = owner
                .and_then(|o| store.get_account(o, target).ok().flatten())
                .and_then(|a| store.delete_secret(a.id).ok())
                .unwrap_or(false);
            if s || k {
                println!("revoked '{target}'");
            } else {
                println!("no active session or token for '{target}'");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn command_exists(cmd: &str) -> bool {
    let p = PathBuf::from(cmd);
    if p.components().count() > 1 {
        return p.is_file();
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            if dir.join(cmd).is_file() {
                return true;
            }
        }
    }
    false
}

fn print_usage() {
    let app = brand::APP_NAME;
    let _ = writeln!(
        io::stdout(),
        "{app} {} — Use credentials. Never hold them.\n\n\
         Usage:\n  \
           {app} up [--foreground | --install-agent | --stop | <code>@<host> | --oidc --hub <url> [--alias <name>]]\n  \
           {app} hub <init|serve|pair|gate|status|reload|revoke|sync-vault|backup|restore|install-service|stop>\n  \
           {app} grant --hub <alias> [--route <r>] [--budget <amount>] [--read-only] [--save-as <alias>]\n  \
           {app} import mcporter [path]\n  \
           {app} add <name> [--api-key-stdin] | [name] --from-env <.env> [--env-var <VAR>] [--shred]\n  \
           {app} trust [--revoke] [path]\n  \
           {app} run [--hub <alias>] [--budget <amount>] [--route <r>] -- <cmd>\n  \
           {app} gate [gate-id] [--deny] [-v] [--json]\n  \
           {app} approve <gate-id> [--deny] [-v]\n  \
           {app} mcp list [server] [--schema] [--json]\n  \
           {app} mcp call <server>.<tool> [--args '<json>'] [--json]\n  \
           {app} mcp serve [--servers <a,b>] [--compact]\n  \
           {app} login <server>\n  \
           {app} doctor\n  \
           {app} log <route> [--limit N] [--stderr]\n  \
           {app} top [--json]\n  \
           {app} revoke <route|lease-id>",
        env!("CARGO_PKG_VERSION")
    );
}
