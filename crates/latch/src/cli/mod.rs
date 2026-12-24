//! Quiet, literal CLI command dispatch for `latch`.

mod browser;
mod custody;
mod doctor;
mod hub;
mod hub_ops;
mod m2;
mod mcp;
mod oidc;
mod spend;
mod sync;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};

use latch_kernel::brand;

use crate::cli::hub::{cmd_grant, cmd_hub, cmd_up_oidc, cmd_up_pair};
use crate::cli::m2::{cmd_add, cmd_approve, cmd_gate, cmd_run, cmd_trust};
use crate::cli::mcp::{cmd_mcp, fetch_routes_via_daemon_or_local, print_route_table};
use crate::config::{StatePaths, UserConfig};
use crate::custody::crypto::load_or_create_master_key;
use crate::custody::oauth::{now_unix_ms, run_interactive_login};
use crate::custody::{InteractiveBrowserPrompt, OAuthStaticConfig};
use crate::daemon::ipc::{
    CtlRequest, CtlResponse, DataRequest, DataResponse, is_daemon_alive, send_ctl, send_data,
};
use crate::daemon::service::{comes_up, restart_via_manager};
use crate::daemon::{
    render_launch_agent_plist, render_systemd_user_unit, run_daemon, wait_daemon_exit,
};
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
            crate::daemon::update::print_version(args.get(1).is_some_and(|arg| arg == "--json"));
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
        "doctor" => doctor::cmd_doctor(&args[1..]).await,
        "logs" | "log" => cmd_logs(&args[1..]).await,
        "browser" => browser::command(&args[1..], false),
        "spend" => spend::command(&args[1..], false).await,
        "top" => cmd_top(&args[1..]).await,
        "revoke" => cmd_revoke(&args[1..]).await,
        "custody" => custody::command(&args[1..]).await,
        "trust" => cmd_trust(&args[1..]).await,
        "add" => cmd_add(&args[1..]).await,
        "gate" => cmd_gate(&args[1..]).await,
        "approve" => cmd_approve(&args[1..]).await,
        "run" => cmd_run(&args[1..]).await,
        "grant" => cmd_grant(&args[1..]).await,
        "pull" => sync::cmd_hub_pull(&args[1..]).await,
        "push" => sync::cmd_hub_push(&args[1..]).await,
        "backup" => sync::cmd_local_backup(&args[1..]).await,
        "restore" => sync::cmd_local_restore(&args[1..]),
        "send" => sync::cmd_send(&args[1..]).await,
        "receive" => sync::cmd_receive(&args[1..]).await,
        "hub" => cmd_hub(&args[1..]).await,
        "oidc" => oidc::cmd_oidc(&args[1..]).await,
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
    if args
        .iter()
        .any(|a| a == "--grant-stdin" || a == "--grant-file")
    {
        return crate::cli::hub_ops::cmd_up_grant(args).await;
    }
    if let Some(target) = args.iter().find(|a| !a.starts_with('-') && a.contains('@')) {
        let rest: Vec<String> = args.iter().filter(|a| *a != target).cloned().collect();
        return cmd_up_pair(target, &rest).await;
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

    let ctl = if args.iter().any(|a| a == "--stop") {
        Some(CtlRequest::Shutdown)
    } else if args.iter().any(|a| a == "--reload") {
        Some(CtlRequest::Reload)
    } else {
        None
    };
    if let Some(request) = ctl {
        let stopping = matches!(request, CtlRequest::Shutdown);
        return match send_ctl(&paths.ctl_sock, &request).await {
            Ok(CtlResponse::Ok { message }) => {
                if stopping && !wait_daemon_exit(&paths.root).await {
                    eprintln!("error: the daemon is still stopping");
                    return ExitCode::from(1);
                }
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
        let exe = crate::daemon::update::install_path(&exe);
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

    let restart = args.iter().any(|a| a == "--restart");
    if restart {
        if let Err(err) = ensure_not_inside_lease() {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
        if let Err(err) = crate::store::schema::preflight(&paths.db_file) {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
        if let Some(result) = restart_via_manager(&paths.data_sock).await {
            return match result {
                Ok(message) => {
                    println!("{message}");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::from(1)
                }
            };
        }
        if is_daemon_alive(&paths.data_sock).await {
            let _ = send_ctl(&paths.ctl_sock, &CtlRequest::Shutdown).await;
            let _ = wait_daemon_exit(&paths.root).await;
        }
    }

    if !restart && is_daemon_alive(&paths.data_sock).await {
        println!("daemon running");
        return ExitCode::SUCCESS;
    }

    let Ok(exe) = std::env::current_exe() else {
        eprintln!("error: cannot locate current binary path");
        return ExitCode::from(1);
    };
    if let Err(e) = paths.ensure_dirs() {
        eprintln!("error: {e}");
        return ExitCode::from(1);
    }
    let err_log_path = paths.root.join("daemon.err.log");
    let err_stdio = std::fs::File::create(&err_log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let mut cmd = match crate::daemon::update::daemon_command(&exe) {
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

    let mut daemon = match cmd.spawn() {
        Ok(daemon) => daemon,
        Err(e) => {
            eprintln!("error: failed starting daemon: {e}");
            return ExitCode::from(1);
        }
    };
    if comes_up(&mut daemon, &paths.data_sock).await {
        println!("daemon started");
        return ExitCode::SUCCESS;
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
    let target_hub = crate::cli::hub::flag_value(args, "--hub");
    let url_override = crate::cli::hub::flag_value(args, "--url");
    let route = {
        let mut i = 0;
        let mut found = None;
        while i < args.len() {
            if matches!(args[i].as_str(), "--hub" | "--url") {
                i += 2;
                continue;
            }
            if !args[i].starts_with('-') {
                found = Some(args[i].clone());
                break;
            }
            i += 1;
        }
        found
    };
    let Some(route) = route else {
        eprintln!(
            "usage: {} login <server> [--hub <alias>] [--url <https://...>]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    if let Some(hub_alias) = target_hub {
        return sync::cmd_login_to_hub(&route, &hub_alias, url_override.as_deref()).await;
    }
    let route = &route;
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

async fn cmd_logs(args: &[String]) -> ExitCode {
    let mut route: Option<String> = None;
    let mut limit = 50usize;
    let mut stderr_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stderr" => stderr_only = true,
            "--limit" => {
                i += 1;
                if let Some(raw) = args.get(i)
                    && let Ok(parsed) = raw.parse::<usize>()
                {
                    limit = parsed;
                } else {
                    eprintln!("error: --limit requires a positive integer");
                    return ExitCode::from(2);
                }
            }
            other if !other.starts_with('-') && route.is_none() => {
                route = Some(other.to_owned());
            }
            other => {
                eprintln!("error: unexpected argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(route) = route else {
        eprintln!(
            "usage: {} log <route> [--limit N] [--stderr]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let route = &route;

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
            let called = store.called_tool(ev.lease_id).ok().flatten();
            let called = called.map_or_else(String::new, |c| c.to_string());
            println!(
                "{}\tstatus={}\tlatency={}us\tmodel={}\tcost_micros={}{called}",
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
            "pid={}  ver={}  keep-alive={}  routes={}{}",
            snapshot.pid,
            snapshot.version.as_deref().unwrap_or("unknown"),
            snapshot.active_keepalive,
            snapshot.routes.len(),
            snapshot
                .http_addr
                .as_deref()
                .map(|a| format!("  http={a}"))
                .unwrap_or_default()
        );
        if snapshot.version.as_deref() != Some(crate::compat::current_version()) {
            println!(
                "note: daemon v{} != cli v{} (compatible; run '{} up --restart' when convenient)",
                snapshot.version.as_deref().unwrap_or("unknown"),
                crate::compat::current_version(),
                brand::APP_NAME
            );
        }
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
        eprintln!("usage: {} revoke <route|lease-id>", brand::APP_NAME);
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
            if let Ok(lease_uuid) = uuid::Uuid::parse_str(target.trim()) {
                let n = store
                    .revoke_lease_by_root(*lease_uuid.as_bytes(), now_unix_ms())
                    .unwrap_or(0);
                if n > 0 {
                    println!("revoked lease '{target}'");
                } else {
                    println!("lease '{target}' not active");
                }
                return ExitCode::SUCCESS;
            }
            let owner = store.ensure_local_owner(now_unix_ms()).ok();
            let s = store
                .delete_route_upstream_sessions(target)
                .is_ok_and(|n| n > 0);
            let k = owner
                .and_then(|o| store.get_account(o, target).ok().flatten())
                .filter(|a| a.kind == "oauth2")
                .and_then(|a| store.delete_secret(a.id).ok())
                .unwrap_or(false);
            // With no daemon the store cannot tell which routes a lease
            // reaches, so every local lease stops.
            let l = owner.map_or(0, |o| {
                store
                    .revoke_leases_by_principal(o, now_unix_ms())
                    .unwrap_or(0)
            });
            if l > 0 {
                println!("revoked '{target}' and every local lease ({l}); no daemon is running");
            } else if s || k {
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

fn print_usage() {
    let app = brand::APP_NAME;
    let _ = writeln!(
        io::stdout(),
        "{app} {}  Use credentials. Never hold them.\n\n\
         Core:\n  \
           {app} up [--install-agent | --restart | --reload | --stop | --foreground]\n  \
           {app} add [routes...] --web [--hub <alias>] | <name> [--hub <alias>] [--api-key-stdin] | --from-env <.env>\n  \
           {app} run [--profile <name>] [--hub <alias>] [--budget <amount>] [--route <r>] -- <cmd>\n  \
           {app} mcp <list|call|serve|nanocode> [--servers <a,b>] [--profile <name>] [--compact] [--json]\n  \
           {app} login <server> [--hub <alias>] [--url <url>]\n  \
           {app} gate --enroll | --unenroll\n  \
           {app} gate [gate-id] [--deny] [--yes] [-v] [--json]\n  \
           {app} revoke <route|lease-id>\n  {app} browser [grant <agent> --identity <a,b> [--observe] [--direct] [--days <n>] | revoke <lease|agent|identity> <name>]\n  \
           {app} trust [--revoke] [path]\n\n\
         Clone & Inspect:\n  \
           {app} backup <file> [--move-oauth] | restore <file> [--replace]\n  \
           {app} send [--move-oauth] | receive <code>@<host:port> [--replace]\n  {app} custody [take-back <route>]\n  \
           {app} spend [--by agent] [--tree | --pending | --settle <operation> <amount>] [--json]\n  {app} doctor [--hubs] [--tools] | top [--json] | log <route> [--limit N] [--stderr] | import mcporter\n\n\
         Remote Hub:\n  \
           {app} up <code>@<host> | --oidc --hub <url> | --grant-stdin | --grant-file <path>\n  \
           {app} pull <alias> | push <alias> [routes...] [--dry-run] [--keep-oauth]\n  \
           {app} grant --hub <alias> [--route <r>] [--budget <amount>] [--read-only] [--holder-pk <pk> | --save-as <alias>]\n  \
           {app} hub <init|serve|pair|pull|push|spend|browser|gate|status|reload|revoke|sync-vault|backup|restore|install-service|stop>\n  \
           {app} oidc <init|publish|rotate|status> [--hub]",
        env!("CARGO_PKG_VERSION")
    );
}
