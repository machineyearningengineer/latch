//! M2 CLI handlers: `trust`, `add`, `approve`, and `run`.

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use latch_kernel::{brand, format_money_micros, parse_money_micros};
use zeroize::Zeroizing;

use crate::action_card::{ActionCard, stderr_supports_color};
use crate::add::{
    AddApiKeySpec, DotenvScrubOutcome, ImportDotenvSpec, add_api_key_route, import_from_dotenv,
    read_hidden_tty_secret,
};
use crate::config::StatePaths;
use crate::custody::crypto::load_or_create_master_key_with_backend;
use crate::custody::oauth::now_unix_ms;
use crate::daemon::ipc::{CtlRequest, CtlResponse, is_daemon_alive, send_ctl};
use crate::gate::{LocalUserPresence, format_gate_id, parse_gate_id};
use crate::process::{ensure_not_inside_lease, scrubbed_command};
use crate::run::{RunOptions, execute_run};
use crate::store::Store;
use crate::trust::{preview_repo_manifest, revoke_repo_trust, trust_repo};
use crate::web_intake::{WebIntakeOptions, WebIntakeOutcome, start_web_intake};

/// Handles `latch trust [--revoke] [path]`.
pub async fn cmd_trust(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut revoke = false;
    let mut target_arg: Option<PathBuf> = None;
    for arg in args {
        match arg.as_str() {
            "--revoke" => revoke = true,
            other if !other.starts_with('-') && target_arg.is_none() => {
                target_arg = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("error: unexpected argument '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let target_dir = match target_arg {
        Some(p) => p,
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        },
    };
    let store = match Store::open(&paths.db_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if revoke {
        return match revoke_repo_trust(&store, &target_dir) {
            Ok((path, true)) => {
                println!("revoked trust for {path}");
                ExitCode::SUCCESS
            }
            Ok((path, false)) => {
                println!("no trust record found for {path}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    // Require an interactive TTY (and reject CI) so non-interactive agent shells
    // cannot silently approve a repo manifest via `env -u LATCH_LEASE latch trust`.
    if std::env::var_os("CI").is_some()
        || std::env::var_os("GITHUB_ACTIONS").is_some()
        || !std::io::stdin().is_terminal()
    {
        eprintln!(
            "error: {} trust requires an interactive terminal confirmation",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    }

    let (canonical_path, manifest) = match preview_repo_manifest(&target_dir) {
        Ok(preview) => preview,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "Trust {} in {canonical_path}?",
        brand::REPO_MANIFEST
    );
    if !manifest.routes.is_empty() {
        let _ = writeln!(stderr, "  routes        {}", manifest.routes.join(", "));
    }
    if let Some(cap) = manifest.effective_budget_micros() {
        let cur = manifest
            .effective_currency()
            .map(|c| c.as_str().to_owned())
            .unwrap_or_else(|| "USD".to_owned());
        let _ = writeln!(stderr, "  budget        {}", format_money_micros(cap, &cur));
    }
    if !manifest.blocked_tools.is_empty() {
        let _ = writeln!(
            stderr,
            "  blocked_tools {}",
            manifest.blocked_tools.join(", ")
        );
    }
    if let Some(hub) = manifest.hub.as_deref() {
        let _ = writeln!(stderr, "  hub           {hub}");
    }
    if !manifest.require_env.is_empty() {
        let _ = writeln!(
            stderr,
            "  require_env   {}",
            manifest.require_env.join(", ")
        );
    }
    if !manifest.gate_paths.is_empty() {
        let _ = writeln!(stderr, "  gate_paths    {}", manifest.gate_paths.join(", "));
    }
    let _ = write!(stderr, "Confirm? [y/N]: ");
    let _ = stderr.flush();

    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        eprintln!("error: failed reading confirmation");
        return ExitCode::from(1);
    }
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        eprintln!("aborted");
        return ExitCode::from(1);
    }

    match trust_repo(&store, &target_dir, now_unix_ms()) {
        Ok(trusted) => {
            println!("trusted {}", trusted.canonical_repo_path);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch add <name> ...` and `latch add --from-env <file> [--shred]`.
pub async fn cmd_add(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let loaded_key = match load_or_create_master_key_with_backend(
        &paths.root,
        paths.master_key_override.as_deref(),
    ) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let custody_label = loaded_key.backend.to_string();
    let master_key = loaded_key.key;

    let mut from_env: Option<PathBuf> = None;
    let mut env_var: Option<String> = None;
    let mut shred = false;
    let mut route_names: Vec<String> = Vec::new();
    let mut url: Option<String> = None;
    let mut preset: Option<String> = None;
    let mut header_name: Option<String> = None;
    let mut header_prefix: Option<String> = None;
    let mut target_hub: Option<String> = None;
    let mut api_key_stdin = false;
    let mut web_mode = false;
    let mut no_open = false;
    let mut as_json = false;
    let mut ttl_secs = 300u64;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from-env" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    from_env = Some(PathBuf::from(p));
                } else {
                    eprintln!("error: --from-env requires a file path");
                    return ExitCode::from(2);
                }
            }
            "--env-var" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    env_var = Some(v.clone());
                } else {
                    eprintln!("error: --env-var requires a variable name");
                    return ExitCode::from(2);
                }
            }
            "--shred" => shred = true,
            "--url" | "--preset" | "--header" | "--hub" => {
                let flag = args[i].as_str();
                i += 1;
                let Some(v) = args.get(i).filter(|v| !v.starts_with('-')) else {
                    eprintln!("error: {flag} requires a value");
                    return ExitCode::from(2);
                };
                match flag {
                    "--url" => url = Some(v.clone()),
                    "--preset" => preset = Some(v.clone()),
                    "--header" => header_name = Some(v.clone()),
                    _ => target_hub = Some(v.clone()),
                }
            }
            "--prefix" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("error: --prefix requires a header prefix");
                    return ExitCode::from(2);
                };
                header_prefix = Some(v.clone());
            }
            "--api-key-stdin" => api_key_stdin = true,
            "--web" => web_mode = true,
            "--no-open" => no_open = true,
            "--json" => as_json = true,
            "--ttl" => {
                i += 1;
                if let Some(raw) = args.get(i)
                    && let Ok(parsed) = raw.parse::<u64>()
                {
                    ttl_secs = parsed;
                } else {
                    eprintln!("error: --ttl requires seconds (e.g. --ttl 300)");
                    return ExitCode::from(2);
                }
            }
            other if !other.starts_with('-') => {
                for part in other.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    route_names.push(part.to_owned());
                }
            }
            other => {
                eprintln!("error: unexpected argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if web_mode {
        let eff_custody = match target_hub.as_deref() {
            Some(alias) => format!("Hub '{alias}'"),
            None => custody_label.clone(),
        };
        let intake = match start_web_intake(
            paths.clone(),
            master_key,
            WebIntakeOptions {
                routes: route_names,
                custody_label: eff_custody.clone(),
                ttl_secs,
                url_override: url,
                preset_override: preset,
                header_name,
                header_prefix,
                target_hub,
            },
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };
        eprintln!("Open this one-time local page to seal credentials:");
        eprintln!("  {}", intake.url);
        if !no_open {
            let opener = if cfg!(target_os = "macos") {
                "open"
            } else {
                "xdg-open"
            };
            if let Ok(mut cmd) = scrubbed_command(opener, Vec::<(&str, &str)>::new()) {
                let _ = cmd
                    .arg(&intake.url)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn();
            }
        }
        return match intake.wait().await {
            WebIntakeOutcome::Sealed { routes } => {
                if is_daemon_alive(&paths.data_sock).await {
                    let _ = send_ctl(&paths.ctl_sock, &CtlRequest::Reload).await;
                }
                if as_json {
                    println!(
                        "{}",
                        serde_json::json!({ "sealed": routes, "custody": custody_label })
                    );
                } else {
                    println!("sealed {} route(s): {}", routes.len(), routes.join(", "));
                }
                ExitCode::SUCCESS
            }
            WebIntakeOutcome::Cancelled => {
                eprintln!("cancelled");
                ExitCode::from(1)
            }
            WebIntakeOutcome::TimedOut => {
                eprintln!("error: intake session timed out");
                ExitCode::from(1)
            }
        };
    }

    let route_name = route_names.first().cloned();

    if let Some(env_file) = from_env {
        let spec = ImportDotenvSpec {
            route_filter: route_name.as_deref(),
            env_var: env_var.as_deref(),
            url: url.as_deref(),
            preset: preset.as_deref(),
            header_name: header_name.as_deref(),
            header_prefix: header_prefix.as_deref(),
            shred,
        };
        return match import_from_dotenv(&paths, &master_key, &env_file, &spec) {
            Ok(res) => {
                if is_daemon_alive(&paths.data_sock).await {
                    let _ = send_ctl(&paths.ctl_sock, &CtlRequest::Reload).await;
                }
                println!(
                    "imported {} route(s): {}",
                    res.imported.len(),
                    res.imported.join(", ")
                );
                match res.scrub_outcome {
                    DotenvScrubOutcome::Unchanged => {}
                    DotenvScrubOutcome::Scrubbed {
                        removed_lines,
                        remaining_vars,
                    } => {
                        println!(
                            "scrubbed {removed_lines} secret line(s) from {} (preserved {remaining_vars} other var(s))",
                            env_file.display()
                        );
                    }
                    DotenvScrubOutcome::Deleted => {
                        println!("shredded and removed {}", env_file.display());
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    let Some(name) = route_name else {
        eprintln!(
            "usage: {} add <name> [--api-key-stdin] [--preset <p> | --url <u>] | {} add [routes...] --web | {} add [name] --from-env <.env> [--env-var <VAR>] [--shred]",
            brand::APP_NAME,
            brand::APP_NAME,
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };

    let secret = if api_key_stdin {
        let mut raw = String::new();
        if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
            eprintln!("error: failed reading stdin: {e}");
            return ExitCode::from(1);
        }
        Zeroizing::new(raw)
    } else if std::io::stdin().is_terminal() {
        match read_hidden_tty_secret(&name) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed reading secret from terminal: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        eprintln!(
            "error: stdin is not a TTY — run `{} add {name} --web` for a private browser card, or pipe via --api-key-stdin / --from-env <.env>",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };

    if let Some(hub_alias) = target_hub {
        return crate::cli::sync::push_api_key_to_hub_cli(
            &paths,
            &master_key,
            &hub_alias,
            &name,
            url,
            preset,
            header_name,
            header_prefix,
            secret,
            as_json,
        )
        .await;
    }

    match add_api_key_route(
        &paths,
        &master_key,
        &AddApiKeySpec {
            route_key: name.clone(),
            url,
            preset,
            header_name,
            header_prefix,
        },
        secret,
    ) {
        Ok(()) => {
            if is_daemon_alive(&paths.data_sock).await {
                let _ = send_ctl(&paths.ctl_sock, &CtlRequest::Reload).await;
            }
            println!("added route '{name}'");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch gate [gate-id] [--deny] [--yes] [-v] [--json]`.
///
/// With no gate ID, lists pending approvals cleanly in Swiss 2-column alignment
/// (quiet monochrome `no pending gates` when empty). With a gate ID, opens the
/// `latch`-native ActionCard approval flow.
pub async fn cmd_gate(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    if args.iter().any(|a| !a.starts_with('-')) {
        return cmd_approve(args).await;
    }

    let as_json = args.iter().any(|a| a == "--json");
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let store = match Store::open(&paths.db_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let gates = match store.list_pending_gates(now_unix_ms(), 50) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    if as_json {
        let rows: Vec<serde_json::Value> = gates
            .iter()
            .map(|g| {
                let card = ActionCard::decode_storage(&g.display_summary);
                serde_json::json!({
                    "id": format_gate_id(g.id),
                    "route": g.route,
                    "card": card,
                    "expires_at_ms": g.expires_at_ms,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned())
        );
        return ExitCode::SUCCESS;
    }

    if gates.is_empty() {
        println!("no pending gates");
        return ExitCode::SUCCESS;
    }

    let color = stderr_supports_color();
    for g in gates {
        let card = ActionCard::decode_storage(&g.display_summary);
        println!(
            "{:<36}  {:<18}  {}",
            format_gate_id(g.id),
            g.route,
            card.headline
        );
        if verbose {
            print!("{}", card.render_details(&g.request_digest, color));
        }
    }
    ExitCode::SUCCESS
}

/// Handles `latch approve <gate-id> [--deny] [--yes] [-v]`.
pub async fn cmd_approve(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(raw_id) = args.iter().find(|a| !a.starts_with('-')) else {
        eprintln!(
            "usage: {} approve <gate-id> [--deny] [--yes] [-v]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let mut deny = args.iter().any(|a| a == "--deny");
    let skip_prompt = args.iter().any(|a| a == "--yes");
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");

    let gate_id = match parse_gate_id(raw_id) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    // Fetch structured ActionCard and verify operator presence before approving.
    let store = match Store::open(&paths.db_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(gate) = store.get_gate_by_id(gate_id).ok().flatten() else {
        eprintln!("error: gate '{raw_id}' not found");
        return ExitCode::from(1);
    };
    let card = ActionCard::decode_storage(&gate.display_summary);
    if verbose {
        eprint!(
            "{}",
            card.render_details(&gate.request_digest, stderr_supports_color())
        );
    }

    // The daemon checks who approves. Without it, a write to the store cannot tell the operator
    // from the gated agent, so an approval needs the interactive prompt.
    let daemon = is_daemon_alive(&paths.data_sock).await;
    if !deny && (!skip_prompt || !daemon) {
        let presence = LocalUserPresence;
        match presence.verify_action_card(&card, Some(&gate.request_digest)) {
            Ok(()) => {}
            Err(crate::gate::GateError::Declined) => {
                deny = true;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if daemon {
        return match send_ctl(
            &paths.ctl_sock,
            &CtlRequest::DecideGate {
                gate_id: raw_id.clone(),
                approve: !deny,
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
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    let owner = match store.ensure_local_owner(now_unix_ms()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match store.decide_gate(gate_id, !deny, owner, now_unix_ms()) {
        Ok(true) => {
            println!("{} gate {raw_id}", if deny { "denied" } else { "approved" });
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("error: gate '{raw_id}' is not pending or has expired");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch run [--budget <usd>] [--route <r>] [--need <env>] [--gate "<M> <path>"] [--allow-unpriced] -- <cmd> ...`.
pub async fn cmd_run(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut opts = RunOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                opts.command = args[i + 1..].to_vec();
                break;
            }
            "--hub" => {
                i += 1;
                if let Some(h) = args.get(i) {
                    opts.hub = Some(h.clone());
                } else {
                    eprintln!("error: --hub requires a paired hub alias");
                    return ExitCode::from(2);
                }
            }
            "--profile" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    opts.profile = Some(p.clone());
                } else {
                    eprintln!("error: --profile requires a profile name");
                    return ExitCode::from(2);
                }
            }
            "--route" => {
                i += 1;
                if let Some(r) = args.get(i) {
                    opts.routes.push(r.clone());
                } else {
                    eprintln!("error: --route requires a route name");
                    return ExitCode::from(2);
                }
            }
            "--budget" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    eprintln!("error: --budget requires a decimal amount (e.g. 0.50 or 2.50USD)");
                    return ExitCode::from(2);
                };
                match parse_money_micros(raw) {
                    Ok(amount) => {
                        opts.budget_micros = Some(amount.micros);
                        opts.budget_currency = amount.currency;
                    }
                    Err(e) => {
                        eprintln!("error: invalid --budget '{raw}': {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--need" => {
                i += 1;
                if let Some(n) = args.get(i) {
                    opts.needs.push(n.clone());
                } else {
                    eprintln!("error: --need requires an environment variable name");
                    return ExitCode::from(2);
                }
            }
            "--gate" => {
                i += 1;
                if let Some(g) = args.get(i) {
                    opts.gate_paths.push(g.clone());
                } else {
                    eprintln!("error: --gate requires '<METHOD> <path>'");
                    return ExitCode::from(2);
                }
            }
            "--allow-unpriced" => opts.allow_unpriced = true,
            "--grant-file" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    opts.grant_file = Some(PathBuf::from(p));
                } else {
                    eprintln!("error: --grant-file requires a 0600 file path");
                    return ExitCode::from(2);
                }
            }
            "--holder-key-file" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    opts.holder_key_file = Some(PathBuf::from(p));
                } else {
                    eprintln!("error: --holder-key-file requires a 0600 file path");
                    return ExitCode::from(2);
                }
            }
            "--shred-grant" => opts.shred_grant = true,
            other if other.starts_with('-') => {
                eprintln!(
                    "error: unknown flag '{other}' (put '--' before the command if passing flags to the child)"
                );
                return ExitCode::from(2);
            }
            _ => {
                opts.command = args[i..].to_vec();
                break;
            }
        }
        i += 1;
    }

    match execute_run(&paths, opts).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
