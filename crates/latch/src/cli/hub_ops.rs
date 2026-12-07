//! Hub operator helpers: `latch hub init`, `install-service`, and `gate`.

use std::path::PathBuf;
use std::process::ExitCode;

use latch_kernel::brand;

use crate::action_card::{ActionCard, stderr_supports_color};
use crate::cli::hub::{flag_value, resolve_hub_state_dir};
use crate::daemon::render_hub_systemd_unit;
use crate::gate::LocalUserPresence;
use crate::hub::server::send_hub_ctl;
use crate::hub::state::{HubCtlRequest, HubCtlResponse};

/// Handles `latch hub gate [gate-id] [--deny] [--yes] [-v] [--json] [--state-dir <dir>]`.
pub async fn cmd_hub_gate(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let ctl_sock = state_dir.join("hub-ctl.sock");
    let as_json = args.iter().any(|a| a == "--json");
    let deny = args.iter().any(|a| a == "--deny");
    let assume_yes = args.iter().any(|a| a == "--yes");
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");

    let gate_id = first_positional_arg(args);
    if let Some(id) = gate_id {
        let approve = if deny {
            false
        } else if assume_yes {
            true
        } else {
            // Fetch pending gate summary for interactive confirmation.
            let card = match send_hub_ctl(&ctl_sock, &HubCtlRequest::ListGates).await {
                Ok(HubCtlResponse::Gates { gates }) => gates
                    .into_iter()
                    .find(|g| g.id == id)
                    .map(|g| ActionCard::decode_storage(&g.display_summary)),
                _ => None,
            };
            let card = card.unwrap_or_else(|| ActionCard::decode_storage(&id));
            if verbose && let Some(raw) = &card.raw_detail {
                eprintln!("  {raw}");
            }
            match LocalUserPresence.verify_action_card(&card, None) {
                Ok(()) => true,
                Err(crate::gate::GateError::Declined) => false,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            }
        };

        return match send_hub_ctl(
            &ctl_sock,
            &HubCtlRequest::DecideGate {
                gate_id: id,
                approve,
            },
        )
        .await
        {
            Ok(HubCtlResponse::Ok { message }) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Ok(HubCtlResponse::Error { message }) => {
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

    match send_hub_ctl(&ctl_sock, &HubCtlRequest::ListGates).await {
        Ok(HubCtlResponse::Gates { gates }) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&gates).unwrap_or_else(|_| "[]".to_owned())
                );
                return ExitCode::SUCCESS;
            }
            if gates.is_empty() {
                println!("no pending gates");
                return ExitCode::SUCCESS;
            }
            let color = stderr_supports_color();
            for g in &gates {
                let card = ActionCard::decode_storage(&g.display_summary);
                println!("{}  {}  {}", g.id, g.route, card.headline);
                if verbose {
                    println!("  digest  {}", g.request_digest_hex);
                    if let Some(raw) = &card.raw_detail {
                        let _ = color;
                        println!("  raw     {raw}");
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Ok(HubCtlResponse::Error { message }) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn first_positional_arg(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "--state-dir" | "--config") {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return Some(a.to_owned());
        }
        i += 1;
    }
    None
}

pub fn cmd_hub_init(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let config_path = flag_value(args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("hub.toml"));
    let force = args.iter().any(|a| a == "--force");
    if config_path.exists() && !force {
        eprintln!(
            "error: {} already exists (pass --force to overwrite)",
            config_path.display()
        );
        return ExitCode::from(1);
    }
    if let Some(parent) = config_path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        eprintln!("error: {e}");
        return ExitCode::from(1);
    }

    let bind = flag_value(args, "--bind").unwrap_or_else(|| "0.0.0.0:8443".to_owned());
    let owner = flag_value(args, "--owner").unwrap_or_else(|| "owner".to_owned());
    let public_line = match flag_value(args, "--public-url") {
        Some(u) => format!("public_url = \"{u}\"\n"),
        None => "# public_url = \"https://dev-hub.example.com:8443\"\n".to_owned(),
    };

    let template = format!(
        "[hub]\n\
         bind = \"{bind}\"\n\
         {public_line}\
         hot_reload_ms = 1000\n\
         global_budget_micros = 25000000\n\
         \n\
         [[members]]\n\
         subject = \"{owner}\"\n\
         role = \"owner\"\n\
         routes = [\"*\"]\n\
         \n\
         # [[routes]]\n\
         # key = \"openai\"\n\
         # kind = \"http\"\n\
         # url = \"https://api.openai.com\"\n\
         # secret_env = \"OPENAI_API_KEY\"\n\
         # budget_micros = 5000000\n\
         \n\
         # [external_custody]\n\
         # provider = \"sops\" # or \"1password\" | \"bitwarden\"\n\
         # file = \"secrets.sops.yaml\"\n\
         # [external_custody.items]\n\
         # openai = '[\"openai\"][\"api_key\"]'\n"
    );

    if let Err(e) = std::fs::write(&config_path, template) {
        eprintln!("error: {e}");
        return ExitCode::from(1);
    }
    println!("wrote {}", config_path.display());
    println!(
        "start with: {} hub serve --state-dir {} --config {}",
        brand::APP_NAME,
        state_dir.display(),
        config_path.display()
    );
    ExitCode::SUCCESS
}

pub fn cmd_hub_install_service(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let config_path = flag_value(args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("hub.toml"));
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/latch"));
    let unit = render_hub_systemd_unit(&exe, &state_dir, &config_path);

    if let Some(out_path) = flag_value(args, "--out").map(PathBuf::from) {
        if let Some(parent) = out_path.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
        if let Err(e) = std::fs::write(&out_path, &unit) {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
        println!("wrote {}", out_path.display());
    } else {
        print!("{unit}");
    }
    ExitCode::SUCCESS
}

pub fn print_hub_usage() {
    let app = brand::APP_NAME;
    println!(
        "Usage:\n  \
         {app} hub init [--state-dir <dir>] [--bind <addr>] [--public-url <host>] [--owner <name>]\n  \
         {app} hub serve [--config <hub.toml>] [--state-dir <dir>] [--bind <addr>]\n  \
         {app} hub pair --subject <name> [--role owner|admin|member] [--code NNN-NNN]\n  \
         {app} hub gate [gate-id] [--deny] [--yes] [-v] [--json] [--state-dir <dir>]\n  \
         {app} hub status [--state-dir <dir>]\n  \
         {app} hub reload [--state-dir <dir>]\n  \
         {app} hub revoke <subject|lease-id> [--state-dir <dir>]\n  \
         {app} hub sync-vault [--state-dir <dir>]\n  \
         {app} hub backup --out <file> --passphrase-env <VAR> [--state-dir <dir>]\n  \
         {app} hub restore --in <file> --state-dir <dir> --passphrase-env <VAR>\n  \
         {app} hub install-service [--state-dir <dir>] [--config <hub.toml>] [--out <file>]\n  \
         {app} hub stop [--state-dir <dir>]"
    );
}
