//! Hub operator helpers: `latch hub init`, `install-service`, `gate` and `inbox`.

use std::path::PathBuf;
use std::process::ExitCode;

use latch_kernel::brand;
use tokio::signal::unix::{Signal, SignalKind, signal};

use crate::action_card::{ActionCard, stderr_supports_color};
use crate::cli::hub::{flag_value, resolve_hub_state_dir};
use crate::daemon::render_hub_systemd_unit;
use crate::gate::LocalUserPresence;
use crate::hub::server::send_hub_ctl;
use crate::hub::state::{HubCtlRequest, HubCtlResponse};

/// SIGTERM and Ctrl-C, caught from the moment this is made.
pub struct StopSignals {
    term: Signal,
    int: Signal,
    seen: bool,
}

impl StopSignals {
    pub fn catch() -> std::io::Result<Self> {
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
            seen: false,
        })
    }

    pub async fn first(&mut self) {
        if !self.seen {
            self.next().await;
            self.seen = true;
        }
    }

    /// Runs `last` to its end, or until a second signal. False if that cut it short.
    pub async fn finish(&mut self, last: impl Future<Output = ()>) -> bool {
        let second = async {
            self.first().await;
            self.next().await;
        };
        tokio::select! {
            () = last => true,
            () = second => {
                eprintln!("warning: stopped by a second signal, without finishing");
                false
            }
        }
    }

    async fn next(&mut self) {
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.int.recv() => {}
        }
    }
}

/// Handles `latch up --grant-stdin | --grant-file <path> [--holder-key-file <path>] [--alias <name>] [--shred-grant]`.
pub async fn cmd_up_grant(args: &[String]) -> ExitCode {
    if let Err(err) = crate::process::ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let shred = args.iter().any(|a| a == "--shred-grant");
    let holder_key = flag_value(args, "--holder-key-file").map(PathBuf::from);
    let grant = if args.iter().any(|a| a == "--grant-stdin") {
        crate::grant_bundle::load_grant_from_stdin()
    } else if let Some(path) = flag_value(args, "--grant-file") {
        crate::grant_bundle::load_grant_from_file(&PathBuf::from(path), shred)
    } else {
        eprintln!(
            "usage: {} up --grant-stdin | --grant-file <0600-path> [--holder-key-file <0600-path>] [--alias <name>] [--shred-grant]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let grant = match grant {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let alias = flag_value(args, "--alias").unwrap_or_else(|| {
        url::Url::parse(&grant.endpoint)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "grant".to_owned())
    });
    let paired = match grant.into_paired_session(alias.clone(), holder_key.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let paths = match crate::config::StatePaths::resolve() {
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
    let mk = match crate::custody::crypto::load_or_create_master_key(
        &paths.root,
        paths.master_key_override.as_deref(),
    ) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let hub_pk = crate::grant_bundle::decode_ed25519_32(&paired.hub_pk_b64, "hub_pk_b64")
        .unwrap_or([0u8; 32]);
    if let Ok(store) = crate::store::Store::open(&paths.db_file) {
        let _ = store.upsert_paired_hub(
            &alias,
            &paired.endpoint,
            hub_pk,
            crate::custody::oauth::now_unix_ms(),
        );
    }
    if let Err(e) = crate::pipe::tunnel::save_sealed_hub_session(&paths.root, &mk, &paired) {
        eprintln!("error: failed sealing grant session: {e}");
        return ExitCode::from(1);
    }
    println!(
        "alias={alias}  jti={}  routes={}",
        grant.jti,
        paired.routes.join(",")
    );
    ExitCode::SUCCESS
}

/// Handles `latch hub gate [gate-id] [--deny] [--yes] [-v] [--json] [--state-dir <dir>]`.
pub async fn cmd_hub_gate(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let ctl_sock = state_dir.join("hub-ctl.sock");
    let as_json = args.iter().any(|a| a == "--json");
    let deny = args.iter().any(|a| a == "--deny");
    let assume_yes = args.iter().any(|a| a == "--yes");
    let verbose = args.iter().any(|a| a == "-v" || a == "--verbose");

    let gate_id = first_positional_arg(args);
    let enroll = args.iter().any(|a| a == "--enroll-passkey");
    let passkey = args.iter().any(|a| a == "--passkey");
    if enroll || passkey {
        if deny || assume_yes || enroll == passkey || passkey != gate_id.is_some() {
            eprintln!("usage: latch hub gate --enroll-passkey | <gate-id> --passkey");
            return ExitCode::from(2);
        }
        return match send_hub_ctl(&ctl_sock, &HubCtlRequest::Passkey { gate_id }).await {
            Ok(HubCtlResponse::Ok { message }) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Ok(HubCtlResponse::Error { message }) | Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
            _ => ExitCode::FAILURE,
        };
    }
    if let Some(id) = gate_id {
        let approve = if deny {
            false
        } else if assume_yes {
            true
        } else {
            // Fetch pending gate summary & digest before prompting interactively.
            let found = match send_hub_ctl(&ctl_sock, &HubCtlRequest::ListGates).await {
                Ok(HubCtlResponse::Gates { gates }) => gates.into_iter().find(|g| g.id == id),
                Ok(HubCtlResponse::Error { message }) => {
                    eprintln!("error: {message}");
                    return ExitCode::from(1);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
                _ => None,
            };
            let Some(pending) = found else {
                eprintln!("error: gate '{id}' is not pending or has expired");
                return ExitCode::from(1);
            };
            let card = ActionCard::decode_storage(&pending.display_summary);
            let digest_bytes = decode_hex_32(&pending.request_digest_hex);
            if verbose {
                if let Some(d) = digest_bytes.as_ref() {
                    eprint!("{}", card.render_details(d, stderr_supports_color()));
                } else if let Some(raw) = &card.raw_detail {
                    eprintln!("  {raw}");
                }
            }
            match LocalUserPresence.verify_action_card(&card, digest_bytes.as_ref()) {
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

/// Handles `latch hub inbox pair|devices|unpair`.
pub async fn cmd_hub_inbox(args: &[String]) -> ExitCode {
    let Some(request) = super::inbox::parse(args) else {
        eprintln!(
            "usage: {} hub inbox {}",
            brand::APP_NAME,
            super::inbox::ACTIONS
        );
        return ExitCode::from(2);
    };
    let ctl_sock = resolve_hub_state_dir(args).join("hub-ctl.sock");
    match send_hub_ctl(&ctl_sock, &HubCtlRequest::Inbox { request }).await {
        Ok(HubCtlResponse::Ok { message }) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Ok(HubCtlResponse::Error { message }) | Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
        Ok(_) => ExitCode::FAILURE,
    }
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

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        out[i] = u8::try_from((hi << 4) | lo).ok()?;
    }
    Some(out)
}

/// What `latch hub status` prints of a running Hub.
pub(super) fn print_hub_status(status: HubCtlResponse) {
    let HubCtlResponse::Status {
        version,
        protocol,
        hub_pk_b64,
        routes,
        active_revocations,
        pairing_stopped,
        tool_rules_unknown,
    } = status
    else {
        return;
    };
    if let Some(v) = version {
        let p = protocol.unwrap_or(crate::compat::HUB_PROTOCOL_VERSION);
        println!("version={v} (protocol v{p})");
    }
    println!("hub_pk={hub_pk_b64}");
    println!("routes={}", routes.join(","));
    println!("revoked_roots={active_revocations}");
    if pairing_stopped {
        println!("pairing=stopped (too many wrong codes; `hub pair` makes a new one)");
    }
    if !tool_rules_unknown.is_empty() {
        println!(
            "tool_calls_refused={} (the hub may lack their tool rules; a plain API needs none, and for an MCP server push the route again or set tool_rules_complete = true in hub.toml)",
            tool_rules_unknown.join(",")
        );
    }
}

pub fn print_hub_usage() {
    let app = brand::APP_NAME;
    println!(
        "Usage:\n  \
         {app} hub init [--state-dir <dir>] [--config <hub.toml>] [--bind <addr>] [--public-url <host>] [--owner <name>] [--force]\n  \
         {app} hub serve [--config <hub.toml>] [--state-dir <dir>] [--bind <addr>] [--master-key-file <path>]\n  \
         {app} hub pair --subject <name> [--role owner|admin|member (default: from hub.toml)] [--code NNN-NNN] [--state-dir <dir>]\n  \
         {app} hub pull <alias> [--json]\n  \
         {app} hub push <alias> [routes...] [--dry-run|--diff] [--keep-oauth] [--replace] [--json]\n  \
         {app} hub gate --enroll-passkey | <gate-id> --passkey\n  \
         {app} hub gate [gate-id] [--deny] [--yes] [-v] [--json] [--state-dir <dir>]\n  \
         {app} hub inbox pair [--label <name>] | devices | unpair <kid> [--state-dir <dir>]\n  \
         {app} hub spend [--by agent] [--tree | --pending | --settle <operation> <amount>] [--json] [--state-dir <dir>]\n  \
         {app} hub status [--state-dir <dir>]\n  \
         {app} hub reload [--state-dir <dir>]\n  \
         {app} hub revoke <subject|lease-id> [--state-dir <dir>]\n  \
         {app} hub sync-vault [--state-dir <dir>]\n  \
         {app} hub backup --out <file> --passphrase-env <VAR> [--state-dir <dir>] [--master-key-file <path>]\n  \
         {app} hub restore --in <file> --state-dir <dir> --passphrase-env <VAR>\n  \
         {app} hub install-service [--state-dir <dir>] [--config <hub.toml>] [--out <file>]\n  \
         {app} hub stop [--state-dir <dir>]"
    );
}
