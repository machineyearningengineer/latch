//! CLI handlers for Hub pull/push, remote intake (`--hub`), local encrypted backup/restore,
//! and ephemeral SPAKE2+ peer transfer (`latch send` / `latch receive`).

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use latch_kernel::brand;
use zeroize::Zeroizing;

use super::revoke::HANDOFF_DIR;
use crate::add::read_hidden_tty_secret;
use crate::cli::hub::flag_value;
use crate::config::{RouteConfig, StatePaths, UserConfig};
use crate::custody::ApiKeySecret;
use crate::custody::crypto::load_or_create_master_key;
use crate::custody::moving::NotMoved;
use crate::custody::new_url::shown;
use crate::custody::oauth::{now_unix_ms, run_interactive_login};
use crate::custody::{InteractiveBrowserPrompt, OAuthStaticConfig};
use crate::grant_bundle::ensure_private_file_mode;
use crate::hub::custody_sync::{
    CredentialKind, PushRouteSpec, pull_hub_metadata, push_routes_to_hub, push_single_route_to_hub,
};
use crate::local_clone::{
    LocalExportOptions, NO_LOGIN_IN_BACKUP, create_local_backup, restore_local_backup,
};
use crate::peer_transfer::{receive_peer_transfer, start_peer_transfer_server};
use crate::presets::PresetRegistry;
use crate::process::ensure_not_inside_lease;
use crate::store::Store;

/// Handles `latch hub pull <alias> [--json]` (and `latch pull <alias>`).
pub async fn cmd_hub_pull(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(alias) = args.iter().find(|a| !a.starts_with('-')).cloned() else {
        eprintln!("usage: {} hub pull <alias> [--json]", brand::APP_NAME);
        return ExitCode::from(2);
    };
    let as_json = args.iter().any(|a| a == "--json");
    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match pull_hub_metadata(&paths, &mk, &alias).await {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "pulled hub '{}' ({}, v{}) — {} route(s), {} preset(s)",
                    report.alias,
                    report.endpoint,
                    report.hub_version,
                    report.routes.len(),
                    report.presets_synced
                );
                if !report.added_routes.is_empty() {
                    println!("  added:   {}", report.added_routes.join(", "));
                }
                if !report.removed_routes.is_empty() {
                    println!("  removed: {}", report.removed_routes.join(", "));
                }
                for r in &report.routes {
                    let sealed = if r.has_secret { "sealed" } else { "no-secret" };
                    let url = shown(&r.url);
                    let url = url.as_deref().unwrap_or("a URL that can't be read");
                    println!("  {:16} {:6} {:10} {url}", r.key, r.kind, sealed);
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch hub push <alias> [routes...] [--dry-run | --diff] [--keep-oauth] [--replace] [--json]`.
pub async fn cmd_hub_push(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let dry_run = args.iter().any(|a| a == "--dry-run" || a == "--diff");
    let keep_oauth = args.iter().any(|a| a == "--keep-oauth");
    let replace = args.iter().any(|a| a == "--replace");
    let as_json = args.iter().any(|a| a == "--json");
    let positionals: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    let Some(alias) = positionals.first().cloned() else {
        eprintln!(
            "usage: {} hub push <alias> [routes...] [--dry-run|--diff] [--keep-oauth] [--replace] [--json]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let routes: Vec<String> = positionals[1..].to_vec();
    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match push_routes_to_hub(&paths, &mk, &alias, &routes, dry_run, keep_oauth, replace).await {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                let prefix = if report.dry_run { "dry-run " } else { "" };
                println!(
                    "{prefix}push to hub '{}': {} created, {} updated, {} unchanged",
                    report.alias,
                    report.response.created,
                    report.response.updated,
                    report.response.unchanged
                );
                for item in &report.response.results {
                    let s = if item.secret_sealed {
                        "secret sealed"
                    } else if report.dry_run {
                        "preview"
                    } else {
                        "metadata only"
                    };
                    println!(
                        "  {:16} {:10} ({}, {s})",
                        item.key, item.action, item.credential_kind
                    );
                }
                if !report.oauth_handed_off.is_empty() {
                    println!(
                        "  oauth custody handed off to hub (removed locally): {}",
                        report.oauth_handed_off.join(", ")
                    );
                }
                if !report.oauth_kept_local.is_empty() {
                    eprintln!(
                        "warning: kept local OAuth refresh token(s) for [{}]; rotating refresh tokens may collide if used on both laptop and hub",
                        report.oauth_kept_local.join(", ")
                    );
                }
            }
            moved_or_not(&report.oauth_not_moved)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Pushes a single API key directly to paired Hub `hub_alias` (used by `latch add <name> --hub <alias>`).
#[allow(clippy::too_many_arguments)]
pub async fn push_api_key_to_hub_cli(
    paths: &StatePaths,
    master_key: &crate::custody::crypto::MasterKey,
    hub_alias: &str,
    route_key: &str,
    url: Option<String>,
    preset: Option<String>,
    header_name: Option<String>,
    header_prefix: Option<String>,
    secret: Zeroizing<String>,
    as_json: bool,
) -> ExitCode {
    let presets = PresetRegistry::load(Some(&paths.root.join("presets")), None);
    let preset_lookup = preset.as_deref().unwrap_or(route_key);
    let provider = presets.provider(preset_lookup);
    let Some(eff_url) = url.or_else(|| provider.map(|p| p.base_url.clone())) else {
        eprintln!(
            "error: route '{route_key}' is not a known preset — pass --url <https://...> or --preset <name>"
        );
        return ExitCode::from(2);
    };
    let hdr_name = header_name
        .or_else(|| provider.map(|p| p.auth_header.clone()))
        .unwrap_or_else(|| "authorization".to_owned());
    let hdr_prefix = header_prefix
        .or_else(|| provider.map(|p| p.auth_prefix.clone()))
        .unwrap_or_else(|| "Bearer ".to_owned());
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        eprintln!("error: secret cannot be empty");
        return ExitCode::from(2);
    }
    let api_json = match serde_json::to_string(&ApiKeySecret {
        header_name: hdr_name.clone(),
        header_prefix: hdr_prefix.clone(),
        value: trimmed.to_owned(),
    }) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let allow_loopback = url::Url::parse(&eff_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .is_some_and(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1"));
    let spec = PushRouteSpec {
        key: route_key.to_owned(),
        kind: "http".to_owned(),
        url: eff_url,
        auth_header: Some(hdr_name),
        auth_prefix: Some(hdr_prefix),
        budget_micros: None,
        allow_unpriced: false,
        allow_loopback,
        blocked_tools: Vec::new(),
        credential_kind: CredentialKind::ApiKey,
        secret_value: Some(api_json),
        issuer: None,
        token_origin: None,
        config_json: "{}".to_owned(),
        transfer_id: None,
    };
    match push_single_route_to_hub(paths, master_key, hub_alias, spec).await {
        Ok(resp) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "sealed route '{route_key}' directly on hub '{hub_alias}' (zero local copy)"
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Runs OAuth 2.1 PKCE login locally in the laptop's browser and hands the resulting token set
/// straight to paired Hub `hub_alias`, scrubbing any temporary local secret.
pub async fn cmd_login_to_hub(
    route: &str,
    hub_alias: &str,
    url_override: Option<&str>,
    client_secret: Option<Zeroizing<String>>,
) -> ExitCode {
    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let cfg = UserConfig::load(&paths.config_file).unwrap_or_default();
    let route_cfg = cfg.routes.get(route);
    let Some(url_str) = url_override
        .map(str::to_owned)
        .or_else(|| route_cfg.and_then(|r| r.url.clone()))
    else {
        eprintln!(
            "error: route '{route}' has no local URL — pass --url <https://...> when using --hub {hub_alias}"
        );
        return ExitCode::from(2);
    };

    // Perform OAuth PKCE in a temporary isolated scratch DB so zero OAuth token remains on the laptop.
    super::revoke::sweep_handoffs(&paths.root);
    let scratch_dir = paths
        .root
        .join(format!("{HANDOFF_DIR}{}", uuid::Uuid::now_v7()));
    let scratch_db = scratch_dir.join("tmp.db");
    let res = async {
        let mut store = Store::open(&scratch_db).map_err(|e| e.to_string())?;
        let now = now_unix_ms();
        let owner_id = store.ensure_local_owner(now).map_err(|e| e.to_string())?;
        let tmp_route = route_cfg.cloned().unwrap_or(RouteConfig {
            kind: "oauth2".to_owned(),
            description: None,
            url: Some(url_str.clone()),
            command: None,
            args: Vec::new(),
            cwd: None,
            lifecycle: "on-demand".to_owned(),
            blocked_tools: Vec::new(),
            gate_tools: Vec::new(),
            ungated_operations: std::collections::BTreeMap::new(),
            ungated_listing: std::collections::BTreeSet::new(),
            ungated_limits: std::collections::BTreeMap::new(),
            allow_destructive: false,
            require_env: Vec::new(),
            oauth: None,
            actions: std::collections::BTreeMap::new(),
            silence_secs: None,
            lease_channel: false,
            argument_rules: Vec::new(),
        });
        let config_json = serde_json::to_string(&tmp_route).unwrap_or_else(|_| "{}".to_owned());
        let acct = store
            .upsert_account(&crate::store::UpsertAccount {
                owner_id,
                route_key: route,
                kind: "oauth2",
                destination_origin: &tmp_route.destination_origin(),
                issuer: None,
                token_origin: None,
                config_json: &config_json,
                now_ms: now,
            })
            .map_err(|e| e.to_string())?;
        let acct_id = acct.id;
        let account = store
            .get_account(owner_id, route)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "temporary account lookup failed".to_owned())?;
        let static_cfg: OAuthStaticConfig = tmp_route.oauth.clone().unwrap_or_default();
        let prompt = InteractiveBrowserPrompt;
        run_interactive_login(
            &mut store,
            &mk,
            &account,
            &url_str,
            &static_cfg,
            client_secret,
            &prompt,
            tmp_route.allows_loopback(),
            // The Hub has the route, and gets the URL with the login.
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        let updated_acct = store
            .get_account(owner_id, route)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "oauth account missing after login".to_owned())?;
        let sealed = store
            .get_secret(acct_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "oauth token missing after login".to_owned())?;
        let plain = mk
            .unseal(&acct_id, &sealed.ciphertext)
            .map_err(|e| e.to_string())?;
        let token_json = Zeroizing::new(
            String::from_utf8(plain.as_slice().to_vec())
                .map_err(|_| "non-utf8 oauth token".to_owned())?,
        );
        let spec = PushRouteSpec {
            key: route.to_owned(),
            kind: "http".to_owned(),
            url: url_str.clone(),
            auth_header: Some("authorization".to_owned()),
            auth_prefix: Some("Bearer ".to_owned()),
            budget_micros: None,
            allow_unpriced: false,
            allow_loopback: tmp_route.allows_loopback(),
            blocked_tools: tmp_route.blocked_tools.clone(),
            credential_kind: CredentialKind::Oauth2,
            secret_value: Some(token_json.as_str().to_owned()),
            issuer: updated_acct.issuer,
            token_origin: updated_acct.token_origin,
            config_json: updated_acct.config_json,
            transfer_id: None,
        };
        push_single_route_to_hub(&paths, &mk, hub_alias, spec).await
    }
    .await;
    let _ = std::fs::remove_dir_all(&scratch_dir);

    match res {
        Ok(_) => {
            println!(
                "authenticated '{route}' and handed OAuth custody to hub '{hub_alias}' (zero local token kept)"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch backup <file> [--route <r>...] [--passphrase-file <path> | --passphrase-env <VAR>] [--json]`.
pub async fn cmd_local_backup(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    if args.iter().any(|a| a == "--move-oauth") {
        eprintln!("error: {NO_LOGIN_IN_BACKUP}");
        return ExitCode::from(2);
    }
    let Some(out_file) =
        first_positional(args, &["--route", "--passphrase-file", "--passphrase-env"])
    else {
        eprintln!(
            "usage: {} backup <out.latch> [--route <r>...] [--passphrase-file <0600-path> | --passphrase-env <VAR>] [--json]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let as_json = args.iter().any(|a| a == "--json");
    let route_filter = collect_repeated_flag(args, "--route");
    let passphrase = match resolve_passphrase(args, "backup passphrase (min 12 chars)") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match create_local_backup(
        &paths,
        &mk,
        &passphrase,
        &PathBuf::from(&out_file),
        &LocalExportOptions {
            route_filter,
            move_oauth: false,
        },
    )
    .await
    {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "wrote encrypted local backup {} ({} bytes): {} route(s), {} static key(s), {} preset(s)",
                    out_file,
                    report.bytes,
                    report.routes_exported,
                    report.static_keys_exported,
                    report.presets_exported
                );
                if !report.oauth_skipped.is_empty() {
                    println!(
                        "  Logins left out: {}. After a restore, run `{app} login <route>` for each, or move them with `{app} send --move-oauth`",
                        report.oauth_skipped.join(", "),
                        app = brand::APP_NAME
                    );
                }
                print_keys_skipped(&report.keys_skipped);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch restore <file> [--replace] [--passphrase-file <path> | --passphrase-env <VAR>] [--json]`.
pub fn cmd_local_restore(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(in_file) = first_positional(args, &["--passphrase-file", "--passphrase-env"]) else {
        eprintln!(
            "usage: {} restore <in.latch> [--replace] [--passphrase-file <0600-path> | --passphrase-env <VAR>] [--json]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let replace = args.iter().any(|a| a == "--replace");
    let as_json = args.iter().any(|a| a == "--json");
    let passphrase = match resolve_passphrase(args, "backup passphrase") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match restore_local_backup(&PathBuf::from(&in_file), &passphrase, &paths, &mk, replace) {
        Ok(mut report) => {
            let (kept, taken) = (&mut report.url_kept, &mut report.routes_restored);
            let settled = super::new_urls::ask(&paths, kept, taken, as_json);
            print_restore_report(&report, as_json);
            if !report.oauth_refused.is_empty() {
                eprintln!(
                    "warning: this archive has logins, which were not restored: {}. Another machine may have restored them, and a login works on one only. A login already here is not replaced. Without one, run `{} login <route>`",
                    report.oauth_refused.join(", "),
                    brand::APP_NAME
                );
            }
            if !report.keys_skipped.is_empty() {
                eprintln!(
                    "warning: this archive has API keys, which were not restored, as their routes have a login here: {}. To use a key instead, add it again with `{} add`",
                    report.keys_skipped.join(", "),
                    brand::APP_NAME
                );
            }
            ExitCode::from(u8::from(!settled))
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch send [--bind <addr>] [--ttl <secs>] [--route <r>...] [--move-oauth] [--json]`.
pub async fn cmd_send(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let bind_raw = flag_value(args, "--bind").unwrap_or_else(|| "0.0.0.0:0".to_owned());
    let bind_addr: SocketAddr = match bind_raw.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: invalid --bind '{bind_raw}': {e}");
            return ExitCode::from(2);
        }
    };
    let ttl_secs: u64 = flag_value(args, "--ttl")
        .and_then(|s| s.parse().ok())
        .unwrap_or(180)
        .clamp(10, 600);
    let move_oauth = args.iter().any(|a| a == "--move-oauth");
    let as_json = args.iter().any(|a| a == "--json");
    let route_filter = collect_repeated_flag(args, "--route");

    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let handle = match start_peer_transfer_server(
        paths,
        mk,
        bind_addr,
        Duration::from_secs(ttl_secs),
        LocalExportOptions {
            route_filter,
            move_oauth,
        },
        None,
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let host_hint = if handle.addr.ip().is_unspecified() {
        "<this-machine-ip>".to_owned()
    } else {
        handle.addr.ip().to_string()
    };
    eprintln!("waiting for receiver (expires in {ttl_secs}s, 1-shot SPAKE2+ encrypted):");
    eprintln!(
        "  {} receive {}@{host_hint}:{}",
        brand::APP_NAME,
        handle.code,
        handle.addr.port()
    );

    match handle.result_rx.await {
        Ok(Ok(report)) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "sent {} route(s), {} static key(s), {} preset(s) ({} bytes)",
                    report.routes_exported,
                    report.static_keys_exported,
                    report.presets_exported,
                    report.bytes
                );
                if !report.oauth_moved.is_empty() {
                    println!(
                        "  moved OAuth custody (scrubbed locally): {}",
                        report.oauth_moved.join(", ")
                    );
                }
                print_keys_skipped(&report.keys_skipped);
            }
            moved_or_not(&report.oauth_not_moved)
        }
        Ok(Err(e)) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
        Err(_) => {
            eprintln!("error: peer transfer interrupted");
            ExitCode::from(1)
        }
    }
}

/// Handles `latch receive <code>@<host:port> [--replace] [--json]`.
pub async fn cmd_receive(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(target) = args.iter().find(|a| !a.starts_with('-')).cloned() else {
        eprintln!(
            "usage: {} receive <code>@<host:port> [--replace] [--json]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let replace = args.iter().any(|a| a == "--replace");
    let as_json = args.iter().any(|a| a == "--json");
    let (paths, mk) = match resolve_local_paths_and_key() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match receive_peer_transfer(&target, &paths, &mk, replace).await {
        Ok(mut report) => {
            let (kept, taken) = (&mut report.url_kept, &mut report.routes_restored);
            let settled = super::new_urls::ask(&paths, kept, taken, as_json);
            print_restore_report(&report, as_json);
            if report.oauth_refused.is_empty() {
                return ExitCode::from(u8::from(!settled));
            }
            eprintln!(
                "error: not moved: {}. The other machine runs an older {app}, which can't move a login safely, and keeps it. Update {app} there, then send again",
                report.oauth_refused.join(", "),
                app = brand::APP_NAME
            );
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_keys_skipped(routes: &[String]) {
    if !routes.is_empty() {
        println!(
            "  API keys omitted, as their routes are oauth2 now (change the kind back in the config to use them): {}",
            routes.join(", ")
        );
    }
}

/// Fails, naming each route, if a token was to move and is still here.
fn moved_or_not(kept: &[NotMoved]) -> ExitCode {
    for token in kept {
        eprintln!("error: '{}' was not moved: {}", token.route, token.reason);
    }
    if kept.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_restore_report(report: &crate::local_clone::LocalRestoreReport, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_owned())
        );
        return;
    }
    println!(
        "restored {} route(s), sealed {} static key(s) into local custody, {} preset(s)",
        report.routes_restored, report.static_keys_sealed, report.presets_restored
    );
    if !report.oauth_restored.is_empty() {
        println!("  moved OAuth routes: {}", report.oauth_restored.join(", "));
    }
    if !report.oauth_reauth_needed.is_empty() {
        println!(
            "  re-auth OAuth routes on this machine: {} login {}",
            brand::APP_NAME,
            report.oauth_reauth_needed.join("  # or: ")
        );
    }
}

fn resolve_local_paths_and_key() -> Result<(StatePaths, crate::custody::crypto::MasterKey), String>
{
    let paths = StatePaths::resolve().map_err(|e| e.to_string())?;
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let mk = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
        .map_err(|e| e.to_string())?;
    Ok((paths, mk))
}

fn resolve_passphrase(args: &[String], prompt_label: &str) -> Result<Zeroizing<String>, String> {
    if let Some(p) = flag_value(args, "--passphrase-file") {
        let path = PathBuf::from(p);
        ensure_private_file_mode(&path, "passphrase file")?;
        let raw = Zeroizing::new(
            std::fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?,
        );
        return Ok(Zeroizing::new(
            raw.trim_end_matches(['\r', '\n']).to_owned(),
        ));
    }
    if let Some(var) = flag_value(args, "--passphrase-env") {
        let val =
            std::env::var(&var).map_err(|_| format!("passphrase env var '{var}' is not set"))?;
        return Ok(Zeroizing::new(val));
    }
    if std::io::stdin().is_terminal() {
        return read_hidden_tty_secret(prompt_label).map_err(|e| e.to_string());
    }
    Err(
        "pass --passphrase-file <0600-path> or --passphrase-env <VAR> when stdin is not a TTY"
            .to_owned(),
    )
}

fn first_positional(args: &[String], value_flags: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if value_flags.contains(&a) {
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

fn collect_repeated_flag(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag
            && let Some(v) = args.get(i + 1)
            && !v.starts_with('-')
        {
            out.push(v.clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}
