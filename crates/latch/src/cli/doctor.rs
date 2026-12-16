//! `latch doctor [--hubs]`: local daemon, custody, route, and optional remote Hub health checks.

use std::path::PathBuf;
use std::process::ExitCode;

use latch_kernel::brand;

use crate::compat::{IPC_PROTOCOL_VERSION, current_version, probe_hub_health};
use crate::config::{StatePaths, UserConfig};
use crate::custody::crypto::load_or_create_master_key_with_backend;
use crate::custody::oauth::now_unix_ms;
use crate::daemon::ipc::{DataRequest, DataResponse, send_data};
use crate::pipe::tunnel::load_sealed_hub_session;
use crate::store::Store;

pub async fn cmd_doctor(args: &[String]) -> ExitCode {
    let check_hubs = args.iter().any(|a| a == "--hubs");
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
                            if !has_key {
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
            }
            if let Some(s) = store.as_ref()
                && let Ok(hubs) = s.list_paired_hubs(64)
                && !hubs.is_empty()
            {
                println!("hubs:    {}", hubs.len());
                for h in hubs {
                    if check_hubs {
                        let ca_pem = loaded_key
                            .as_ref()
                            .and_then(|lk| {
                                load_sealed_hub_session(&paths.root, &lk.key, &h.alias)
                                    .ok()
                                    .flatten()
                            })
                            .and_then(|sess| sess.ca_cert_pem)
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
