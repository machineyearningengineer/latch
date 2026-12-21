//! CLI subcommands for M4 Remote Hub (`latch hub ...`), SPAKE2+ pairing (`latch up <code>@<host>`),
//! zero-secret CI OIDC (`latch up --oidc`), and offline Ed25519 lease attenuation (`latch grant`).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use latch_kernel::{
    CaveatSpec, LeaseId, PublicKeyBytes, RouteKey, RouteScope, brand, decode_lease_chain,
    encode_lease_chain, parse_money_micros,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cli::hub_ops::{cmd_hub_gate, cmd_hub_init, cmd_hub_install_service, print_hub_usage};
use crate::config::StatePaths;
use crate::custody::crypto::{load_hub_master_key, load_or_create_master_key};
use crate::custody::oauth::now_unix_ms;
use crate::hub::backup::{create_hub_backup, restore_hub_backup};
use crate::hub::server::{send_hub_ctl, start_hub_server};
use crate::hub::state::{HubCtlRequest, HubCtlResponse};
use crate::pipe::tunnel::{
    PairedHubSession, exchange_ci_oidc, load_sealed_hub_session, pair_with_hub,
    save_sealed_hub_session,
};
use crate::process::ensure_not_inside_lease;
use crate::store::Store;

/// Dispatches `latch hub <subcommand>`.
pub async fn cmd_hub(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }

    let Some(sub) = args.first().map(String::as_str) else {
        print_hub_usage();
        return ExitCode::from(2);
    };
    let rest = &args[1..];

    match sub {
        "spend" => super::spend::command(rest, true).await,
        "init" => cmd_hub_init(rest),
        "install-service" => cmd_hub_install_service(rest),
        "serve" => cmd_hub_serve(rest).await,
        "pair" => cmd_hub_pair(rest).await,
        "pull" => crate::cli::sync::cmd_hub_pull(rest).await,
        "push" => crate::cli::sync::cmd_hub_push(rest).await,
        "status" => cmd_hub_ctl_simple(rest, HubCtlRequest::Status).await,
        "reload" => cmd_hub_ctl_simple(rest, HubCtlRequest::Reload).await,
        "sync-vault" => cmd_hub_ctl_simple(rest, HubCtlRequest::SyncVault).await,
        "stop" => cmd_hub_ctl_simple(rest, HubCtlRequest::Shutdown).await,
        "revoke" => cmd_hub_revoke(rest).await,
        "gate" => cmd_hub_gate(rest).await,
        "backup" => cmd_hub_backup(rest),
        "restore" => cmd_hub_restore(rest),
        "-h" | "--help" | "help" => {
            print_hub_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unknown hub subcommand '{other}'");
            print_hub_usage();
            ExitCode::from(2)
        }
    }
}

/// Handles `latch up <code>@<host>` SPAKE2+ pairing.
pub async fn cmd_up_pair(target: &str, args: &[String]) -> ExitCode {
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
    let alias = flag_value(args, "--alias");
    let ca_pem = match load_optional_ca_cert(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match pair_with_hub(target, &paths, alias.as_deref(), ca_pem.as_deref()).await {
        Ok(sess) => {
            if args.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "alias": sess.alias,
                        "endpoint": sess.endpoint,
                        "subject": sess.subject,
                        "role": sess.role,
                        "root_lease_id": sess.root_lease_id,
                        "routes": sess.routes,
                    }))
                    .unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "paired hub '{}' ({}) as {} ({})",
                    sess.alias, sess.endpoint, sess.subject, sess.role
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

/// Handles `latch up --oidc --hub <url> [--jwt <tok> | --jwt-env <VAR>] [--ca-cert <pem>]`.
pub async fn cmd_up_oidc(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(hub_url) = flag_value(args, "--hub") else {
        eprintln!(
            "usage: {} up --oidc --hub <https://host> [--alias <name>] [--jwt <token> | --jwt-env <VAR>] [--ca-cert <pem>] [--json]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };

    let jwt = if let Some(inline) = flag_value(args, "--jwt") {
        Zeroizing::new(inline)
    } else if let Some(var) = flag_value(args, "--jwt-env") {
        match std::env::var(&var) {
            Ok(v) if !v.trim().is_empty() => Zeroizing::new(v),
            _ => {
                eprintln!("error: env var '{var}' is empty or unset");
                return ExitCode::from(1);
            }
        }
    } else if let Ok(v) = std::env::var("LATCH_OIDC_TOKEN")
        && !v.trim().is_empty()
    {
        Zeroizing::new(v)
    } else {
        eprintln!("error: provide --jwt <token>, --jwt-env <VAR>, or LATCH_OIDC_TOKEN");
        return ExitCode::from(2);
    };

    let ca_pem = match load_optional_ca_cert(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let alias = flag_value(args, "--alias").unwrap_or_else(|| {
        url::Url::parse(&hub_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "ci".to_owned())
    });

    match exchange_ci_oidc(&hub_url, &jwt, ca_pem.as_deref()).await {
        Ok(sess) => {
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
            let mk = match load_or_create_master_key(
                &paths.root,
                paths.master_key_override.as_deref(),
            ) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            };
            let hub_pk_b64 = sess.hub_pk_b64.clone().unwrap_or_default();
            let hub_pk_bytes = URL_SAFE_NO_PAD
                .decode(&hub_pk_b64)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .unwrap_or([0u8; 32]);
            let paired = PairedHubSession {
                alias: alias.clone(),
                endpoint: hub_url.clone(),
                hub_pk_b64,
                subject: format!("workload:{}", sess.workload),
                role: "member".to_owned(),
                root_lease_id: sess.root_lease_id.clone(),
                lease_chain_b64: sess.lease_chain_b64.clone(),
                device_seed_b64: sess.device_seed_b64.clone(),
                expires_at_ms: sess.expires_at_ms,
                routes: sess.routes.clone(),
                ca_cert_pem: ca_pem
                    .as_deref()
                    .map(|b| String::from_utf8_lossy(b).into_owned()),
            };
            if let Ok(store) = Store::open(&paths.db_file) {
                let _ = store.upsert_paired_hub(&alias, &hub_url, hub_pk_bytes, now_unix_ms());
            }
            if let Err(e) = save_sealed_hub_session(&paths.root, &mk, &paired) {
                eprintln!("error: failed persisting OIDC session: {e}");
                return ExitCode::from(1);
            }

            if args.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&sess).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "alias={alias}  workload={}  root_lease={}  routes={}",
                    sess.workload,
                    sess.root_lease_id,
                    sess.routes.join(",")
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

/// Offline Ed25519 caveat attenuation (`latch grant --hub <alias> [--route <r>] [--budget <usd>] [--read-only]`).
pub async fn cmd_grant(args: &[String]) -> ExitCode {
    if let Err(err) = ensure_not_inside_lease() {
        eprintln!("error: {err}");
        return ExitCode::from(2);
    }
    let Some(alias) = flag_value(args, "--hub") else {
        eprintln!(
            "usage: {} grant --hub <alias> [--route <r>] [--budget <usd>] [--read-only] [--ttl <secs>]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };

    let paths = match StatePaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let master_key =
        match load_or_create_master_key(&paths.root, paths.master_key_override.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };
    let session = match load_sealed_hub_session(&paths.root, &master_key, &alias) {
        Ok(Some(s)) => s,
        Ok(None) => {
            eprintln!("error: hub '{alias}' is not paired");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let Ok(parent_seed_vec) = URL_SAFE_NO_PAD.decode(&session.device_seed_b64) else {
        eprintln!("error: corrupted paired hub key");
        return ExitCode::from(1);
    };
    let Ok(parent_seed): Result<[u8; 32], _> = parent_seed_vec.try_into() else {
        eprintln!("error: invalid paired hub seed length");
        return ExitCode::from(1);
    };
    let parent_key = SigningKey::from_bytes(&parent_seed);

    let Ok(chain_bytes) = URL_SAFE_NO_PAD.decode(&session.lease_chain_b64) else {
        eprintln!("error: corrupted lease chain");
        return ExitCode::from(1);
    };
    let chain = match decode_lease_chain(&chain_bytes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let holder_pk_arg = flag_value(args, "--holder-pk");
    let save_as_arg = flag_value(args, "--save-as");
    if holder_pk_arg.is_some() && save_as_arg.is_some() {
        eprintln!(
            "error: --holder-pk cannot be combined with --save-as (private key lives in target VM)"
        );
        return ExitCode::from(2);
    }

    let (child_pk, holder_seed_b64): (PublicKeyBytes, Option<String>) =
        if let Some(raw_pk) = holder_pk_arg.as_deref() {
            match crate::grant_bundle::decode_ed25519_32(raw_pk, "--holder-pk") {
                Ok(pk) => (PublicKeyBytes(pk), None),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            }
        } else {
            let mut child_seed = Zeroizing::new([0u8; 32]);
            if let Err(e) = getrandom::fill(&mut *child_seed) {
                eprintln!("error: rng failed: {e}");
                return ExitCode::from(1);
            }
            let child_key = SigningKey::from_bytes(&child_seed);
            let pk = PublicKeyBytes(child_key.verifying_key().to_bytes());
            (pk, Some(URL_SAFE_NO_PAD.encode(*child_seed)))
        };

    let mut routes = BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--route"
            && let Some(r) = args.get(i + 1)
        {
            match RouteKey::parse(r) {
                Ok(rk) => {
                    routes.insert(rk);
                }
                Err(e) => {
                    eprintln!("error: invalid route '{r}': {e}");
                    return ExitCode::from(2);
                }
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    let (parent_exp, parent_budget, parent_routes, parent_ro) = match chain.effective_bounds() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: invalid parent lease chain: {e}");
            return ExitCode::from(1);
        }
    };
    let route_scope = if routes.is_empty() {
        parent_routes.clone()
    } else {
        RouteScope::Only(routes.clone())
    };

    let budget_micros = match flag_value(args, "--budget") {
        Some(raw) => match parse_money_micros(&raw) {
            Ok(amount) => Some(amount.micros),
            Err(e) => {
                eprintln!("error: invalid --budget '{raw}': {e}");
                return ExitCode::from(2);
            }
        },
        None => parent_budget,
    };

    let ttl_secs = flag_value(args, "--ttl")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3_600);
    let now_u64 = u64::try_from(now_unix_ms()).unwrap_or(0);
    let expires_at_ms = now_u64
        .saturating_add(ttl_secs.saturating_mul(1_000))
        .min(parent_exp);

    let read_only_only = args.iter().any(|a| a == "--read-only") || parent_ro;
    let child_jti = Uuid::now_v7();
    let attenuated = match chain.attenuate(
        &parent_key,
        CaveatSpec {
            jti: LeaseId(*child_jti.as_bytes()),
            next_holder_pk: child_pk,
            expires_at_ms,
            budget_micros,
            routes: route_scope,
            read_only_only,
            extra_needs: BTreeSet::new(),
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let b64 = URL_SAFE_NO_PAD.encode(encode_lease_chain(&attenuated));
    let eff_child_routes = attenuated
        .effective_bounds()
        .map(|(_, _, rs, _)| rs)
        .unwrap_or_else(|_| parent_routes.clone());
    let child_routes: Vec<String> = match eff_child_routes {
        RouteScope::All => session.routes.clone(),
        RouteScope::Only(ref set) => set.iter().map(|r| r.as_str().to_owned()).collect(),
    };

    if let Some(save_alias) = save_as_arg {
        let child_session = PairedHubSession {
            alias: save_alias.clone(),
            endpoint: session.endpoint.clone(),
            hub_pk_b64: session.hub_pk_b64.clone(),
            subject: session.subject.clone(),
            role: session.role.clone(),
            root_lease_id: session.root_lease_id.clone(),
            lease_chain_b64: b64.clone(),
            device_seed_b64: holder_seed_b64.clone().unwrap_or_default(),
            expires_at_ms: i64::try_from(expires_at_ms).unwrap_or(session.expires_at_ms),
            routes: child_routes.clone(),
            ca_cert_pem: session.ca_cert_pem.clone(),
        };
        if let Ok(store) = Store::open(&paths.db_file) {
            let pk = URL_SAFE_NO_PAD
                .decode(&session.hub_pk_b64)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .unwrap_or([0u8; 32]);
            let _ = store.upsert_paired_hub(&save_alias, &session.endpoint, pk, now_unix_ms());
        }
        if let Err(e) = save_sealed_hub_session(&paths.root, &master_key, &child_session) {
            eprintln!("error: failed saving grant session '{save_alias}': {e}");
            return ExitCode::from(1);
        }
    }

    let grant = crate::grant_bundle::PortableGrant {
        version: crate::grant_bundle::PORTABLE_GRANT_VERSION,
        jti: child_jti.to_string(),
        root_lease_id: session.root_lease_id.clone(),
        endpoint: session.endpoint.clone(),
        hub_pk_b64: session.hub_pk_b64.clone(),
        subject: session.subject.clone(),
        role: session.role.clone(),
        lease_chain_b64: b64,
        holder_seed_b64,
        expires_at_ms: i64::try_from(expires_at_ms).unwrap_or(session.expires_at_ms),
        routes: child_routes,
        ca_cert_pem: session.ca_cert_pem.clone(),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&grant).unwrap_or_else(|_| "{}".to_owned())
    );
    ExitCode::SUCCESS
}

async fn cmd_hub_serve(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let config_path = flag_value(args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("hub.toml"));
    let bind_override = match flag_value(args, "--bind") {
        Some(raw) => match raw.parse::<SocketAddr>() {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!("error: invalid --bind '{raw}': {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let key_override = flag_value(args, "--master-key-file").map(PathBuf::from);

    let running = match start_hub_server(
        state_dir.clone(),
        config_path,
        bind_override,
        key_override.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    println!("hub listening on https://{}", running.addr);
    println!("hub_pk={}", running.state.hub_pk_b64());
    println!("ctl_sock={}", running.ctl_sock.display());

    let mut shutdown_rx = running.state.shutdown_tx.subscribe();
    let shutdown_tx = running.state.shutdown_tx.clone();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            let _ = shutdown_tx.send(true);
        }
        _ = wait_shutdown(&mut shutdown_rx) => {}
    }
    let _ = running.handle.await;
    let _ = std::fs::remove_file(&running.ctl_sock);
    ExitCode::SUCCESS
}

async fn cmd_hub_pair(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let subject = flag_value(args, "--subject").unwrap_or_else(|| "member".to_owned());
    let role = flag_value(args, "--role").unwrap_or_else(|| "member".to_owned());
    let code = flag_value(args, "--code");
    let ctl_sock = state_dir.join("hub-ctl.sock");

    match send_hub_ctl(
        &ctl_sock,
        &HubCtlRequest::Pair {
            subject,
            role,
            code,
        },
    )
    .await
    {
        Ok(HubCtlResponse::PairedSlot {
            pair_id,
            code,
            expires_in_secs,
        }) => {
            if args.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "pair_id": pair_id,
                        "code": code,
                        "expires_in_secs": expires_in_secs,
                    }))
                    .unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("code={code}  ttl={expires_in_secs}s");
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

async fn cmd_hub_revoke(args: &[String]) -> ExitCode {
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--state-dir" {
            i += 2;
            continue;
        }
        if !args[i].starts_with('-') && target.is_none() {
            target = Some(args[i].clone());
        }
        i += 1;
    }
    let Some(target) = target else {
        eprintln!(
            "usage: {} hub revoke <subject|lease-id> [--state-dir <dir>]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    cmd_hub_ctl_simple(args, HubCtlRequest::Revoke { target }).await
}

async fn cmd_hub_ctl_simple(args: &[String], req: HubCtlRequest) -> ExitCode {
    let ctl_sock = resolve_hub_state_dir(args).join("hub-ctl.sock");
    match send_hub_ctl(&ctl_sock, &req).await {
        Ok(HubCtlResponse::Status {
            version,
            protocol,
            hub_pk_b64,
            routes,
            active_revocations,
        }) => {
            if let Some(v) = version {
                let p = protocol.unwrap_or(crate::compat::HUB_PROTOCOL_VERSION);
                println!("version={v} (protocol v{p})");
            }
            println!("hub_pk={hub_pk_b64}");
            println!("routes={}", routes.join(","));
            println!("revoked_roots={active_revocations}");
            ExitCode::SUCCESS
        }
        Ok(HubCtlResponse::Ok { message }) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Ok(HubCtlResponse::Error { message }) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
        Ok(HubCtlResponse::PairedSlot { code, .. }) => {
            println!("code={code}");
            ExitCode::SUCCESS
        }
        Ok(HubCtlResponse::Gates { gates }) => {
            println!("pending_gates={}", gates.len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_hub_backup(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let Some(out_file) = flag_value(args, "--out").map(PathBuf::from) else {
        eprintln!(
            "usage: {} hub backup --out <file> --passphrase-env <VAR> [--state-dir <dir>]",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let passphrase = match read_passphrase(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let key_override = flag_value(args, "--master-key-file").map(PathBuf::from);
    let master_key = match load_hub_master_key(&state_dir, key_override.as_deref()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    match create_hub_backup(&state_dir, &master_key, &passphrase, &out_file) {
        Ok(rep) => {
            println!(
                "wrote backup {} ({} bytes, hub_pk={})",
                out_file.display(),
                rep.archive_bytes,
                rep.hub_public_key_hex
            );
            if rep.oidc_issuer {
                println!("included the OIDC issuer and its retired grant names");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_hub_restore(args: &[String]) -> ExitCode {
    let state_dir = resolve_hub_state_dir(args);
    let Some(in_file) = flag_value(args, "--in").map(PathBuf::from) else {
        eprintln!(
            "usage: {} hub restore --in <file> --state-dir <dir> --passphrase-env <VAR>",
            brand::APP_NAME
        );
        return ExitCode::from(2);
    };
    let passphrase = match read_passphrase(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match restore_hub_backup(&in_file, &passphrase, &state_dir) {
        Ok(rep) => {
            println!(
                "restored {} ({} sqlite bytes, hub_pk={})",
                state_dir.display(),
                rep.sqlite_bytes,
                rep.hub_public_key_hex
            );
            let app = brand::APP_NAME;
            let dir = state_dir.display();
            if rep.oidc_issuer {
                println!("restored the OIDC issuer and its retired grant names as of this backup");
                if !rep.live_grants.is_empty() {
                    println!(
                        "grants still signing: {}. Retire again any retired after this backup: \
                         {app} oidc retire-grant --hub --state-dir {dir} --grant <name>",
                        rep.live_grants.join(", ")
                    );
                }
            } else {
                println!(
                    "this archive has no OIDC issuer; if the Hub had one, its retired grant names \
                     are not restored, so do not reuse them"
                );
            }
            for kid in &rep.enclave_keys {
                println!(
                    "issuer key {kid} lives in the Secure Enclave of the Mac that made this backup; \
                     on any other machine it cannot sign. There, run `{app} oidc rotate --prepare \
                     --hub --state-dir {dir}`, publish, then `{app} oidc rotate --activate --hub \
                     --state-dir {dir}`"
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

pub(crate) fn resolve_hub_state_dir(args: &[String]) -> PathBuf {
    if let Some(dir) = flag_value(args, "--state-dir") {
        return PathBuf::from(dir);
    }
    if let Ok(env_dir) = std::env::var(format!("{}_HUB_DIR", brand::APP_NAME.to_ascii_uppercase()))
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    StatePaths::resolve()
        .map(|p| p.root.join("hub"))
        .unwrap_or_else(|_| PathBuf::from("./latch-hub"))
}

fn read_passphrase(args: &[String]) -> Result<Zeroizing<String>, String> {
    if let Some(var) = flag_value(args, "--passphrase-env") {
        let val =
            std::env::var(&var).map_err(|_| format!("passphrase env var '{var}' is not set"))?;
        return Ok(Zeroizing::new(val));
    }
    Err("provide --passphrase-env <VAR>".to_owned())
}

fn load_optional_ca_cert(args: &[String]) -> Result<Option<Vec<u8>>, String> {
    if let Some(path) = flag_value(args, "--ca-cert") {
        return std::fs::read(&path)
            .map(Some)
            .map_err(|e| format!("failed reading --ca-cert '{path}': {e}"));
    }
    let env_name = format!("{}_HUB_CA_CERT", brand::APP_NAME.to_ascii_uppercase());
    if let Ok(path) = std::env::var(&env_name)
        && !path.trim().is_empty()
    {
        return std::fs::read(&path)
            .map(Some)
            .map_err(|e| format!("failed reading {env_name} '{path}': {e}"));
    }
    Ok(None)
}

pub(crate) fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    args.get(pos + 1).filter(|v| !v.starts_with('-')).cloned()
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
