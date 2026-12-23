//! `latch revoke`: stops a lease, or everything a route is reached with.

use std::process::ExitCode;

use latch_kernel::brand;

use crate::config::StatePaths;
use crate::custody::oauth::now_unix_ms;
use crate::daemon::ipc::{CtlRequest, CtlResponse, is_daemon_alive, send_ctl};
use crate::process::ensure_not_inside_lease;
use crate::store::{Store, StoreError};

pub(super) async fn cmd_revoke(args: &[String]) -> ExitCode {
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

    match revoke_in_store(&paths, target) {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// `latch revoke` with no daemon running.
fn revoke_in_store(paths: &StatePaths, target: &str) -> Result<String, StoreError> {
    let store = Store::open(&paths.db_file)?;
    let now = now_unix_ms();
    if let Ok(lease) = uuid::Uuid::parse_str(target.trim()) {
        let n = store.revoke_lease_by_root(*lease.as_bytes(), now)?;
        return Ok(if n > 0 {
            format!("revoked lease '{target}'")
        } else {
            format!("lease '{target}' not active")
        });
    }
    // With no daemon the store cannot tell which routes a lease
    // reaches, so every local lease stops. They go first: a later step that fails leaves none.
    let owner = store.ensure_local_owner(now)?;
    let leases = store.revoke_leases_by_principal(owner, now)?;
    let sessions = store.delete_route_upstream_sessions(target)?;
    let token = match store.get_account(owner, target)? {
        Some(account) if account.kind == "oauth2" => store.delete_secret(account.id)?,
        _ => false,
    };
    Ok(if leases > 0 {
        format!("revoked '{target}' and every local lease ({leases}); no daemon is running")
    } else if sessions > 0 || token {
        format!("revoked '{target}'")
    } else {
        format!("no active session or token for '{target}'")
    })
}
