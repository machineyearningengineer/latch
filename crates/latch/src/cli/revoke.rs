//! `latch revoke`: stops a lease, or everything a route is reached with.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use latch_kernel::brand;

use crate::config::StatePaths;
use crate::custody::crypto::load_or_create_master_key;
use crate::custody::oauth::now_unix_ms;
use crate::custody::{CustodyError, revoke_login};
use crate::daemon::ipc::{CtlRequest, CtlResponse, is_daemon_alive, send_ctl};
use crate::process::ensure_not_inside_lease;
use crate::store::Store;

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

    sweep_handoffs(&paths.root);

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

/// How the folder starts that `latch login --hub` keeps its sealed login in. An ID follows, which
/// says when it was made.
pub(super) const HANDOFF_DIR: &str = "oauth-hub-handoff-";
/// Well over the five minutes a sign-in waits for the browser, so one under way keeps its folder.
const HANDOFF_MAX: Duration = Duration::from_secs(60 * 60);

/// Deletes the folders left by a `latch login --hub` that was stopped part way.
pub(super) fn sweep_handoffs(root: &Path) {
    let made = |entry: &std::fs::DirEntry| {
        let name = entry.file_name();
        let id = uuid::Uuid::parse_str(name.to_str()?.strip_prefix(HANDOFF_DIR)?).ok()?;
        let (secs, nanos) = id.get_timestamp()?.to_unix();
        Some(SystemTime::UNIX_EPOCH + Duration::new(secs, nanos))
    };
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let age = made(&entry).and_then(|made| made.elapsed().ok());
        if age.is_some_and(|age| age > HANDOFF_MAX)
            && let Err(e) = std::fs::remove_dir_all(entry.path())
        {
            eprintln!(
                "warning: could not delete {}, left by a stopped sign-in: {e}",
                entry.path().display()
            );
        }
    }
}

/// `latch revoke` with no daemon running.
fn revoke_in_store(paths: &StatePaths, target: &str) -> Result<String, CustodyError> {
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
    // Then the login, and a step that fails holds up no other.
    let token = store
        .get_account(owner, target)
        .map_err(CustodyError::from)
        .and_then(|account| match account {
            Some(account) => revoke_login(&store, &account, || {
                load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
            }),
            None => Ok(false),
        });
    let sessions = store.delete_route_upstream_sessions(target);
    let tasks = store.cancel_route_tasks(target, now)?;
    let (token, sessions) = (token?, sessions?);
    Ok(if leases > 0 {
        format!("revoked '{target}' and every local lease ({leases}); no daemon is running")
    } else if sessions > 0 || tasks > 0 || token {
        format!("revoked '{target}'")
    } else {
        format!("no active session or token for '{target}'")
    })
}
