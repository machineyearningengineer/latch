//! `latch revoke`, as the running daemon does it.

use crate::daemon::ipc::CtlResponse;
use crate::pipe::http_proxy::HttpProxyState;
use crate::pipe::mcp::McpRouter;

/// Stops a lease, or everything `target` is reached with if it is a route.
pub(super) async fn revoke(
    target: &str,
    http_state: &HttpProxyState,
    router: &McpRouter,
) -> CtlResponse {
    if let Ok(lease) = uuid::Uuid::parse_str(target.trim()) {
        return match http_state.revoke_lease(*lease.as_bytes()).await {
            Ok(true) => done(format!("revoked lease '{target}'")),
            Ok(false) => done(format!("lease '{target}' not active")),
            Err(e) => failed(e.to_string()),
        };
    }
    // At once: neither waits for what the other stores.
    let leases = http_state.revoke_leases_for_route(target);
    match tokio::join!(leases, router.revoke_route(target)) {
        (Ok(leases), Ok(changed)) => done(if leases > 0 || changed {
            format!("revoked '{target}' ({leases} active lease(s) cut)")
        } else {
            format!("no active lease or session for '{target}'")
        }),
        (leases, changed) => {
            let changed = changed.err().map(|e| {
                format!("what is stored for '{target}', such as its login, may still be there: {e}. Run the same command again")
            });
            let errors = leases
                .err()
                .map(|e| e.to_string())
                .into_iter()
                .chain(changed);
            failed(errors.collect::<Vec<_>>().join("\n"))
        }
    }
}

fn done(message: String) -> CtlResponse {
    CtlResponse::Ok { message }
}

fn failed(message: String) -> CtlResponse {
    CtlResponse::Error {
        code: "revoke_failed".to_owned(),
        message,
    }
}
