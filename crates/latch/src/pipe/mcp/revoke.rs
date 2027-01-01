//! What `latch revoke <route>` ends and clears in the router.

use std::sync::Arc;

use super::{McpError, McpRouter, http, stdio};
use crate::custody::oauth::now_unix_ms;
use crate::pipe::revoking;
use crate::store::Store;

impl McpRouter {
    /// Revokes a route immediately: cuts its running calls, kills its stdio children, clears pinned
    /// sessions, and clears cached OAuth session tokens while preserving operator-sealed `api-key`
    /// secrets. A call that may have reached its server ends as an unknown outcome.
    /// Until it ends, nothing else on the route runs.
    pub async fn revoke_route(&self, route: &str) -> Result<bool, McpError> {
        // A process that ends waits for all of it, also between two writes.
        let _writing = revoking::Writing::start();
        let _clearing = http::Clearing::start(route);
        let (cut, processes) = self.cut_route(route).await;
        // Neither waits for the other: the store may be slow, and a call slow to let go.
        let killing = self.stdio_pool.kill(processes);
        let (cleared, killed) = tokio::join!(self.clear_route(route), killing);
        // Again, for what was looking the route up as the first cut came.
        let (cut_again, started) = self.cut_route(route).await;
        // A call cut only now may have pinned a session since. A login made since stays.
        let (db, name) = (self.paths.db_file.clone(), route.to_owned());
        let pinned = revoking::store(move || {
            Store::open(&db).and_then(|store| store.delete_route_upstream_sessions(&name))
        });
        // Even if the store failed.
        let (pinned, killed_again) = tokio::join!(pinned, self.stdio_pool.kill(started));
        Ok(cleared? | (pinned? > 0) | cut | cut_again | killed | killed_again)
    }

    /// Cuts every call, listing and event request now on `route`, and takes its processes out of
    /// the pool. All under the catalog lock: a call holding the route's old catalog entry is
    /// refused, and one that found its entry still there is cut.
    async fn cut_route(&self, route: &str) -> (bool, Vec<Arc<stdio::Proc>>) {
        let mut catalog = self.catalog.lock().await;
        catalog.retain(|(r, _), _| r != route);
        let cut = http::note_route_revoked(route);
        (cut, self.stdio_pool.take_route(route).await)
    }

    /// Clears what the store keeps for `route`'s calls. True if there was anything.
    async fn clear_route(&self, route: &str) -> Result<bool, McpError> {
        let (db, route) = (self.paths.db_file.clone(), route.to_owned());
        let (owner_id, master_key) = (self.owner_id, self.master_key.clone());
        let gates = self.gates.clone();
        revoking::store(move || {
            let store = Store::open(&db)?;
            // The login goes first, and a step that fails holds up no other.
            let login = store
                .get_account(owner_id, &route)
                .map_err(McpError::from)
                .and_then(|account| match account {
                    Some(account) => Ok(crate::custody::revoke_login(&store, &account, || {
                        Ok(master_key.clone())
                    })?),
                    None => Ok(false),
                });
            // Every session's pin on the route, not only the shared one.
            let sessions = store.delete_route_upstream_sessions(&route);
            // A restarted daemon would wait for their approval again.
            let cancelled = store.cancel_route_tasks(&route, now_unix_ms());
            if !matches!(cancelled, Ok(0)) {
                gates.notify_update();
            }
            Ok(login? | (sessions? > 0) | (cancelled? > 0))
        })
        .await
    }
}
