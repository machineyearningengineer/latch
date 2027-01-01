//! Stopping the servers of a revoked route.

use std::sync::{Arc, Mutex, PoisonError, Weak};

use super::child::{Child, Killer};
use super::{Proc, StdioMcpPool};
use crate::pipe::mcp::{McpError, check_route};

/// Every server that runs, by its route: also one still starting, or started for one call.
#[derive(Default)]
pub(super) struct Running(Mutex<Vec<(String, Weak<Killer>)>>);

impl Running {
    /// Adds a server just started. Refused if its route was revoked meanwhile: a revoke marks the
    /// route and then kills what is here, so it sees this server or this sees the mark.
    pub(super) fn add(&self, route: &str, child: &Child) -> Result<(), McpError> {
        let mut running = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        running.retain(|(_, killer)| killer.strong_count() > 0);
        running.push((route.to_owned(), Arc::downgrade(child.killer())));
        drop(running);
        check_route()
    }

    fn kill(&self, route: &str) {
        let running = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for (of, killer) in running.iter() {
            if of == route
                && let Some(killer) = killer.upgrade()
            {
                killer.kill();
            }
        }
    }
}

impl StdioMcpPool {
    /// Kills a route's processes, every session's, and takes them out of the pool (used by
    /// `latch revoke`, once the route is marked revoked). It waits for no call that holds one: a
    /// script's call cannot let go while another of its calls waits for the store.
    pub(in crate::pipe::mcp) async fn take_route(&self, route_key: &str) -> Vec<Arc<Proc>> {
        self.running.kill(route_key);
        let mut map = self.processes.lock().await;
        map.extract_if(|(route, _), _| route == route_key)
            .map(|(_, slot)| slot.process)
            .collect()
    }

    /// Reaps processes taken out of the pool, each once its calls let go of it: one that is slow
    /// to do so holds up no other.
    pub(in crate::pipe::mcp) async fn kill(&self, slots: Vec<Arc<Proc>>) -> bool {
        let kills = slots.into_iter().map(|slot| async move {
            let mut guard = slot.lock().await;
            let Some(mut proc) = guard.take() else {
                return false;
            };
            let _ = proc.child.kill().await;
            true
        });
        futures_util::future::join_all(kills).await.contains(&true)
    }
}
