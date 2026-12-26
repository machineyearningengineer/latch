//! Stopping the servers of a revoked route.

use std::sync::Arc;

use super::{Proc, StdioMcpPool};

impl StdioMcpPool {
    /// Takes a route's processes, every session's, out of the pool (used by `latch revoke`).
    pub(in crate::pipe::mcp) async fn take_route(&self, route_key: &str) -> Vec<Arc<Proc>> {
        let mut map = self.processes.lock().await;
        map.extract_if(|(route, _), _| route == route_key)
            .map(|(_, slot)| slot.process)
            .collect()
    }

    /// Terminates processes taken out of the pool, each once its calls let go of it: one that is
    /// slow to do so holds up no other.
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
