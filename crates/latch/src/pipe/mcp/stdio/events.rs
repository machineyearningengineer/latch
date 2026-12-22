//! MCP Events (SEP-3415) requests to a pooled stdio server.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::aside::Asked;
use super::{StdioMcpPool, StdioProcess, io};
use crate::config::RouteConfig;
use crate::pipe::mcp::events::{EVENTS_EXTENSION, Refused};

const VERSION: &str = "2026-07-28";

/// Every request of this revision names it.
fn with_meta(mut params: Value) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientCapabilities": {"extensions": {EVENTS_EXTENSION: {}}},
    });
    params
}

impl StdioMcpPool {
    /// Sends an `events/*` request beside the calls of the route's process, starting it if it
    /// is not running. `wait` bounds how long the server may take to say it has events, which
    /// a server that answers in turn does only after the call it is running. `recheck` runs
    /// just before each line starts out.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ask_events(
        &self,
        route_key: &str,
        session: Option<[u8; 16]>,
        cfg: &RouteConfig,
        method: &str,
        params: Value,
        wait: Duration,
        recheck: impl Fn() -> Option<io::Recheck>,
    ) -> Result<Asked, Refused> {
        if !cfg.is_keep_alive() {
            // Started for each call and stopped after it: nothing stays up to send events.
            return Err(Refused::no_events());
        }
        let ring = self.ring_for(route_key).await;
        let slot = self.slot_for(route_key, session, cfg).await;
        // One that stopped while idle is found out by asking it: started again once.
        for attempt in 0..2 {
            // A running call holds the process, not its stdin: no need to wait for the call. The
            // second time it is held, to see whether it still runs.
            let aside = tokio::select! {
                biased;
                Some(running) = slot.running(), if attempt == 0 => running,
                mut guard = slot.lock() => {
                    if !guard.as_mut().is_some_and(StdioProcess::is_alive) {
                        let unused = match session {
                            Some(_) => self.take_unused(route_key, cfg).await,
                            None => None,
                        };
                        let process = match unused {
                            Some(process) => process,
                            None => StdioProcess::spawn_and_init(route_key, cfg, Arc::clone(&ring))
                                .await
                                .map_err(|e| Refused::failed(&e.to_string()))?,
                        };
                        slot.put(&mut guard, process);
                    }
                    match guard.as_ref() {
                        Some(process) => process.aside.0.clone(),
                        None => continue,
                    }
                }
            };
            // Asked each time: it is also what makes Browser Relay's adapter reconnect to a
            // browser service that restarted.
            let discover = async {
                let mut asked = slot
                    .ask(&aside, "server/discover", with_meta(json!({})), recheck())
                    .await
                    .ok()?;
                asked.reply().await
            };
            let found = match tokio::time::timeout(wait, discover).await {
                Err(_) => return Err(Refused::failed("the server did not answer")),
                Ok(None) => continue,
                Ok(Some(found)) => found,
            };
            let supported = found.is_ok_and(|found| {
                found["capabilities"]["extensions"][EVENTS_EXTENSION].is_object()
            });
            if !supported {
                return Err(Refused::no_events());
            }
            return slot
                .ask(&aside, method, with_meta(params), recheck())
                .await
                .map_err(|e| Refused::failed(&e.to_string()));
        }
        Err(Refused::failed("the server stopped"))
    }
}
