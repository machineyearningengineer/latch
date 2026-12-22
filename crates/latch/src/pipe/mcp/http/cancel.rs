//! Telling an HTTP MCP server a call it was sent is no longer wanted.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http::HeaderMap;
use serde_json::json;
use url::Url;

use crate::pipe::mcp::protocol::JsonRpcNotification;
use crate::pipe::mcp::session::SessionCheck;

/// How long the cancel itself may take.
const CANCEL_WAIT: Duration = Duration::from_secs(10);

/// Armed while a `tools/call` waits for its answer. Dropped armed once the call was sent, as
/// when the agent cancels it, it sends the server `notifications/cancelled` for the request,
/// to the same URL with the same headers, unless the call's agent session no longer holds: a
/// revoked session sends nothing more upstream. The call may still have run: its outcome stays
/// unknown.
pub(super) struct Abandoned {
    pub client: reqwest::Client,
    pub url: Url,
    pub headers: HeaderMap,
    pub id: u64,
    pub armed: bool,
    /// Set once the call was sent, past its dispatch checks.
    pub dispatched: Arc<AtomicBool>,
    /// The call's agent session, checked again as a dispatch is.
    pub check: Option<SessionCheck>,
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        if !self.armed || !self.dispatched.load(Ordering::SeqCst) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let note = JsonRpcNotification::new(
            "notifications/cancelled",
            Some(json!({"requestId": self.id, "reason": "cancelled by the client"})),
        );
        let request = self
            .client
            .post(self.url.clone())
            .headers(std::mem::take(&mut self.headers))
            .json(&note)
            .send();
        let check = self.check.take();
        runtime.spawn(async move {
            if check.is_some_and(|check| check.verify().is_err()) {
                return;
            }
            let _ = tokio::time::timeout(CANCEL_WAIT, request).await;
        });
    }
}
