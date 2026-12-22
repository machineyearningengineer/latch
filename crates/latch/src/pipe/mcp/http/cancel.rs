//! Telling an HTTP MCP server a call it was sent is no longer wanted.

use std::time::Duration;

use http::HeaderMap;
use serde_json::json;
use url::Url;

use crate::pipe::mcp::protocol::JsonRpcNotification;

/// How long the cancel itself may take.
const CANCEL_WAIT: Duration = Duration::from_secs(10);

/// Armed while a sent `tools/call` waits for its answer. Dropped armed, as when the agent
/// cancels the call, it sends the server `notifications/cancelled` for the request. The call
/// may still have run: its outcome stays unknown.
pub(super) struct Abandoned {
    pub client: reqwest::Client,
    pub url: Url,
    pub headers: HeaderMap,
    pub id: u64,
    pub armed: bool,
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        if !self.armed {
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
        runtime.spawn(async move {
            let _ = tokio::time::timeout(CANCEL_WAIT, request).await;
        });
    }
}
