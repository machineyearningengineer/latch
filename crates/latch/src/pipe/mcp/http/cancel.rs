//! Telling an HTTP MCP server a call it was sent is no longer wanted.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http::HeaderMap;
use serde_json::json;
use url::Url;

use crate::custody::http::validate_outbound_url;
use crate::pipe::mcp::protocol::JsonRpcNotification;
use crate::pipe::mcp::session::SessionCheck;
use crate::store::Store;

/// How long the cancel itself may take.
const CANCEL_WAIT: Duration = Duration::from_secs(10);

/// Armed while a `tools/call` waits for its answer. Dropped armed once the call was sent, as
/// when the agent cancels it, it sends the server `notifications/cancelled` for the request,
/// to the same URL with the same headers, unless what the call was sent under no longer holds:
/// its agent session, its route's OAuth credential, its upstream session, or its URL. Nothing
/// is sent after a revoke. The call may still have run: its outcome stays unknown.
///
/// `dispatched` is set just before the request is sent, so a call cancelled while its
/// connection opens may send a cancel for a request the server never got, which it ignores.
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
    /// The route the call went out on.
    pub standing: Standing,
    /// The call carried the route's OAuth bearer.
    pub bearer: bool,
    /// The upstream session the call was sent in.
    pub session: Option<String>,
}

/// The route a call went out on, as the store keeps it.
#[derive(Clone)]
pub(super) struct Standing {
    pub db: PathBuf,
    pub owner: [u8; 16],
    pub route: String,
    pub client: String,
    pub allow_loopback: bool,
}

impl Standing {
    /// Whether the route still holds what the call was sent under: the OAuth secret if it
    /// carried a bearer, the same upstream session if it named one. `latch revoke <route>`
    /// deletes both.
    fn holds(&self, bearer: bool, session: Option<&str>) -> bool {
        let Ok(store) = Store::open(&self.db) else {
            return false;
        };
        if bearer {
            let Ok(Some(account)) = store.get_account(self.owner, &self.route) else {
                return false;
            };
            if account.kind == "oauth2" && !matches!(store.get_secret(account.id), Ok(Some(_))) {
                return false;
            }
        }
        match session {
            Some(id) => matches!(
                store.get_upstream_session(&self.route, &self.client),
                Ok(Some(row)) if row.session_id == id
            ),
            None => true,
        }
    }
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
        let (standing, bearer, session) = (self.standing.clone(), self.bearer, self.session.take());
        let url = self.url.clone();
        runtime.spawn(async move {
            if check.is_some_and(|check| check.verify().is_err())
                || !standing.holds(bearer, session.as_deref())
                || validate_outbound_url(&url, standing.allow_loopback)
                    .await
                    .is_err()
            {
                return;
            }
            let _ = tokio::time::timeout(CANCEL_WAIT, request).await;
        });
    }
}
