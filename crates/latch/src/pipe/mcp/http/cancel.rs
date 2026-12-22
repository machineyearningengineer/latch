//! Telling an HTTP MCP server a call it was sent is no longer wanted.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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
/// its agent session, its route, the credential it carried, its upstream session, or its URL.
/// Nothing is sent after a revoke. The call may still have run: its outcome stays unknown.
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
    /// Keeps that upstream session pinned until the cancel is sent, should the agent session
    /// end first.
    pub hold: Hold,
}

/// Routes revoked in this process, each a count, so a call's cancel never goes out after its
/// route was revoked, whatever the route kept in the store.
static ROUTE_REVOKES: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

fn route_revokes(route: &str) -> u64 {
    lock(&ROUTE_REVOKES)
        .as_ref()
        .and_then(|revokes| revokes.get(route).copied())
        .unwrap_or(0)
}

/// Marks `route` revoked: no cancel for a call sent before this goes out.
pub(crate) fn note_route_revoked(route: &str) {
    *lock(&ROUTE_REVOKES)
        .get_or_insert_with(HashMap::new)
        .entry(route.to_owned())
        .or_default() += 1;
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The route a call went out on, as the store keeps it.
#[derive(Clone)]
pub(super) struct Standing {
    pub db: PathBuf,
    pub owner: [u8; 16],
    pub route: String,
    pub client: String,
    pub allow_loopback: bool,
    /// The route's revokes in this process when the call was sent.
    revokes: u64,
    /// The route's stored credential, sealed, when the call was sent.
    secret: Option<Vec<u8>>,
}

impl Standing {
    /// What a call about to go out on `route` is sent under.
    pub fn now(
        db: PathBuf,
        owner: [u8; 16],
        route: &str,
        client: &str,
        allow_loopback: bool,
    ) -> Self {
        let revokes = route_revokes(route);
        let secret = Store::open(&db).ok().and_then(|store| {
            let account = store.get_account(owner, route).ok()??;
            Some(store.get_secret(account.id).ok()??.ciphertext)
        });
        Self {
            db,
            owner,
            route: route.to_owned(),
            client: client.to_owned(),
            allow_loopback,
            revokes,
            secret,
        }
    }

    /// Whether the route still holds what the call was sent under: no revoke since; the same
    /// stored credential if it carried a bearer, not one refreshed or logged in again; the same
    /// upstream session if it named one.
    fn holds(&self, bearer: bool, session: Option<&str>) -> bool {
        if route_revokes(&self.route) != self.revokes {
            return false;
        }
        let Ok(store) = Store::open(&self.db) else {
            return false;
        };
        if bearer {
            let Ok(Some(account)) = store.get_account(self.owner, &self.route) else {
                return false;
            };
            let now = store.get_secret(account.id).ok().flatten();
            let same = match (&self.secret, now) {
                (Some(then), Some(now)) => *then == now.ciphertext,
                (None, None) => account.kind != "oauth2",
                _ => false,
            };
            if !same {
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
        let hold = self.hold.take();
        runtime.spawn(async move {
            let _hold = hold;
            let _ = tokio::time::timeout(CANCEL_WAIT, async move {
                // The URL first: the standing is checked last, just before the cancel goes.
                if validate_outbound_url(&url, standing.allow_loopback)
                    .await
                    .is_err()
                {
                    return;
                }
                let holds = tokio::task::spawn_blocking(move || {
                    check.is_none_or(|check| check.verify().is_ok())
                        && standing.holds(bearer, session.as_deref())
                })
                .await;
                if matches!(holds, Ok(true)) {
                    let _ = request.await;
                }
            })
            .await;
        });
    }
}

/// Agent sessions' upstream sessions kept pinned for cancels not yet sent, by client.
#[derive(Clone, Default)]
pub(super) struct Holds(Arc<Mutex<HashMap<String, (usize, bool)>>>);

/// Keeps a client's upstream sessions pinned while it lives.
#[derive(Default)]
pub(super) struct Hold(Option<(Holds, String, PathBuf)>);

impl Holds {
    pub fn hold(&self, client: &str, db: &std::path::Path) -> Hold {
        lock(&self.0).entry(client.to_owned()).or_default().0 += 1;
        Hold(Some((self.clone(), client.to_owned(), db.to_owned())))
    }

    /// Whether an ended client's upstream sessions may go now. If not, they go once its last
    /// pending cancel is done.
    pub fn may_forget(&self, client: &str) -> bool {
        let mut holds = lock(&self.0);
        match holds.get_mut(client) {
            Some((n, ended)) if *n > 0 => {
                *ended = true;
                false
            }
            _ => true,
        }
    }
}

impl Hold {
    fn take(&mut self) -> Self {
        Self(self.0.take())
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let Some((holds, client, db)) = self.0.take() else {
            return;
        };
        let ended = {
            let mut map = lock(&holds.0);
            let Some((n, ended)) = map.get_mut(&client) else {
                return;
            };
            *n -= 1;
            if *n > 0 {
                return;
            }
            let ended = *ended;
            map.remove(&client);
            ended
        };
        if ended {
            let forget = move || {
                if let Err(error) = Store::open(&db)
                    .and_then(|store| store.delete_client_upstream_sessions(&client))
                {
                    tracing::warn!(%error, "could not clear an ended session's upstream sessions");
                }
            };
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => drop(runtime.spawn_blocking(forget)),
                Err(_) => forget(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::oauth::now_unix_ms;
    use crate::store::{CasOutcome, UpsertAccount};

    /// A cancel holds while its route is unrevoked and its credential is the one the call
    /// carried, not one logged in again.
    #[test]
    fn a_cancel_holds_only_under_the_credential_its_call_carried() {
        let dir = std::env::temp_dir().join(format!("latch-cancel-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("state.db");
        let route = format!("web-{}", uuid::Uuid::now_v7());
        let mut store = Store::open(&db).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let account = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: &route,
                kind: "oauth2",
                destination_origin: "https://example.com",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap();
        let first = store
            .put_or_cas_secret(account.id, None, b"sealed-1", now_unix_ms())
            .unwrap();
        let CasOutcome::Updated {
            new_generation: generation,
        } = first
        else {
            return assert!(matches!(first, CasOutcome::Updated { .. }));
        };
        let standing = Standing::now(db.clone(), owner, &route, "default", true);
        assert!(standing.holds(true, None));

        // Revoked, then logged in again: the cancel's credential is gone.
        store
            .put_or_cas_secret(account.id, Some(generation), b"sealed-2", now_unix_ms())
            .unwrap();
        assert!(!standing.holds(true, None));

        let standing = Standing::now(db.clone(), owner, &route, "default", true);
        assert!(standing.holds(false, None));
        note_route_revoked(&route);
        assert!(
            !standing.holds(false, None),
            "a cancel went out past a route revoke"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
