//! Telling an HTTP MCP server a call it was sent is no longer wanted.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::HeaderMap;
use serde_json::json;
use tokio::sync::watch;
use url::Url;

use crate::custody::http::validate_outbound_url;
use crate::pipe::mcp::session::SessionCheck;
use crate::store::Store;
use crate::upstream::{AuthorizedHttpClient, McpControl};

/// How long the cancel itself may take.
pub(crate) const CANCEL_WAIT: Duration = Duration::from_secs(10);

/// Cancels spawned in this process and not yet done, and script workers that may still drop a
/// call and so spawn one.
static PENDING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Counts as pending until dropped, however it ends: a cancel's task, or a script's worker,
/// which may drop a call as it winds down after its request was cancelled.
pub(crate) struct Pending;

impl Pending {
    pub(crate) fn start() -> Self {
        PENDING.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        PENDING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Waits, up to `wait`, for every cancel this process spawned, so one an agent sent just before
/// it left still goes out. True if none is left.
pub(crate) async fn drain_cancels(wait: Duration) -> bool {
    let end = tokio::time::Instant::now() + wait;
    while PENDING.load(Ordering::SeqCst) > 0 {
        if tokio::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// Armed while a `tools/call` waits for its answer. Dropped armed once the call was sent, as
/// when the agent cancels it, it sends the server `notifications/cancelled` for the request,
/// to the same URL with the same headers, unless what the call was sent under no longer holds:
/// its agent session, its route, the credential it carried, its upstream session, or its URL.
/// Nothing is sent after a revoke. The call may still have run: its outcome stays unknown.
///
/// `dispatched` is set just before the request is sent, so a call cancelled while its
/// connection opens may send a cancel for a request the server never got, which it ignores.
pub(super) struct Abandoned {
    pub client: AuthorizedHttpClient,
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

/// Routes revoked in this process, each a count, so a call sent before the revoke is cut and its
/// cancel never goes out after it, whatever the route kept in the store.
static ROUTE_REVOKES: Mutex<Option<HashMap<String, watch::Sender<u64>>>> = Mutex::new(None);

/// Routes whose revoke has yet to clear what the store keeps for them, such as a login, and how
/// many such revokes run.
static CLEARING: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

/// Until this is dropped, nothing new on the route runs: it could still use what is being cleared.
pub(crate) struct Clearing(String);

impl Clearing {
    /// Started before the route is marked revoked: what watches it is then either cut by that or
    /// refused by this.
    pub(crate) fn start(route: &str) -> Self {
        *lock(&CLEARING).entry(route.to_owned()).or_default() += 1;
        Self(route.to_owned())
    }
}

impl Drop for Clearing {
    fn drop(&mut self) {
        let mut clearing = lock(&CLEARING);
        if let Some(n) = clearing.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                clearing.remove(&self.0);
            }
        }
    }
}

/// How many times `route` was revoked in this process.
pub(crate) fn route_revokes(route: &str) -> u64 {
    lock(&ROUTE_REVOKES)
        .as_ref()
        .and_then(|revokes| revokes.get(route).map(|count| *count.borrow()))
        .unwrap_or(0)
}

/// Marks `route` revoked: whatever watches it ends, and no cancel for a call sent before this
/// goes out. True if anything was watching.
pub(crate) fn note_route_revoked(route: &str) -> bool {
    let mut revokes = lock(&ROUTE_REVOKES);
    let count = revokes
        .get_or_insert_with(HashMap::new)
        .entry(route.to_owned())
        .or_default();
    count.send_modify(|n| *n += 1);
    count.receiver_count() > 0
}

/// Changes once `route` is revoked in this process after this, and has changed already while a
/// revoke of it runs. For configured routes only: each name asked for is kept.
pub(crate) fn watch_route(route: &str) -> watch::Receiver<u64> {
    let mut revoked = lock(&ROUTE_REVOKES)
        .get_or_insert_with(HashMap::new)
        .entry(route.to_owned())
        .or_default()
        .subscribe();
    if lock(&CLEARING).contains_key(route) {
        revoked.mark_changed();
    }
    revoked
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
    /// The route's revokes in this process before the call's credential was read.
    pub revokes: u64,
    /// The stored secret, sealed, the call's bearer came from.
    pub secret: Option<Vec<u8>>,
}

impl Standing {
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
            if !matches!((&self.secret, now), (Some(then), Some(now)) if *then == now.ciphertext) {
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
        let params = json!({"requestId": self.id, "reason": "cancelled by the client"});
        let request = self
            .client
            .mcp_control(McpControl::Cancelled, self.url.clone(), None, Some(params))
            .headers(std::mem::take(&mut self.headers))
            .send();
        let check = self.check.take();
        let (standing, bearer, session) = (self.standing.clone(), self.bearer, self.session.take());
        let url = self.url.clone();
        let hold = self.hold.take();
        let pending = Pending::start();
        runtime.spawn(async move {
            let _pending = pending;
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
pub(super) struct Holds(Arc<Mutex<HashMap<String, Client>>>);

#[derive(Default)]
pub(super) struct Client {
    /// Cancels not yet done.
    n: usize,
    /// The client ended: its upstream sessions go once its last cancel is done.
    ended: bool,
    /// Its upstream sessions are being forgotten; true once they are.
    forgetting: Option<tokio::sync::watch::Receiver<bool>>,
    /// Another last cancel ended while they were: they are forgotten once more.
    again: bool,
}

/// Keeps a client's upstream sessions pinned while it lives.
#[derive(Default)]
pub(super) struct Hold(Option<(Holds, String, PathBuf)>);

impl Holds {
    pub fn hold(&self, client: &str, db: &std::path::Path) -> Hold {
        lock(&self.0).entry(client.to_owned()).or_default().n += 1;
        Hold(Some((self.clone(), client.to_owned(), db.to_owned())))
    }

    /// The client is back: its upstream sessions stay once its pending cancels are done. If
    /// they are being forgotten, this waits until they are, so what it pins next is kept.
    pub async fn resume(&self, client: &str) {
        loop {
            let mut forgotten = {
                let mut map = lock(&self.0);
                let Some(entry) = map.get_mut(client) else {
                    return;
                };
                match &entry.forgetting {
                    Some(forgotten) => forgotten.clone(),
                    None => {
                        entry.ended = false;
                        return;
                    }
                }
            };
            // Closed only once the forget's guard has cleared the entry: looked at again.
            let _ = forgotten.wait_for(|done| *done).await;
        }
    }

    /// Whether an ended client's upstream sessions may go now. If not, they go once its last
    /// pending cancel is done.
    pub fn may_forget(&self, client: &str) -> bool {
        let mut holds = lock(&self.0);
        match holds.get_mut(client) {
            Some(entry) if entry.n > 0 => {
                entry.ended = true;
                false
            }
            Some(entry) => entry.forgetting.is_none(),
            None => true,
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
        let done = {
            let mut map = lock(&holds.0);
            let Some(entry) = map.get_mut(&client) else {
                return;
            };
            entry.n -= 1;
            if entry.n > 0 {
                return;
            }
            if !entry.ended {
                map.remove(&client);
                return;
            }
            // One forget at a time per client: the running one goes again.
            if entry.forgetting.is_some() {
                entry.again = true;
                return;
            }
            let (done, forgotten) = tokio::sync::watch::channel(false);
            entry.forgetting = Some(forgotten);
            done
        };
        let forget = Forget {
            holds,
            client,
            db,
            done,
        };
        // Off the async threads, and counted by a drain: the database may be busy.
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let pending = Pending::start();
                drop(runtime.spawn_blocking(move || {
                    let _pending = pending;
                    forget.run();
                }));
            }
            Err(_) => forget.run(),
        }
    }
}

/// Forgets an ended client's upstream sessions. However it ends, run, unwound or dropped
/// unrun, its entry is settled and a client waiting to return is let go.
struct Forget {
    holds: Holds,
    client: String,
    db: PathBuf,
    done: tokio::sync::watch::Sender<bool>,
}

impl Forget {
    fn run(self) {
        loop {
            if let Err(error) = Store::open(&self.db)
                .and_then(|store| store.delete_client_upstream_sessions(&self.client))
            {
                tracing::warn!(%error, "could not clear an ended session's upstream sessions");
            }
            let mut map = lock(&self.holds.0);
            match map.get_mut(&self.client) {
                Some(entry) if entry.again => entry.again = false,
                _ => return,
            }
        }
    }
}

impl Drop for Forget {
    fn drop(&mut self) {
        let mut map = lock(&self.holds.0);
        if let Some(entry) = map.get_mut(&self.client) {
            entry.forgetting = None;
            entry.again = false;
            if entry.n == 0 {
                map.remove(&self.client);
            }
        }
        drop(map);
        self.done.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::oauth::now_unix_ms;
    use crate::store::UpsertAccount;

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
        store
            .put_or_cas_secret(account.id, None, b"sealed-1", now_unix_ms())
            .unwrap()
            .stored()
            .unwrap();
        let first = store.get_secret(account.id).unwrap().unwrap();
        let carried = |secret: &[u8]| Standing {
            db: db.clone(),
            owner,
            route: route.clone(),
            client: "default".to_owned(),
            allow_loopback: true,
            revokes: route_revokes(&route),
            secret: Some(secret.to_vec()),
        };
        let standing = carried(b"sealed-1");
        assert!(standing.holds(true, None));

        // Revoked, then logged in again: the cancel's credential is gone.
        store
            .put_or_cas_secret(account.id, Some(&first), b"sealed-2", now_unix_ms())
            .unwrap()
            .stored()
            .unwrap();
        assert!(!standing.holds(true, None));

        let standing = carried(b"sealed-2");
        assert!(standing.holds(true, None));
        note_route_revoked(&route);
        assert!(
            !standing.holds(false, None),
            "a cancel went out past a route revoke"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A session that ends with a cancel pending keeps its upstream sessions until the cancel
    /// is done, then forgets them; one that attached again meanwhile keeps them.
    #[test]
    fn a_pending_cancel_keeps_pins_and_forgets_them_only_for_an_ended_session() {
        let dir = std::env::temp_dir().join(format!("latch-holds-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("state.db");
        let store = Store::open(&db).unwrap();
        let pinned = |store: &Store| store.get_upstream_session("web", "c").unwrap().is_some();
        let holds = Holds::default();
        for resumed in [true, false] {
            store
                .upsert_upstream_session("web", "c", "u", "s-1", "2025-11-25", now_unix_ms())
                .unwrap();
            let hold = holds.hold("c", &db);
            assert!(!holds.may_forget("c"));
            if resumed {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                runtime.block_on(holds.resume("c"));
            }
            drop(hold);
            assert_eq!(pinned(&store), resumed, "resumed={resumed}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A session that ended comes back while its upstream sessions are being forgotten, the
    /// database busy: the last cancel's end never blocks its thread, the return waits until
    /// they are forgotten, and the session it pins then is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_that_returns_while_forgotten_keeps_its_new_pin() {
        let dir = std::env::temp_dir().join(format!("latch-holds-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("state.db");
        let store = Store::open(&db).unwrap();
        let holds = Holds::default();
        store
            .upsert_upstream_session("web", "c", "u", "s-1", "2025-11-25", now_unix_ms())
            .unwrap();
        let hold = holds.hold("c", &db);
        assert!(!holds.may_forget("c"));
        // Another writer holds the database for a while.
        let busy = rusqlite::Connection::open(&db).unwrap();
        busy.execute_batch("BEGIN IMMEDIATE").unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            busy.execute_batch("COMMIT").unwrap();
        });
        let dropped = std::time::Instant::now();
        drop(hold);
        assert!(
            dropped.elapsed() < Duration::from_millis(100),
            "the drop waited"
        );
        // A late cancel of the same client meanwhile forgets them once more, not alongside.
        drop(holds.hold("c", &db));
        // Another client is never held up by it.
        let other = std::time::Instant::now();
        drop(holds.hold("other", &db));
        assert!(
            other.elapsed() < Duration::from_millis(100),
            "another client waited"
        );
        holds.resume("c").await;
        assert!(store.get_upstream_session("web", "c").unwrap().is_none());
        assert!(
            dropped.elapsed() >= Duration::from_millis(250),
            "returned too soon"
        );
        store
            .upsert_upstream_session("web", "c", "u", "s-2", "2025-11-25", now_unix_ms())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let pin = store.get_upstream_session("web", "c").unwrap().unwrap();
        assert_eq!(pin.session_id, "s-2");
        release.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A forget dropped without running, as when its runtime shuts down, still lets a
    /// returning client go.
    #[tokio::test]
    async fn a_forget_that_never_ran_still_lets_its_client_return() {
        let holds = Holds::default();
        let (done, forgotten) = tokio::sync::watch::channel(false);
        lock(&holds.0).insert(
            "c".to_owned(),
            Client {
                // A late cancel still out keeps the entry.
                n: 1,
                ended: true,
                forgetting: Some(forgotten),
                ..Client::default()
            },
        );
        drop(Forget {
            holds: holds.clone(),
            client: "c".to_owned(),
            db: PathBuf::new(),
            done,
        });
        tokio::time::timeout(Duration::from_secs(1), holds.resume("c"))
            .await
            .expect("the return waited for a forget that never ran");
    }

    /// One-off CLI calls without the daemon share a route's upstream session, so their processes
    /// must not share request ids: one's cancel would stop the other's call.
    #[test]
    fn processes_start_their_request_ids_apart() {
        let first = super::super::first_request_id;
        let starts: std::collections::BTreeSet<_> = (0..64).map(|_| first()).collect();
        assert_eq!(starts.len(), 64);
        assert!(starts.iter().all(|id| (1..1 << 30).contains(id)));
    }
}
