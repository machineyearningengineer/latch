//! Local Ed25519 lease minting, lookup, and `<100 ms` watch-channel revocation for HTTP proxy.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http::StatusCode;
use hyper::body::Incoming;
use latch_kernel::{
    LeaseChain, LeaseId, Policy, PublicKeyBytes, RootGrant, RootGrantSpec, RouteKey, RouteScope,
    VerifiedLease,
};
use tokio::sync::watch;

use crate::budget::BudgetManager;
use crate::config::{StatePaths, UserConfig};
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::RefreshCoordinator;
use crate::daemon::ipc::ActiveLeaseSummary;
use crate::gate::GateBroker;
use crate::open_limit::{OpenLimit, Permit};
use crate::pipe::http_proxy::helpers::unless_ended;
use crate::pipe::revoking;
use crate::presets::PresetRegistry;
use crate::store::m2::{BudgetScopeKind, NewLease};
use crate::store::{Store, StoreError};
use crate::upstream::{AuthorizedHttpClient, UPSTREAM_SILENCE};

const GATE_WAIT_TIMEOUT: Duration = Duration::from_secs(600);

/// Parameters for minting a scoped, `$`-capped local lease token.
#[derive(Debug, Clone)]
pub struct MintLeaseRequest {
    pub routes: Vec<RouteKey>,
    pub hub_alias: Option<String>,
    pub ephemeral_hub_session: Option<crate::pipe::tunnel::PairedHubSession>,
    pub policy: Policy,
    pub budget_micros: Option<u64>,
    pub ttl_ms: u64,
    pub needs: BTreeSet<String>,
    pub repo_scope_id: Option<Vec<u8>>,
    pub repo_budget_micros: Option<u64>,
    pub gate_wait_timeout: Option<Duration>,
}

/// Newly minted capability token + UUIDv7 lease identifier.
#[derive(Debug, Clone)]
pub struct MintedLease {
    pub lease_id: [u8; 16],
    pub token: String,
    pub expires_at_ms: i64,
}

#[derive(Clone)]
pub(super) struct ActiveLease {
    pub(super) lease_id: [u8; 16],
    pub(super) root_lease_id: [u8; 16],
    pub(super) hub_alias: String,
    pub(super) ephemeral_hub_session: Option<crate::pipe::tunnel::PairedHubSession>,
    pub(super) verified: VerifiedLease,
    pub(super) hub_run: Option<Arc<crate::pipe::tunnel::HubRun>>,
    pub(super) policy: Policy,
    pub(super) repo_scope_id: Option<Vec<u8>>,
    pub(super) repo_budget_micros: Option<u64>,
    pub(super) gate_wait_timeout: Duration,
    pub(super) revoke_tx: watch::Sender<bool>,
    pub(super) revoke_rx: watch::Receiver<bool>,
}

impl ActiveLease {
    /// Counts a request against the lease's limit and reads its body, for as long as the
    /// lease lasts.
    pub(super) async fn admit(
        &self,
        state: &HttpProxyState,
        body: Incoming,
    ) -> Result<(Arc<Permit>, Bytes), (StatusCode, String)> {
        let open = state.open_requests.admit(self.root_lease_id)?;
        let read = crate::body::read(body, "request body", crate::body::PROXIED);
        let expires = self.verified.expires_at_ms();
        match unless_ended(&mut self.revoke_rx.clone(), expires, read).await {
            Ok(read) => Ok((open, read?)),
            Err(why) => Err((StatusCode::FORBIDDEN, why.to_owned())),
        }
    }
}

/// How often a proxy with no daemon checks the store for revoked leases.
const STORE_REVOKE_TICK: Duration = Duration::from_millis(100);

/// Keeps the daemon from being replaced while any clone lives. Work a request starts takes a
/// clone of the request's share: asking the lock again would wait behind an updater that is
/// itself waiting for the request.
pub(crate) type Share = Arc<tokio::sync::OwnedRwLockReadGuard<()>>;

/// Shared state for the authenticated loopback HTTP/2 reverse proxy.
pub struct HttpProxyState {
    pub(crate) activity: Arc<tokio::sync::RwLock<()>>,
    pub paths: StatePaths,
    pub master_key: MasterKey,
    pub owner_id: [u8; 16],
    pub root_key: SigningKey,
    pub budgets: BudgetManager,
    pub gates: GateBroker,
    pub refresh: RefreshCoordinator,
    pub presets: PresetRegistry,
    pub client: AuthorizedHttpClient,
    /// Cloud credentials from OIDC exchanges, cached per lease.
    pub(crate) oidc: crate::oidc::Exchanger,
    open_requests: OpenLimit,
    leases: Arc<Mutex<Leases>>,
}

/// The leases of this process. None outlives it: their tokens are kept nowhere else.
#[derive(Default)]
struct Leases {
    by_token: HashMap<String, ActiveLease>,
    token_by_id: HashMap<[u8; 16], String>,
    /// Being issued, and whether a revoke came meanwhile.
    issuing: HashMap<[u8; 16], (RouteScope, bool)>,
    /// Revoked here, but not in the store yet. A revoke that could not be stored is tried again
    /// with the next one for the same lease or route.
    unstored: HashMap<[u8; 16], RouteScope>,
}

/// A lease being issued, until this is dropped.
struct Issuing<'a> {
    state: &'a HttpProxyState,
    id: [u8; 16],
}

impl Drop for Issuing<'_> {
    fn drop(&mut self) {
        self.state.leases().issuing.remove(&self.id);
    }
}

/// Temporary: when the lease was signalled, and when its body ended.
pub static PROBE: Mutex<[Option<std::time::Instant>; 2]> = Mutex::new([None, None]);
pub(super) fn mark(at: usize) {
    lock_probe()[at].get_or_insert_with(std::time::Instant::now);
}
fn lock_probe() -> MutexGuard<'static, [Option<std::time::Instant>; 2]> {
    PROBE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A revoke that the store did not record.
#[derive(Debug, thiserror::Error)]
pub enum RevokeError {
    /// A lease ends with its process, so this holds after a restart too.
    #[error(
        "{cut} lease(s) stopped for good, but the revoke could not be recorded: {source}. Run the same command again to record it"
    )]
    Cut { cut: usize, source: StoreError },
    /// Another process serves it, if anything does, and hears of a revoke from the store alone.
    #[error(
        "the lease was not revoked, as the store could not be changed: {0}. Run the same command again"
    )]
    NotCut(StoreError),
}

impl HttpProxyState {
    /// Wait out a failed idle check, but never wait on a completed handover.
    pub(crate) async fn admit(&self, stop: &mut watch::Receiver<bool>) -> Option<Share> {
        tokio::select! {
            _ = stop.changed() => None,
            active = self.activity.clone().read_owned() => Some(Arc::new(active)),
        }
    }

    /// Initializes proxy state with master key, budget manager, gate broker, and presets.
    pub fn new(paths: StatePaths, master_key: MasterKey) -> Result<Arc<Self>, String> {
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        let owner_id = store
            .ensure_local_owner(now_unix_ms())
            .map_err(|e| e.to_string())?;

        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("rng failed: {e}"))?;
        let client = AuthorizedHttpClient::new(UPSTREAM_SILENCE).map_err(|e| e.to_string())?;
        let presets = PresetRegistry::load(Some(&paths.root.join("presets")), None);
        let refresh = RefreshCoordinator::new(paths.lock_dir.clone()).map_err(|e| e.to_string())?;

        Ok(Arc::new(Self {
            activity: Arc::default(),
            oidc: crate::oidc::Exchanger::new(paths.root.clone()),
            budgets: BudgetManager::new(Some(paths.db_file.clone())),
            gates: GateBroker::new(paths.db_file.clone()),
            refresh,
            paths,
            master_key,
            owner_id,
            root_key: SigningKey::from_bytes(&seed),
            presets,
            client,
            open_requests: OpenLimit::requests(),
            leases: Arc::default(),
        }))
    }

    fn leases(&self) -> MutexGuard<'_, Leases> {
        lock(&self.leases)
    }

    /// Mints a signed Ed25519 lease, persists it in SQLite, and returns its capability token.
    pub fn mint_lease(&self, req: MintLeaseRequest) -> Result<MintedLease, String> {
        let now_ms_i64 = now_unix_ms();
        let now_ms = u64::try_from(now_ms_i64).unwrap_or(0);
        let expires_u64 = now_ms.saturating_add(req.ttl_ms);
        let expires_i64 = i64::try_from(expires_u64).unwrap_or(i64::MAX);

        let lease_id = *uuid::Uuid::now_v7().as_bytes();
        let pk = PublicKeyBytes(self.root_key.verifying_key().to_bytes());
        let route_scope = RouteScope::Only(req.routes.into_iter().collect());

        let root = RootGrant::mint(
            &self.root_key,
            RootGrantSpec {
                root_lease_id: LeaseId(lease_id),
                jti: LeaseId(lease_id),
                holder_pk: pk,
                expires_at_ms: expires_u64,
                budget_micros: req.budget_micros,
                routes: route_scope,
                read_only_only: false,
                needs: req.needs,
            },
        );
        let verified = LeaseChain::from_root(root)
            .verify(&pk, &pk, now_ms, |_, _| false)
            .map_err(|e| format!("lease verify failed: {e}"))?;
        // From here on a revoke finds it, though no one can use it yet.
        let issue = (verified.routes().clone(), false);
        self.leases().issuing.insert(lease_id, issue);
        let issuing = Issuing {
            state: self,
            id: lease_id,
        };

        // A Hub's routes have the Hub's rules; this laptop's config is for its own.
        let to_hub = req.ephemeral_hub_session.is_some()
            || req.hub_alias.as_deref().is_some_and(|hub| hub != "local");
        let policy = if to_hub {
            req.policy
        } else {
            let cfg = UserConfig::load(&self.paths.config_file).map_err(|e| e.to_string())?;
            match cfg.argument_rule_policy(verified.routes()) {
                Some(rules) => req.policy.intersect(&rules),
                None => req.policy,
            }
        };
        let policy_hash = policy.content_hash();
        let store = Store::open(&self.paths.db_file).map_err(|e| e.to_string())?;
        store
            .put_policy(policy_hash, &policy_hash)
            .map_err(|e| e.to_string())?;
        store
            .insert_lease(&NewLease {
                id: lease_id,
                root_lease_id: lease_id,
                parent_id: None,
                principal_id: self.owner_id,
                policy_hash,
                budget_micros: req
                    .budget_micros
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                expires_at_ms: expires_i64,
            })
            .map_err(|e| e.to_string())?;

        let mut rand_bytes = [0u8; 24];
        getrandom::fill(&mut rand_bytes).map_err(|e| format!("token rng failed: {e}"))?;
        let token = format!("lt_{}", URL_SAFE_NO_PAD.encode(rand_bytes));

        let (revoke_tx, revoke_rx) = watch::channel(false);
        let hub_run = if to_hub {
            Some(Arc::new(crate::pipe::tunnel::HubRun::new(
                lease_id,
                expires_u64,
            )?))
        } else {
            None
        };
        let active = ActiveLease {
            hub_run,
            lease_id,
            root_lease_id: lease_id,
            hub_alias: req.hub_alias.unwrap_or_else(|| "local".to_owned()),
            ephemeral_hub_session: req.ephemeral_hub_session,
            verified,
            policy,
            repo_scope_id: req.repo_scope_id,
            repo_budget_micros: req.repo_budget_micros,
            gate_wait_timeout: req.gate_wait_timeout.unwrap_or(GATE_WAIT_TIMEOUT),
            revoke_tx,
            revoke_rx,
        };

        let revoked = {
            let mut leases = self.leases();
            let revoked = leases.issuing.get(&lease_id).is_some_and(|(_, r)| *r);
            if !revoked {
                leases.by_token.insert(token.clone(), active);
                leases.token_by_id.insert(lease_id, token.clone());
            }
            revoked
        };
        drop(issuing);
        if revoked {
            // Only for the record: its token was never given out.
            let _ = store.revoke_lease_by_root(lease_id, now_unix_ms());
            return Err("the lease was revoked while it was being issued".to_owned());
        }

        Ok(MintedLease {
            lease_id,
            token,
            expires_at_ms: expires_i64,
        })
    }

    /// Returns active non-revoked, non-expired leases with their current spend counters.
    #[must_use]
    pub fn active_lease_summaries(&self) -> Vec<ActiveLeaseSummary> {
        let now_ms = u64::try_from(now_unix_ms()).unwrap_or(0);
        let active: Vec<_> = {
            let leases = self.leases();
            let live = leases.by_token.values().filter(|lease| {
                !*lease.revoke_rx.borrow() && lease.verified.expires_at_ms() > now_ms
            });
            live.map(|lease| (lease.root_lease_id, lease.lease_id, lease.verified.clone()))
                .collect()
        };
        // Without the leases' lock: what was spent is in the store, and a revoke needs that lock.
        let summary = |(root, id, lease): ([u8; 16], [u8; 16], VerifiedLease)| ActiveLeaseSummary {
            id: uuid::Uuid::from_bytes(id).to_string(),
            routes: match lease.routes() {
                RouteScope::All => vec!["*".to_owned()],
                RouteScope::Only(set) => set.iter().map(|r| r.as_str().to_owned()).collect(),
            },
            budget_micros: lease.budget_micros(),
            spent_micros: self.budgets.spent_micros(BudgetScopeKind::Worktree, &root),
            expires_at_ms: i64::try_from(lease.expires_at_ms()).unwrap_or(i64::MAX),
        };
        active.into_iter().map(summary).collect()
    }

    /// How many OIDC credentials are cached, across every lease. Read-only;
    /// the P1 replay compares it with the model after each step (#74).
    #[must_use]
    pub fn oidc_cached(&self) -> usize {
        self.oidc.cached()
    }

    /// Ends every lease here that `which` picks, by its ID and routes: from now on each is refused,
    /// and its streams are told to end. All of them before anything is stored. Returns those the
    /// store has yet to record, which may be from an earlier revoke.
    fn cut(&self, which: impl Fn(&[u8; 16], &RouteScope) -> bool) -> Vec<[u8; 16]> {
        let ids: Vec<_> = {
            let mut leases = self.leases();
            for (id, (routes, revoked)) in &mut leases.issuing {
                *revoked |= which(id, routes);
            }
            let held = leases
                .by_token
                .extract_if(|_, lease| which(&lease.lease_id, lease.verified.routes()));
            for lease in held.map(|(_, lease)| lease).collect::<Vec<_>>() {
                leases.token_by_id.remove(&lease.lease_id);
                let _ = lease.revoke_tx.send(true);
                let routes = lease.verified.routes().clone();
                leases.unstored.insert(lease.lease_id, routes);
            }
            let unstored = leases.unstored.iter();
            unstored
                .filter(|(id, routes)| which(id, routes))
                .map(|(id, _)| *id)
                .collect()
        };
        mark(0);
        // After the signal, so an exchange in flight sees it and caches nothing.
        self.oidc.purge(&ids);
        ids
    }

    /// Records the revoke of `ids`, however long the store takes, and even if the caller goes away.
    async fn store_revokes(&self, ids: Vec<[u8; 16]>) -> Result<usize, StoreError> {
        let (db, leases) = (self.paths.db_file.clone(), Arc::clone(&self.leases));
        revoking::store(move || {
            let store = Store::open(&db)?;
            let (mut stored, mut failed) = (0, None);
            for id in ids {
                match store.revoke_lease_by_root(id, now_unix_ms()) {
                    Ok(rows) => {
                        stored += rows;
                        lock(&leases).unstored.remove(&id);
                    }
                    // The others would each wait as long for the same lock.
                    Err(e) if is_busy(&e) => return Err(e),
                    Err(e) => failed = failed.or(Some(e)),
                }
            }
            failed.map_or(Ok(stored), Err)
        })
        .await
    }

    /// Revokes a lease. Once this is polled the lease is refused and its streams end (<100ms);
    /// it returns when the store has recorded that.
    ///
    /// # Errors
    /// Returns `RevokeError` when the store did not record it. What this proxy holds is cut anyway.
    pub async fn revoke_lease(&self, lease_id: [u8; 16]) -> Result<bool, RevokeError> {
        let cut = self.cut(|id, _| *id == lease_id).len();
        match self.store_revokes(vec![lease_id]).await {
            Ok(stored) => Ok(cut > 0 || stored > 0),
            Err(source) if cut > 0 => Err(RevokeError::Cut { cut, source }),
            Err(source) => Err(RevokeError::NotCut(source)),
        }
    }

    /// Signals each lease here that the store records as revoked, until
    /// `stop` changes. A `latch run` with no daemon serves its own proxy, and
    /// `latch revoke` reaches it only through the store; this cuts its
    /// streams within a tick.
    pub fn follow_store_revocations(self: &Arc<Self>, mut stop: watch::Receiver<bool>) {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(STORE_REVOKE_TICK);
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = tick.tick() => {}
                }
                let ids: Vec<[u8; 16]> = state.leases().token_by_id.keys().copied().collect();
                if ids.is_empty() {
                    continue;
                }
                let db = state.paths.db_file.clone();
                let revoked: Vec<_> = tokio::task::spawn_blocking(move || {
                    let Ok(store) = Store::open(&db) else {
                        return Vec::new();
                    };
                    ids.into_iter()
                        .filter(|id| {
                            matches!(store.get_lease(*id), Ok(Some(r)) if r.revoked_at_ms.is_some())
                        })
                        .collect()
                })
                .await
                .unwrap_or_default();
                // The store has them already; this cuts what the proxy holds.
                state.cut(|id, _| revoked.contains(id));
                let mut leases = state.leases();
                leases.unstored.retain(|id, _| !revoked.contains(id));
            }
        });
    }

    /// Revokes every active lease whose route scope includes `route`, as [`Self::revoke_lease`]
    /// does one. One being issued meanwhile is not issued.
    ///
    /// # Errors
    /// Returns `RevokeError` when the store did not record each. All are cut anyway.
    pub async fn revoke_leases_for_route(&self, route: &str) -> Result<usize, RevokeError> {
        let Ok(route) = RouteKey::parse(route) else {
            return Ok(0);
        };
        let ids = self.cut(|_, routes| match routes {
            RouteScope::All => true,
            RouteScope::Only(set) => set.contains(&route),
        });
        let cut = ids.len();
        if cut > 0 {
            let stored = self.store_revokes(ids).await;
            stored.map_err(|source| RevokeError::Cut { cut, source })?;
        }
        Ok(cut)
    }

    pub(super) fn lookup_lease(&self, token: &str) -> Option<ActiveLease> {
        let active = self.leases().by_token.get(token)?.clone();
        if *active.revoke_rx.borrow() {
            return None;
        }
        let now_u64 = u64::try_from(now_unix_ms()).unwrap_or(0);
        if now_u64 >= active.verified.expires_at_ms() {
            return None;
        }
        Some(active)
    }
}

fn lock(leases: &Mutex<Leases>) -> MutexGuard<'_, Leases> {
    leases
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Another process held the store for longer than it was waited for.
fn is_busy(e: &StoreError) -> bool {
    let StoreError::Sqlite(e) = e else {
        return false;
    };
    e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn state(dir: &tempfile::TempDir) -> Arc<HttpProxyState> {
        let paths = StatePaths::from_root(dir.path().join("s"), Some(dir.path().join("k")));
        HttpProxyState::new(paths, MasterKey::generate().unwrap()).unwrap()
    }

    fn mint(state: &HttpProxyState) -> Result<MintedLease, String> {
        let routes = [RouteKey::parse("s3").unwrap()];
        let policy =
            crate::run::build_http_policy(&routes, &[], &[], &BTreeSet::new(), None, true).unwrap();
        state.mint_lease(MintLeaseRequest {
            routes: routes.to_vec(),
            hub_alias: None,
            ephemeral_hub_session: None,
            policy,
            budget_micros: None,
            ttl_ms: 600_000,
            needs: BTreeSet::new(),
            repo_scope_id: None,
            repo_budget_micros: None,
            gate_wait_timeout: None,
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lease_being_issued_is_not_once_its_route_is_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(&dir);
        for (route, issued) in [("s3", false), ("other", true)] {
            // Holds the issue where it writes the store.
            let db = rusqlite::Connection::open(&state.paths.db_file).unwrap();
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            let minting = Arc::clone(&state);
            let minted = tokio::task::spawn_blocking(move || mint(&minting));
            while state.leases().issuing.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(state.revoke_leases_for_route(route).await.unwrap(), 0);
            db.execute_batch("ROLLBACK").unwrap();
            let minted = minted.await.unwrap();
            assert_eq!(minted.is_ok(), issued, "{route}: {minted:?}");
            assert_eq!(state.leases().by_token.len(), usize::from(issued));
            assert!(state.leases().issuing.is_empty());
        }
    }

    #[tokio::test]
    async fn a_revoke_recorded_in_the_store_reaches_the_lease() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(&dir);
        let minted = mint(&state).unwrap();
        let mut rx = state.lookup_lease(&minted.token).unwrap().revoke_rx;
        let (_stop_tx, stop_rx) = watch::channel(false);
        state.follow_store_revocations(stop_rx);

        // As `latch revoke <lease-id>` records it when no daemon runs.
        Store::open(&state.paths.db_file)
            .unwrap()
            .revoke_lease_by_root(minted.lease_id, now_unix_ms())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|r| *r))
            .await
            .unwrap()
            .unwrap();
        assert!(state.lookup_lease(&minted.token).is_none());
        assert!(state.leases().unstored.is_empty());
    }
}
