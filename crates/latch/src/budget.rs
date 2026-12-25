//! Hierarchical `min()` budgets with atomic SQLite pre-stream reservations and token buckets.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use thiserror::Error;

use crate::clock::{Clock, SystemClock};
use crate::store::Store;
use crate::store::m2::BudgetScopeKind;

fn storage(e: impl std::fmt::Display) -> BudgetError {
    BudgetError::Storage(e.to_string())
}
impl From<rusqlite::Error> for BudgetError {
    fn from(e: rusqlite::Error) -> Self {
        storage(e)
    }
}

/// Budget enforcement errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BudgetError {
    #[error("budget ledger unavailable: {0}")]
    Storage(String),
    #[error(
        "budget cap exceeded for scope ({scope_kind:?}): cap={cap_micros}us, committed={committed_micros}us, requested={requested_micros}us"
    )]
    Exceeded {
        scope_kind: BudgetScopeKind,
        cap_micros: u64,
        committed_micros: u64,
        requested_micros: u64,
    },
    #[error("rate limit exceeded for route '{route}'")]
    RateLimited { route: String },
    #[error(
        "unpriced model '{model}' blocked on budgeted lease (set allow_unpriced = true to override)"
    )]
    UnpricedModel { model: String },
}

impl BudgetError {
    pub(crate) fn status(&self) -> http::StatusCode {
        match self {
            Self::Storage(_) => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::RateLimited { .. } => http::StatusCode::TOO_MANY_REQUESTS,
            _ => http::StatusCode::PAYMENT_REQUIRED,
        }
    }
}

// Only these canonical metadata requests are known to be unmetered.
// In particular, missing usage on a generation response is ambiguous.
pub(crate) fn metadata_request(method: &str, path: &str) -> bool {
    let path = path
        .strip_prefix("/v1/")
        .unwrap_or_else(|| path.trim_start_matches('/'));
    match method {
        "GET" => {
            path == "models"
                || path
                    .strip_prefix("models/")
                    .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        }
        "POST" => path == "messages/count_tokens",
        _ => false,
    }
}

/// A single dimensional budget cap (one tier in `min(global, route, principal, repo, worktree)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeCap {
    pub scope_kind: BudgetScopeKind,
    pub scope_id: Vec<u8>,
    pub cap_micros: u64,
}

#[derive(Debug)]
struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(calls_per_minute: u32) -> Self {
        let cap = f64::from(calls_per_minute.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: cap / 60.0,
            last_refill: Instant::now(),
        }
    }

    fn try_take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Coordinates atomic pre-stream micro-dollar reservations across all budget scopes.
#[derive(Clone)]
pub struct BudgetManager {
    db_path: Option<PathBuf>,
    clock: Arc<dyn Clock>,
    connection: Arc<Mutex<Option<Store>>>,
    buckets: Arc<Mutex<HashMap<String, TokenBucket>>>,
}

/// Pre-dispatch errors release the hold. After dispatch only explicit
/// settlement can release it, including after cancellation or a crash.
pub struct BudgetReservation {
    manager: BudgetManager,
    operation: uuid::Uuid,
    dispatched: bool,
    estimate: u64,
    _lock: Option<OperationLock>,
}

/// Lock before publishing the hold. A crashed process leaves an unlocked file,
/// which the operator can reclaim without stopping unrelated requests.
pub(crate) struct OperationLock {
    _file: std::fs::File,
    path: PathBuf,
}

impl OperationLock {
    pub(crate) fn acquire(db: &std::path::Path, id: uuid::Uuid) -> std::io::Result<Self> {
        let path = db.with_extension(format!("budget.{id}.lock"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)?;
        file.try_lock()?;
        Ok(Self { _file: file, path })
    }
}

impl Drop for OperationLock {
    fn drop(&mut self) {
        // IDs are single-use. The transaction has committed before unlinking.
        let _ = std::fs::remove_file(&self.path);
    }
}

impl BudgetManager {
    /// Creates a budget manager backed by SQLite `budget_counters` at `db_path`.
    #[must_use]
    pub fn new(db_path: Option<PathBuf>) -> Self {
        Self::new_with_clock(db_path, Arc::new(SystemClock))
    }

    /// Creates a budget manager with an injectable [`Clock`] for deterministic testing.
    #[must_use]
    pub fn new_with_clock(db_path: Option<PathBuf>, clock: Arc<dyn Clock>) -> Self {
        Self {
            db_path,
            clock,
            connection: Arc::default(),
            buckets: Arc::default(),
        }
    }

    pub(crate) async fn reserve_async(
        &self,
        scopes: Vec<ScopeCap>,
        estimate: u64,
    ) -> Result<BudgetReservation, BudgetError> {
        let manager = self.clone();
        tokio::task::spawn_blocking(move || manager.reserve_now(scopes, estimate))
            .await
            .map_err(storage)?
    }

    /// Reserves budget using the manager's configured [`Clock`].
    pub fn reserve_now(
        &self,
        scopes: Vec<ScopeCap>,
        estimated_micros: u64,
    ) -> Result<BudgetReservation, BudgetError> {
        let now = self.clock.now_ms();
        self.reserve(scopes, estimated_micros, now)
    }

    fn ledger<T>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T, BudgetError>,
    ) -> Result<T, BudgetError> {
        let mut guard = self
            .connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(
                match &self.db_path {
                    Some(path) => Store::open(path),
                    None => Store::open_in_memory(),
                }
                .map_err(storage)?,
            );
        }
        f(guard
            .as_mut()
            .ok_or_else(|| storage("missing connection"))?)
    }

    #[must_use]
    pub fn spent_micros(&self, scope_kind: BudgetScopeKind, scope_id: &[u8]) -> u64 {
        self.ledger(|s| {
            s.budget_totals(scope_kind, scope_id, self.clock.now_ms())
                .map(|(a, b)| a.saturating_add(b))
                .map_err(storage)
        })
        .unwrap_or_default()
    }

    #[must_use]
    pub fn total_worktree_spend_micros(&self) -> u64 {
        self.ledger(|s| s.total_roots(self.clock.now_ms()).map_err(storage))
            .unwrap_or_default()
    }

    /// Checks an in-memory sub-hour `calls_per_minute` token bucket for `route`.
    pub fn check_rate_limit(&self, route: &str, calls_per_minute: u32) -> Result<(), BudgetError> {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .entry(route.to_owned())
            .or_insert_with(|| TokenBucket::new(calls_per_minute));
        if bucket.try_take() {
            Ok(())
        } else {
            Err(BudgetError::RateLimited {
                route: route.to_owned(),
            })
        }
    }

    /// Atomically reserves `estimated_micros` across every scope in `scopes`.
    ///
    /// Succeeds only if every scope's `settled + in_flight + estimated <= cap` (`min()` semantics).
    pub fn reserve(
        &self,
        scopes: Vec<ScopeCap>,
        estimated_micros: u64,
        now_ms: i64,
    ) -> Result<BudgetReservation, BudgetError> {
        let operation = uuid::Uuid::now_v7();
        let lock = self.ledger(|store| {
            let lock = self
                .db_path
                .as_deref()
                .map(|db| OperationLock::acquire(db, operation))
                .transpose()
                .map_err(storage)?;
            store.reserve_budget(operation, &scopes, estimated_micros, now_ms)?;
            Ok(lock)
        })?;
        Ok(BudgetReservation {
            manager: self.clone(),
            operation,
            dispatched: false,
            estimate: estimated_micros,
            _lock: lock,
        })
    }

    #[must_use]
    pub fn committed_micros(&self, scope_kind: BudgetScopeKind, scope_id: &[u8]) -> u64 {
        self.spent_micros(scope_kind, scope_id)
    }
}

impl BudgetReservation {
    /// Dropping a polled send must retain the estimate unless we know that
    /// dispatch failed before delivery. Timeouts and broken streams are ambiguous.
    pub(crate) async fn send(
        mut hold: Option<&mut Self>,
        builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, reqwest::Error> {
        if let Some(reservation) = hold.as_deref_mut() {
            reservation.dispatched = true;
        }
        let result = builder.send().await;
        if let Err(err) = &result
            && (err.is_connect() || err.is_builder())
            && let Some(reservation) = hold
        {
            reservation.dispatched = false;
        }
        result
    }

    fn resolve(&self, actual: Option<(u64, bool, i64)>) {
        if let Err(error) = self
            .manager
            .ledger(|s| s.resolve_budget(self.operation, actual).map_err(storage))
        {
            tracing::error!(operation=%self.operation,%error,"budget resolution failed, hold retained");
        }
    }

    pub fn settle(mut self, actual_micros: u64, is_error: bool, now_ms: i64) {
        self.dispatched = true;
        self.resolve(Some((actual_micros, is_error, now_ms)));
    }

    /// Whether a dispatched operation settles when its response ends, rather
    /// than keeping its hold for a person. It settles if nothing was
    /// reserved, or if the response completed and was metered or an error.
    /// Asking changes nothing.
    #[must_use]
    pub fn settles(&self, error: bool, complete: bool, metered: bool) -> bool {
        self.estimate == 0 || (complete && (metered || error))
    }

    pub(crate) async fn finish(self, actual: u64, error: bool, complete: bool, metered: bool) {
        if !self.settles(error, complete, metered) {
            return;
        }
        if let Err(e) = tokio::task::spawn_blocking(move || {
            self.settle(actual, error, crate::custody::oauth::now_unix_ms())
        })
        .await
        {
            tracing::error!(%e, "budget settlement worker failed");
        }
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        if !self.dispatched {
            self.resolve(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn unavailable_ledger_is_a_service_error() {
        let manager = BudgetManager::new(Some(std::env::temp_dir()));
        let Err(err) = manager.reserve_async(vec![], 1).await else {
            panic!("a directory cannot be a ledger");
        };
        assert_eq!(err.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn metadata_is_method_and_path_specific() {
        assert!(metadata_request("GET", "/models"));
        assert!(metadata_request("POST", "/messages/count_tokens"));
        assert!(!metadata_request("POST", "/v1/models"));
        assert!(!metadata_request("GET", "/v1/models/abc/infer"));
        assert!(!metadata_request("POST", "/v1/messages/count_tokens/extra"));
        assert!(!metadata_request("POST", "/v1/messages"));
    }

    #[tokio::test]
    async fn parallel_burst_cannot_overrun_hierarchical_min_cap() {
        let mgr = BudgetManager::new(None);
        let cap_micros = 50_000u64; // $0.05
        let per_call = 20_000u64; // $0.02 -> at most 2 concurrent calls fit (40_000 <= 50_000)
        let admitted = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let m = mgr.clone();
            let adm = Arc::clone(&admitted);
            tasks.push(tokio::spawn(async move {
                let scopes = vec![
                    ScopeCap {
                        scope_kind: BudgetScopeKind::Global,
                        scope_id: b"global".to_vec(),
                        cap_micros: 1_000_000,
                    },
                    ScopeCap {
                        scope_kind: BudgetScopeKind::Route,
                        scope_id: b"openai".to_vec(),
                        cap_micros,
                    },
                ];
                if let Ok(guard) = m.reserve(scopes, per_call, 1_700_000_000_000) {
                    adm.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    guard.settle(per_call, false, 1_700_000_000_000);
                }
            }));
        }

        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(admitted.load(Ordering::SeqCst), 2);
        assert!(mgr.committed_micros(BudgetScopeKind::Route, b"openai") <= cap_micros);
    }
}

#[cfg(test)]
mod durable_tests {
    use super::*;
    use crate::clock::FixedClock;
    use BudgetScopeKind::{Agent, Descendant, Worktree};
    #[test]
    fn sibling_limits_crash_restart_reconcile_and_window_rollover() {
        let dir = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        let path = dir.join("state.db");
        let clock = Arc::new(FixedClock::new(1_700_000_000_000));
        let manager = || BudgetManager::new_with_clock(Some(path.clone()), clock.clone());
        let scopes = |child: u8| {
            vec![
                ScopeCap {
                    scope_kind: Worktree,
                    scope_id: vec![1; 16],
                    cap_micros: 100,
                },
                ScopeCap {
                    scope_kind: Descendant,
                    scope_id: vec![2; 16],
                    cap_micros: 90,
                },
                ScopeCap {
                    scope_kind: Descendant,
                    scope_id: vec![child; 16],
                    cap_micros: 60,
                },
                ScopeCap {
                    scope_kind: Agent,
                    scope_id: vec![child; 16],
                    cap_micros: u64::MAX,
                },
            ]
        };
        let first = manager();
        let second = manager();
        let mut hold = first.reserve_now(scopes(3), 50).unwrap();
        hold.dispatched = true;
        let id = hold.operation;
        assert!(OperationLock::acquire(&path, id).is_err());
        assert!(second.reserve_now(scopes(3), 11).is_err());
        assert!(second.reserve_now(scopes(4), 41).is_err());
        second
            .reserve_now(scopes(4), 40)
            .unwrap()
            .settle(35, false, clock.now_ms());
        drop(hold);
        drop(first);
        drop(second);
        let third = manager();
        assert_eq!(third.spent_micros(Worktree, &[1; 16]), 85);
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.pending_holds().unwrap().len(), 1);
        assert!(
            store
                .resolve_budget(id, Some((25, false, clock.now_ms())))
                .unwrap()
        );
        assert!(
            !store
                .resolve_budget(id, Some((25, false, clock.now_ms())))
                .unwrap()
        );
        assert_eq!(third.spent_micros(Worktree, &[1; 16]), 60);
        assert_eq!(third.spent_micros(Agent, &[3; 16]), 25);
        drop(third.reserve_now(scopes(4), 15).unwrap());
        assert!(store.pending_holds().unwrap().is_empty());
        clock.advance_ms(24 * 3_600_000);
        assert_eq!(third.spent_micros(Worktree, &[1; 16]), 0);
        drop(store);
        drop(third);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
