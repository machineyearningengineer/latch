//! Hierarchical `min()` budgets with atomic in-memory pre-stream reservations and token buckets.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use thiserror::Error;

use crate::clock::{Clock, SystemClock};
use crate::store::Store;
use crate::store::m2::BudgetScopeKind;

const HOUR_MS: i64 = 3_600_000;
const WINDOW_24H_MS: i64 = 24 * HOUR_MS;

/// Budget enforcement errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BudgetError {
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

/// A single dimensional budget cap (one tier in `min(global, route, principal, repo, worktree)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeCap {
    pub scope_kind: BudgetScopeKind,
    pub scope_id: Vec<u8>,
    pub cap_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ScopeKey {
    kind: i64,
    id: Vec<u8>,
}

#[derive(Debug, Default)]
struct ScopeLedger {
    settled_micros: u64,
    in_flight_micros: u64,
    loaded_from_db: bool,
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
    state: Arc<Mutex<BudgetState>>,
}

#[derive(Default)]
struct BudgetState {
    scopes: HashMap<ScopeKey, ScopeLedger>,
    buckets: HashMap<String, TokenBucket>,
}

/// RAII reservation guard released automatically on drop if a stream aborts before EOF.
pub struct BudgetReservation {
    manager: BudgetManager,
    scopes: Vec<ScopeCap>,
    reserved_micros: u64,
    settled: bool,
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
            state: Arc::new(Mutex::new(BudgetState::default())),
        }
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

    /// Returns settled + in-flight spend in micro-units for a specific scope.
    #[must_use]
    pub fn spent_micros(&self, scope_kind: BudgetScopeKind, scope_id: &[u8]) -> u64 {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = ScopeKey {
            kind: scope_kind as i64,
            id: scope_id.to_vec(),
        };
        guard
            .scopes
            .get(&key)
            .map(|l| l.settled_micros.saturating_add(l.in_flight_micros))
            .unwrap_or(0)
    }

    /// Returns aggregate settled + in-flight spend across tracked worktree leases.
    #[must_use]
    pub fn total_worktree_spend_micros(&self) -> u64 {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .scopes
            .iter()
            .filter(|(k, _)| k.kind == BudgetScopeKind::Worktree as i64)
            .map(|(_, l)| l.settled_micros.saturating_add(l.in_flight_micros))
            .sum()
    }

    /// Checks an in-memory sub-hour `calls_per_minute` token bucket for `route`.
    pub fn check_rate_limit(&self, route: &str, calls_per_minute: u32) -> Result<(), BudgetError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = guard
            .buckets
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
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // 1. Ensure each scope is hydrated from SQLite 24h window once, then verify ALL caps.
        for sc in &scopes {
            let key = ScopeKey {
                kind: sc.scope_kind as i64,
                id: sc.scope_id.clone(),
            };
            let entry = guard.scopes.entry(key).or_default();
            if !entry.loaded_from_db {
                if let Some(db) = &self.db_path
                    && let Ok(store) = Store::open(db)
                {
                    let end_bucket = floor_hour_ms(now_ms);
                    let start_bucket = end_bucket - WINDOW_24H_MS;
                    if let Ok(totals) = store.sum_budget_window(
                        sc.scope_kind,
                        &sc.scope_id,
                        start_bucket,
                        end_bucket,
                    ) {
                        entry.settled_micros = u64::try_from(totals.cost_micros).unwrap_or(0);
                    }
                }
                entry.loaded_from_db = true;
            }
            let committed = entry.settled_micros.saturating_add(entry.in_flight_micros);
            if committed.saturating_add(estimated_micros) > sc.cap_micros {
                return Err(BudgetError::Exceeded {
                    scope_kind: sc.scope_kind,
                    cap_micros: sc.cap_micros,
                    committed_micros: committed,
                    requested_micros: estimated_micros,
                });
            }
        }

        // 2. All caps fit -> commit in-flight reservation atomically.
        for sc in &scopes {
            let key = ScopeKey {
                kind: sc.scope_kind as i64,
                id: sc.scope_id.clone(),
            };
            if let Some(entry) = guard.scopes.get_mut(&key) {
                entry.in_flight_micros = entry.in_flight_micros.saturating_add(estimated_micros);
            }
        }

        Ok(BudgetReservation {
            manager: self.clone(),
            scopes,
            reserved_micros: estimated_micros,
            settled: false,
        })
    }

    /// Returns total settled + in-flight micro-dollars currently tracked for `(scope_kind, scope_id)`.
    #[must_use]
    pub fn committed_micros(&self, scope_kind: BudgetScopeKind, scope_id: &[u8]) -> u64 {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = ScopeKey {
            kind: scope_kind as i64,
            id: scope_id.to_vec(),
        };
        guard
            .scopes
            .get(&key)
            .map_or(0, |e| e.settled_micros.saturating_add(e.in_flight_micros))
    }

    fn settle_internal(
        &self,
        scopes: &[ScopeCap],
        reserved_micros: u64,
        actual_micros: u64,
        is_error: bool,
        now_ms: i64,
    ) {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for sc in scopes {
                let key = ScopeKey {
                    kind: sc.scope_kind as i64,
                    id: sc.scope_id.clone(),
                };
                if let Some(entry) = guard.scopes.get_mut(&key) {
                    debug_assert!(
                        entry.in_flight_micros >= reserved_micros,
                        "in-flight reservation accounting underflow"
                    );
                    entry.in_flight_micros = entry.in_flight_micros.saturating_sub(reserved_micros);
                    entry.settled_micros = entry.settled_micros.saturating_add(actual_micros);
                }
            }
        }

        if let Some(db) = &self.db_path
            && let Ok(store) = Store::open(db)
        {
            let bucket = floor_hour_ms(now_ms);
            let cost_i64 = i64::try_from(actual_micros).unwrap_or(i64::MAX);
            let err_i64 = i64::from(is_error);
            for sc in scopes {
                let _ = store.add_budget_counter_delta(
                    sc.scope_kind,
                    &sc.scope_id,
                    bucket,
                    1,
                    err_i64,
                    cost_i64,
                );
            }
        }
    }

    fn release_internal(&self, scopes: &[ScopeCap], reserved_micros: u64) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for sc in scopes {
            let key = ScopeKey {
                kind: sc.scope_kind as i64,
                id: sc.scope_id.clone(),
            };
            if let Some(entry) = guard.scopes.get_mut(&key) {
                debug_assert!(
                    entry.in_flight_micros >= reserved_micros,
                    "in-flight release accounting underflow"
                );
                entry.in_flight_micros = entry.in_flight_micros.saturating_sub(reserved_micros);
            }
        }
    }
}

impl BudgetReservation {
    /// Settles the reservation with actual SSE EOF micro-dollar cost and flushes to SQLite.
    pub fn settle(mut self, actual_micros: u64, is_error: bool, now_ms: i64) {
        self.settled = true;
        self.manager.settle_internal(
            &self.scopes,
            self.reserved_micros,
            actual_micros,
            is_error,
            now_ms,
        );
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        if !self.settled {
            self.manager
                .release_internal(&self.scopes, self.reserved_micros);
        }
    }
}

const fn floor_hour_ms(now_ms: i64) -> i64 {
    (now_ms / HOUR_MS) * HOUR_MS
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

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
