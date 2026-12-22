//! Replays the P3 budget model (`spec/p3/p3.qnt`) against latch's spend
//! ledger.
//!
//! Each trace starts a fresh `BudgetManager` on a SQLite file, with a
//! `FixedClock` that one model tick moves 12 hours. The model's scopes are
//! latch scopes: `w` the worktree, `c1` and `c2` two sibling agents. A unit
//! of cost is one dollar. After each step the fields of `s.latch` are
//! compared with what the ledger reports through `Store::budget_totals`, and
//! with which reservations it refused.
//!
//! The driver calls the ledger's public API: `reserve`, `settle`, and
//! dropping a reservation. Two parts of the model are not latch calls here:
//!   - `finish` applies the proxy's settle-or-keep rule
//!     (`BudgetReservation::finish`, which is crate-private) in the driver,
//!     then settles or keeps the reservation; the rule itself is checked in
//!     the model only.
//!   - `crash` and `reconcile` keep the reservation alive instead of killing
//!     the process, and reconcile settles it, as `latch spend --settle` does
//!     through the same ledger call. What a real crash leaves behind is
//!     covered by latch's own tests, not this replay.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use latch::budget::{BudgetError, BudgetManager, BudgetReservation, ScopeCap};
use latch::clock::{Clock, FixedClock};
use latch::store::Store;
use latch::store::m2::BudgetScopeKind;
use quint_connect::{Driver, Result, State, Step, quint_run, switch};
use serde::Deserialize;

/// One unit of cost in the model, in micro-dollars.
const UNIT: u64 = 1_000_000;
/// One model tick.
const TICK_MS: i64 = 12 * 60 * 60 * 1000;
/// An hour boundary, so every tick lands on one.
const START_MS: i64 = 1_800_000_000_000 / 3_600_000 * 3_600_000;

const SCOPES: [&str; 3] = ["w", "c1", "c2"];

/// `s.latch` in the model.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Latch {
    settled: BTreeMap<String, i64>,
    held: BTreeMap<String, i64>,
    refused: BTreeMap<i64, bool>,
}

fn cap(scope: &str) -> u64 {
    match scope {
        "w" => 4,
        "c1" | "c2" => 3,
        _ => panic!("unknown scope {scope}"),
    }
}

fn kind_id(scope: &str) -> (BudgetScopeKind, Vec<u8>) {
    match scope {
        "w" => (BudgetScopeKind::Worktree, b"w".to_vec()),
        "c1" | "c2" => (BudgetScopeKind::Agent, scope.as_bytes().to_vec()),
        _ => panic!("unknown scope {scope}"),
    }
}

/// The scopes an operation names, as in `OP_SCOPES`.
fn op_scopes(op: i64) -> Vec<ScopeCap> {
    let sibling = match op {
        1 | 2 => "c1",
        3 => "c2",
        _ => panic!("unknown operation {op}"),
    };
    ["w", sibling]
        .into_iter()
        .map(|scope| {
            let (scope_kind, scope_id) = kind_id(scope);
            ScopeCap {
                scope_kind,
                scope_id,
                cap_micros: cap(scope) * UNIT,
            }
        })
        .collect()
}

fn units(n: i64) -> u64 {
    u64::try_from(n).unwrap() * UNIT
}

/// What the driver holds of one operation.
enum Op {
    /// Reserved, not dispatched: dropping it releases the hold.
    Held(BudgetReservation, i64),
    /// Dispatched, or kept for a person: the reservation stays alive and
    /// only settling it releases the hold.
    Kept(BudgetReservation, i64),
    Refused,
    Done,
}

struct World {
    _dir: tempfile::TempDir,
    db: PathBuf,
    clock: Arc<FixedClock>,
    manager: BudgetManager,
    ops: BTreeMap<i64, Op>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        // Create the schema before the manager opens it.
        drop(Store::open(&db).unwrap());
        let clock = Arc::new(FixedClock::new(START_MS));
        let manager = BudgetManager::new_with_clock(Some(db.clone()), clock.clone());
        Self {
            _dir: dir,
            db,
            clock,
            manager,
            ops: BTreeMap::new(),
        }
    }

    fn now(&self) -> i64 {
        self.clock.now_ms()
    }

    fn take(&mut self, op: i64) -> Op {
        self.ops
            .insert(op, Op::Done)
            .expect("an operation the model holds")
    }
}

#[derive(Default)]
struct P3Driver {
    world: Option<World>,
}

impl State<P3Driver> for Latch {
    fn from_driver(driver: &P3Driver) -> Result<Self> {
        let w = driver.world.as_ref().expect("init ran");
        let store = Store::open(&w.db).unwrap();
        let now = w.now();
        let mut settled = BTreeMap::new();
        let mut held = BTreeMap::new();
        for scope in SCOPES {
            let (kind, id) = kind_id(scope);
            let (s, h) = store.budget_totals(kind, &id, now).unwrap();
            settled.insert(scope.to_owned(), i64::try_from(s / UNIT).unwrap());
            held.insert(scope.to_owned(), i64::try_from(h / UNIT).unwrap());
            assert_eq!(s % UNIT, 0, "settled spend is whole units");
            assert_eq!(h % UNIT, 0, "holds are whole units");
        }
        let refused = (1..=3)
            .map(|op| (op, matches!(w.ops.get(&op), Some(Op::Refused))))
            .collect();
        Ok(Self {
            settled,
            held,
            refused,
        })
    }
}

impl Driver for P3Driver {
    type State = Latch;

    fn config() -> quint_connect::Config {
        quint_connect::Config {
            state: &["s", "latch"],
            ..Default::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result {
        switch!(step {
            init => self.world = Some(World::new()),
            reserve(o, e) => self.reserve(o, e),
            release(o) => self.release(o),
            dispatch(o) => self.dispatch(o),
            finish(o, a, complete: bool, metered: bool, error: bool) => {
                self.finish(o, a, complete && (metered || error), error);
            },
            crash => self.crash(),
            reconcile(o, a) => self.reconcile(o, a),
            tick => {
                self.world().clock.advance_ms(TICK_MS);
            },
        })
    }
}

impl P3Driver {
    fn world(&mut self) -> &mut World {
        self.world.as_mut().expect("init ran")
    }

    fn reserve(&mut self, op: i64, estimate: i64) {
        let w = self.world();
        let now = w.now();
        let entry = match w.manager.reserve(op_scopes(op), units(estimate), now) {
            Ok(reservation) => Op::Held(reservation, estimate),
            Err(BudgetError::Exceeded { .. }) => Op::Refused,
            Err(e) => panic!("reserve {op}: {e}"),
        };
        assert!(w.ops.insert(op, entry).is_none(), "operation {op} reused");
    }

    fn release(&mut self, op: i64) {
        let Op::Held(reservation, _) = self.world().take(op) else {
            panic!("release {op}: not held");
        };
        drop(reservation);
    }

    fn dispatch(&mut self, op: i64) {
        let w = self.world();
        let Op::Held(reservation, estimate) = w.take(op) else {
            panic!("dispatch {op}: not held");
        };
        w.ops.insert(op, Op::Kept(reservation, estimate));
    }

    /// `settles` is the proxy's condition apart from the zero estimate,
    /// which the driver reads from the reservation.
    fn finish(&mut self, op: i64, actual: i64, settles: bool, error: bool) {
        let w = self.world();
        let Op::Kept(reservation, estimate) = w.take(op) else {
            panic!("finish {op}: not dispatched");
        };
        if estimate == 0 || settles {
            reservation.settle(units(actual), error, w.now());
        } else {
            w.ops.insert(op, Op::Kept(reservation, estimate));
        }
    }

    /// No reservation's drop runs: every held one is kept.
    fn crash(&mut self) {
        let w = self.world();
        for entry in w.ops.values_mut() {
            if let Op::Held(..) = entry {
                let Op::Held(reservation, estimate) = std::mem::replace(entry, Op::Done) else {
                    unreachable!()
                };
                *entry = Op::Kept(reservation, estimate);
            }
        }
    }

    fn reconcile(&mut self, op: i64, actual: i64) {
        let w = self.world();
        let Op::Kept(reservation, _) = w.take(op) else {
            panic!("reconcile {op}: not kept");
        };
        reservation.settle(units(actual), false, w.now());
    }
}

#[quint_run(spec = "../p3/p3.qnt", max_samples = 100, max_steps = 30)]
#[ignore = "needs quint on PATH; run by .github/workflows/p3.yml"]
fn p3_random_traces() -> impl Driver {
    P3Driver::default()
}

/// The same, from a seed whose traces reach every path `replay-check.mjs
/// --cover` requires.
#[quint_run(spec = "../p3/p3.qnt", max_samples = 100, max_steps = 30, seed = "0x1")]
#[ignore = "needs quint on PATH; run by .github/workflows/p3.yml"]
fn p3_pinned_traces() -> impl Driver {
    P3Driver::default()
}
