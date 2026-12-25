# P3: budget

[p3.qnt](p3.qnt) is a Quint model of latch's spend ledger: admission
against every cap an operation names, holds, settlement, the 24-hour
window, and holds left for a person after a cut stream or a crash. It is
P3 in latch's [`docs/SEAM.md`](../../docs/SEAM.md#formal-models-quint),
with the corrections in PLAN L7: settlement charges actual cost, which may
exceed the estimate, so the guarantee is a bound on overspend rather than
"never over the cap".

- **Owner:** lane M. **Version:** 1.
- **Rule:** a pull request that changes modelled behaviour updates `p3.qnt`,
  this file and the driver [`spec/connect/tests/p3.rs`](../connect/tests/p3.rs)
  together.

## The rules modelled

From `crates/latch/src/budget.rs` and `store/ledger.rs`:

- **Admission.** In one serialized SQLite transaction, every scope the
  operation names must have settled spend in the window, plus every hold,
  plus the estimate, at most its cap. Then the estimate is held in each.
  Otherwise nothing is held.
- **Release.** Before dispatch, dropping the reservation releases its hold.
- **Settlement.** The actual cost replaces the hold and is charged to the
  hour it settles in.
- **Retention.** After dispatch only settlement releases a hold. The proxy
  settles when the estimate was zero, or the response completed and was
  metered or an error; otherwise (cut, broken, unmetered) the hold stays.
- **Crash.** No reservation's drop runs, so every hold stays.
- **Reconciliation.** A person settles a hold with `latch spend --settle`,
  once no live process holds the operation's lock.
- **Window.** 24 hourly buckets; a charge stops counting once its bucket is
  24 hours old. Holds never age.

The estimate (`presets.rs`, `estimate_pre_stream_micros`) prices input at
a quarter of the body's bytes and output at `max_tokens`, or 2048, so it is
not an upper bound on the actual cost. The model lets the actual cost be
anything in range, above or below the estimate.

## Properties

`SAFETY` holds in every state:

| Property | Meaning |
|---|---|
| `overspendBound` | In every scope, settled spend in the window plus holds is at most the cap plus the overspend (actual minus estimate) of the charges still in the window. |
| `estimatesBound` | When no charge went over its estimate, every scope is within its cap. |
| `onceCharged` | An operation is charged at most once, and only if it was admitted. |
| `releasedUndispatched` | No dispatched operation's hold is released without a charge. |
| `refusedHoldsNothing` | A refused admission holds and charges nothing. |

So a cap is exceeded only by charges that came in over their estimates, by
at most their sum, and admission in that scope refuses until the window
rolls past them.

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint typecheck spec/p3/p3.qnt
quint test spec/p3/p3.qnt
quint run spec/p3/p3.qnt --invariant SAFETY --max-steps 30 --max-samples 100000
quint run spec/p3/p3.qnt --invariant SAFETY --observation overspent --max-steps 30 --max-samples 100000
quint verify spec/p3/p3.qnt --invariant SAFETY --max-steps 5
node spec/p3/mutants.mjs
QUINT_VERBOSE=1 cargo test -p latch-connect --test p3 -- --ignored --exact p3_pinned_traces --nocapture > pinned.log 2>&1
node spec/p3/replay-check.mjs pinned.log 100 --cover
QUINT_VERBOSE=1 cargo test -p latch-connect --test p3 -- --ignored --exact p3_random_traces --nocapture > random.log 2>&1
node spec/p3/replay-check.mjs random.log 100
```

CI (`.github/workflows/p3.yml`) runs all of them on every pull request.

- **Scenarios.** `quint test` runs six scripted runs: a shared cap filling
  and a settlement below the estimate freeing the difference; a sibling
  scope admitting while the other is full; a charge over its estimate,
  overspending by exactly the difference until the window rolls past it; a
  cut stream's hold kept across rollover until reconciled; a zero estimate
  settled however its response ends; a crash keeping every hold.
- **Random traces.** 100000 traces of up to 30 steps under `SAFETY`.
- **Observations.** Each names a state `SAFETY` talks about, which some
  trace must reach without violating it: a scope over its cap, a sibling
  admitted while the other scope refuses, a charge rolled out of the
  window, a hold kept across that rollover, a reconciled hold, and a hold
  left by a crash.
- **Bounded check.** `quint verify` (Apalache, pinned in
  `scripts/formal-tools.sh`) checks `SAFETY` over every trace of up to
  5 steps from `init`. Each further step costs Apalache about six times
  more (3 steps: 22 s, 4: 93 s, 5: 9 min on a laptop; 6 did not finish in
  2 hours), so past 5 steps coverage is the scenarios and random traces
  only.
- **Mutants.** `mutants.mjs`, on the runner in `spec/tools/mutants.mjs`,
  breaks one rule at a time. All 13 mutants are
  caught: 10 by a scenario and 3 (`one-scope`, `release-dispatched`,
  `reconcile-twice`) by the random `SAFETY` run. The 5-step bounded check
  from `init` alone also catches 8 of them. The other five (`strict-cap`,
  `settle-cut`, `keep-zero`, `long-window`, `short-window`) change rules
  `SAFETY` does not state (where the cap's boundary sits, how a finish is
  classified, how long the window is), so the bounded check is not run on
  them; the scenarios pin each rule.
- **Replay (Quint Connect).** The driver generates traces of up to 30 steps
  with `quint run --mbt` and replays each against a fresh ledger, comparing
  `s.latch` after every step: 100 from a pinned seed, then 100 random ones.
  The pinned traces must reach every path the replay is for (a refusal, a
  charge over its estimate, a hold kept for a person, a rollover, a release,
  a reconciliation after a crash), so that requirement does not depend on
  the draw; the random traces' coverage is reported. A failure prints the
  seed; `QUINT_SEED=<seed>` replays it. No mismatch has been found, so there
  are no regression traces.

### The driver

[`spec/connect/tests/p3.rs`](../connect/tests/p3.rs) starts, for each
trace, a `BudgetManager` on a fresh SQLite file with a `FixedClock` on an
hour boundary. Scope `w` is the worktree, `c1` and `c2` are sibling agents;
one unit is one dollar.

| Action | Driver call |
|---|---|
| `reserve(o, e)` | `BudgetManager::reserve` with the operation's scopes and caps; `Exceeded` is a refusal |
| `release(o)` | drop the undispatched reservation |
| `dispatch(o)` | keep the reservation alive |
| `finish(o, a, …)` | `BudgetReservation::settles`, the rule the proxy applies, says whether to `settle(a)` or keep |
| `crash` | keep every reservation alive, undispatched ones included |
| `reconcile(o, a)` | `settle(a)` on the kept reservation |
| `tick` | the clock moves 12 hours |

| Field of `s.latch` | Observed as |
|---|---|
| `settled`, `held` | `Store::budget_totals` for each scope, read from a second connection |
| `refused` | `reserve` returned `Exceeded` |

## Known gaps

- **The proxy's own calls are not replayed.** The driver asks latch's
  settle-or-keep rule and then settles or keeps the hold itself.
  `BudgetReservation::finish`, which does both for the proxy, and `send`,
  which marks dispatch, are crate-private.
- **Crash and reconciliation are emulated.** The driver keeps a crashed
  operation's reservation alive rather than killing a process, and settles
  it with the same ledger call `latch spend --settle` makes, at the
  driver's clock rather than the CLI's. The operation lock that stops a
  person settling a live operation is not replayed.
- **Bounds.** Three operations, three scopes, costs 0 to 3, four ticks of
  12 hours, one crash.

## Not modelled

The rate limiter (`check_rate_limit`), Hub-side budgets, and currency.
Liveness (an unresolved hold is eventually reconciled) is not checked.
