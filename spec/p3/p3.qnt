// -*- mode: Bluespec; -*-
/**
 * P3: budget (docs/SEAM.md, Formal models; PLAN L7).
 *
 * Owner: lane M. Version: 1. Change this model, spec/p3/README.md and the
 * driver that replays it (spec/connect/tests/p3.rs) in the same pull request
 * as any change to the behaviour modelled here.
 *
 * Latch's spend ledger (crates/latch/src/budget.rs, store/ledger.rs):
 *
 *   reserve   admission. In one serialized transaction, for every scope the
 *             operation names, settled spend in the window plus every hold
 *             plus the estimate must fit the scope's cap (`min()` across
 *             scopes); then the estimate is held in each. Otherwise nothing
 *             is held.
 *   release   before dispatch the hold is dropped (an error before the
 *             request left, or the reservation dropped undispatched).
 *   settle    the actual cost replaces the hold, charged to the hour it
 *             settles in. Admission uses estimates; settlement uses actual
 *             cost, which may exceed the estimate.
 *   retain    after dispatch only settlement releases a hold. The proxy
 *             settles when the estimate was zero, or when the response
 *             completed and was metered or an error; otherwise (cut, broken
 *             or unmetered) the hold stays, unresolved, for a person.
 *   crash     the process dies: no reservation's drop runs, so every hold it
 *             had, dispatched or not, stays.
 *   reconcile a person settles an unresolved hold (`latch spend --settle`),
 *             only once no live process holds the operation's lock.
 *   tick      time passes. The window is 24 hourly buckets: a settled charge
 *             stops counting once its bucket is 24 hours old. Holds never age.
 *
 * What is proven, within the bounds below:
 *   - `overspendBound`: in every scope, settled spend in the window plus
 *     holds is at most the cap plus the overspend of the charges still in
 *     the window, where an operation's overspend is how far its actual cost
 *     went over its estimate. So estimates bound charges exactly when every
 *     actual cost is within its estimate (`estimatesBound`); otherwise the
 *     cap is exceeded by at most that sum, and the next admission in the
 *     scope is refused until the window rolls past it.
 *   - `onceCharged`: an operation is charged at most once, and only if it
 *     was admitted.
 *   - `releasedUndispatched`: no dispatched operation's hold is released
 *     without a charge.
 *   - `refusedHoldsNothing`: a refused admission holds nothing.
 *
 * Abstractions:
 *   - Three operations over three scopes: `w` (the worktree) caps all of
 *     them; `c1` caps operations 1 and 2, `c2` operation 3, as siblings.
 *   - Costs are whole units 0..3. One tick is 12 hours, so a charge counts
 *     in the tick it settles in and the next (WINDOW).
 *   - The proxy's settle-or-retain rule is modelled as written in
 *     `BudgetReservation::finish`; the driver replays the ledger, not that
 *     rule (spec/p3/README.md).
 *
 * Checks (spec/p3/README.md): `quint test`, `quint run --invariant SAFETY`,
 * observations, `quint verify`, mutants, and Quint Connect replay.
 * Liveness (an unresolved hold is eventually reconciled) is not checked.
 */
module p3 {
  pure val OPS = Set(1, 2, 3)
  pure val SCOPES = Set("w", "c1", "c2")
  pure val CAP: str -> int = Map("w" -> 4, "c1" -> 3, "c2" -> 3)
  pure val OP_SCOPES: int -> Set[str] = Map(1 -> Set("w", "c1"), 2 -> Set("w", "c1"), 3 -> Set("w", "c2"))
  pure val COSTS = 0.to(3)
  pure val WINDOW = 2
  pure val MAX_TICKS = 4
  pure val MAX_CRASHES = 1

  // Stages: idle, refused, held (reserved, not dispatched), dispatched,
  // unresolved (kept for a person), released, settled, reconciled.
  pure val HOLDING = Set("held", "dispatched", "unresolved")
  pure val CHARGED = Set("settled", "reconciled")

  type Op = { stage: str, est: int, actual: int, at: int }

  // What the driver observes of latch: per scope, settled spend in the
  // window and held amounts; per operation, whether admission refused it.
  type Latch = { settled: str -> int, held: str -> int, refused: int -> bool }

  type State = {
    latch: Latch,
    ops: int -> Op,
    now: int,
    crashes: int,
    // Ghosts: operations ever dispatched, and how often each was charged.
    dispatched: Set[int],
    charges: int -> int,
  }

  var s: State

  pure def sumOver(xs: Set[int], f: int => int): int = xs.fold(0, (acc, x) => acc + f(x))

  pure def inWindow(op: Op, now: int): bool = now - op.at < WINDOW

  pure def heldIn(ops: int -> Op, sc: str): int =
    sumOver(OPS.filter(o => HOLDING.contains(ops.get(o).stage) and OP_SCOPES.get(o).contains(sc)),
      o => ops.get(o).est)

  pure def settledIn(ops: int -> Op, now: int, sc: str): int =
    sumOver(OPS.filter(o => CHARGED.contains(ops.get(o).stage) and OP_SCOPES.get(o).contains(sc)
        and inWindow(ops.get(o), now)),
      o => ops.get(o).actual)

  pure def overIn(ops: int -> Op, now: int, sc: str): int =
    sumOver(OPS.filter(o => CHARGED.contains(ops.get(o).stage) and OP_SCOPES.get(o).contains(sc)
        and inWindow(ops.get(o), now)),
      o => if (ops.get(o).actual > ops.get(o).est) ops.get(o).actual - ops.get(o).est else 0)

  pure def observe(ops: int -> Op, now: int): Latch = {
    settled: SCOPES.mapBy(sc => settledIn(ops, now, sc)),
    held: SCOPES.mapBy(sc => heldIn(ops, sc)),
    refused: OPS.mapBy(o => ops.get(o).stage == "refused"),
  }

  // The next state with `ops` and `now`, and what latch shows for them.
  pure def moved(st: State, ops: int -> Op, now: int): State =
    { ...st, ops: ops, now: now, latch: observe(ops, now) }

  pure def setStage(ops: int -> Op, o: int, stage: str): int -> Op =
    ops.set(o, { ...ops.get(o), stage: stage })

  pure val NEW_OP: Op = { stage: "idle", est: 0, actual: 0, at: 0 }
  pure val INIT_OPS: int -> Op = OPS.mapBy(_ => NEW_OP)
  pure val INIT: State = {
    latch: observe(INIT_OPS, 0),
    ops: INIT_OPS,
    now: 0,
    crashes: 0,
    dispatched: Set(),
    charges: OPS.mapBy(_ => 0),
  }

  def committed(sc: str): int = s.latch.settled.get(sc) + s.latch.held.get(sc)
  def fits(o: int, est: int): bool = OP_SCOPES.get(o).forall(sc => committed(sc) + est <= CAP.get(sc))

  action init = s' = INIT

  // Admission: all of the operation's scopes, atomically.
  action reserveR(o: int, est: int): bool = all {
    s.ops.get(o).stage == "idle",
    val op = { ...s.ops.get(o), est: est }
    val stage = if (fits(o, est)) "held" else "refused"
    s' = moved(s, s.ops.set(o, { ...op, stage: stage }), s.now),
  }
  action reserve = { nondet o = OPS.oneOf() nondet e = COSTS.oneOf() reserveR(o, e) }

  // Before dispatch: the hold is dropped.
  action releaseR(o: int): bool = all {
    s.ops.get(o).stage == "held",
    s' = moved(s, setStage(s.ops, o, "released"), s.now),
  }
  action release = { nondet o = OPS.oneOf() releaseR(o) }

  action dispatchR(o: int): bool = all {
    s.ops.get(o).stage == "held",
    s' = { ...moved(s, setStage(s.ops, o, "dispatched"), s.now), dispatched: s.dispatched.union(Set(o)) },
  }
  action dispatch = { nondet o = OPS.oneOf() dispatchR(o) }

  pure def charge(st: State, o: int, actual: int, stage: str): State = {
    val ops = st.ops.set(o, { ...st.ops.get(o), stage: stage, actual: actual, at: st.now })
    { ...moved(st, ops, st.now), charges: st.charges.set(o, st.charges.get(o) + 1) }
  }

  // The response ends. `BudgetReservation::finish` settles when the estimate
  // was zero, or the response completed and was metered or an error, and
  // otherwise keeps the hold for a person.
  action finishR(o: int, actual: int, complete: bool, metered: bool, error: bool): bool = all {
    s.ops.get(o).stage == "dispatched",
    if (s.ops.get(o).est == 0 or (complete and (metered or error)))
      s' = charge(s, o, actual, "settled")
    else
      s' = moved(s, setStage(s.ops, o, "unresolved"), s.now),
  }
  action finish = {
    nondet o = OPS.oneOf()
    nondet a = COSTS.oneOf()
    nondet complete = Bool.oneOf()
    nondet metered = Bool.oneOf()
    nondet error = Bool.oneOf()
    finishR(o, a, complete, metered, error)
  }

  // The process dies: nothing is released, every hold stays for a person.
  action crash = all {
    s.crashes < MAX_CRASHES,
    val ops = OPS.mapBy(o =>
      if (Set("held", "dispatched").contains(s.ops.get(o).stage)) { ...s.ops.get(o), stage: "unresolved" }
      else s.ops.get(o))
    s' = { ...moved(s, ops, s.now), crashes: s.crashes + 1 },
  }

  // A person settles a hold no live process has.
  action reconcileR(o: int, actual: int): bool = all {
    s.ops.get(o).stage == "unresolved",
    s' = charge(s, o, actual, "reconciled"),
  }
  action reconcile = { nondet o = OPS.oneOf() nondet a = COSTS.oneOf() reconcileR(o, a) }

  action tick = all {
    s.now < MAX_TICKS,
    s' = moved(s, s.ops, s.now + 1),
  }

  action step = any { reserve, release, dispatch, finish, crash, reconcile, tick }

  // Safety.

  val overspendBound = SCOPES.forall(sc => committed(sc) <= CAP.get(sc) + overIn(s.ops, s.now, sc))

  val estimatesBound =
    OPS.forall(o => not(CHARGED.contains(s.ops.get(o).stage)) or s.ops.get(o).actual <= s.ops.get(o).est)
      implies SCOPES.forall(sc => committed(sc) <= CAP.get(sc))

  val onceCharged = OPS.forall(o =>
    s.charges.get(o) <= 1 and (s.charges.get(o) == 1 implies s.ops.get(o).stage != "refused"))

  val releasedUndispatched = OPS.forall(o => s.ops.get(o).stage == "released" implies not(s.dispatched.contains(o)))

  val refusedHoldsNothing = OPS.forall(o => s.ops.get(o).stage == "refused" implies s.charges.get(o) == 0)

  val SAFETY = and {
    overspendBound,
    estimatesBound,
    onceCharged,
    releasedUndispatched,
    refusedHoldsNothing,
  }

  // Observations: states SAFETY constrains, each of which CI requires some
  // trace to reach.
  val overspent = SCOPES.exists(sc => committed(sc) > CAP.get(sc))
  val siblingRefused = s.ops.get(3).stage == "held" and s.ops.get(1).stage == "refused"
  val rolledOver = OPS.exists(o => CHARGED.contains(s.ops.get(o).stage) and not(inWindow(s.ops.get(o), s.now)) and s.ops.get(o).actual > 0)
  val unresolvedAcrossRollover = rolledOver and OPS.exists(o => s.ops.get(o).stage == "unresolved" and s.ops.get(o).est > 0)
  val reconciled = OPS.exists(o => s.ops.get(o).stage == "reconciled")
  val crashedHold = s.crashes > 0 and OPS.exists(o => s.ops.get(o).stage == "unresolved")

  // Scenarios.

  // A cap is shared: two holds fill c1, a third operation in c1 is refused,
  // and settling below the estimate frees the difference.
  run capTest =
    init
      .then(reserveR(1, 2)).then(reserveR(2, 1))
      .expect(s.latch.held.get("c1") == 3 and s.latch.held.get("w") == 3)
      .then(dispatchR(1)).then(finishR(1, 1, true, true, false))
      .expect(s.latch.settled.get("c1") == 1 and s.latch.held.get("c1") == 1 and SAFETY)
      .then(reserveR(3, 3)).expect(s.latch.refused.get(3) and SAFETY)

  // The sibling scope: operation 3 fits w and c2 while c1 is full.
  run siblingTest =
    init
      .then(reserveR(1, 3)).then(reserveR(3, 1))
      .expect(s.ops.get(3).stage == "held" and s.latch.held.get("w") == 4)
      .then(reserveR(2, 0)).expect(s.ops.get(2).stage == "held" and SAFETY)

  // A charge over its estimate overspends by exactly the difference, and
  // the scope refuses until the window rolls past it.
  run overspendTest =
    init
      .then(reserveR(1, 1)).then(dispatchR(1)).then(finishR(1, 3, true, true, false))
      .expect(all { s.latch.settled.get("w") == 3, overspendBound, not(overspent) })
      .then(reserveR(3, 2)).expect(all { s.latch.refused.get(3), SAFETY })
      .then(tick).expect(s.latch.settled.get("w") == 3)
      .then(tick).expect(s.latch.settled.get("w") == 0)

  // A cut stream with a priced estimate keeps its hold across rollover and
  // a crash, until a person reconciles it.
  run unresolvedTest =
    init
      .then(reserveR(1, 2)).then(dispatchR(1)).then(finishR(1, 3, false, true, false))
      .expect(s.ops.get(1).stage == "unresolved")
      .then(tick).then(tick).then(tick)
      .expect(s.latch.held.get("w") == 2 and SAFETY)
      .then(reconcileR(1, 1)).expect(all { s.latch.held.get("w") == 0, s.latch.settled.get("w") == 1, reconciled, SAFETY })

  // A zero estimate is settled however the response ends; a priced one
  // that ends unmetered is kept for a person.
  run zeroEstimateTest =
    init
      .then(reserveR(1, 0)).then(dispatchR(1)).then(finishR(1, 2, false, false, false))
      .expect(all { s.ops.get(1).stage == "settled", s.latch.settled.get("w") == 2, SAFETY })
      .then(reserveR(2, 1)).then(dispatchR(2)).then(finishR(2, 1, true, false, false))
      .expect(all { s.ops.get(2).stage == "unresolved", s.latch.held.get("c1") == 1, SAFETY })

  // A crash keeps holds, dispatched or not; nothing is released.
  run crashTest =
    init
      .then(reserveR(1, 1)).then(reserveR(3, 2)).then(dispatchR(3))
      .then(crash)
      .expect(all { s.latch.held.get("w") == 3, crashedHold, SAFETY })
      .then(releaseR(1).fail())
}
