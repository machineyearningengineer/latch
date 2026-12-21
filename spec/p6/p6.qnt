// -*- mode: Bluespec; -*-
/**
 * P6: the action lifecycle (docs/SEAM.md, Action lifecycle), composed with the
 * parts of P1 (revoke), P3 (budget) and P4 (handoff) that it depends on.
 *
 * Owner: lane S2. Version: 1. Change this model, spec/p6/README.md and the
 * driver that replays it in the same pull request as any change to the
 * behaviour modelled here (SEAM.md, Formal models).
 *
 * Two processes and the provider channel between them:
 *   relay   the relay host: its operation log (`stage`), the epoch and who
 *           holds control (P4), the revocation log it has applied (C5) and the
 *           newest heartbeat it accepted.
 *   latch   the provider: its revocation log, its ledger of holds (P3) and the
 *           receipts it has recorded.
 *   channel two lossy, reordering sets of frames, cleared when the connection
 *           drops. Frames carry only the fields the rules below read; their
 *           wire shapes are seam/v1's HostToProvider and ProviderToHost.
 *
 * Abstractions:
 *   - Operation ids are 1 and 2, epochs and sequence numbers are counters.
 *   - One agent lease. A revoke targets it ("lease") or something else
 *     ("other"), which only advances the log.
 *   - Every class with spend costs one unit against a cap of CAP units; the
 *     window never rolls over (P3 owns rollover).
 *   - Time is one counter for both sides, which `tick` advances. A heartbeat
 *     carries its issue time (`issued_at_ms`); the relay host is fresh while
 *     now - lastHb <= TIMEOUT, which stands for C5's 15 seconds of silence.
 *     The relay host counts silence from the newest accepted heartbeat's
 *     issue time, never from its arrival: a heartbeat delayed in transit
 *     would otherwise stretch the window by the delay. One clock stands for
 *     both sides, as on one machine; between machines the window grows by
 *     how far the provider's clock runs ahead (SEAM.md C5).
 *   - `decided` is not a stored stage: the relay host moves straight from
 *     `described` to `ready`, `awaiting` or `refused` when a decision arrives.
 *   - Latch's ledger and both logs are durable. A restart loses the
 *     connection, the frames in flight and, for the relay host, its memory of
 *     which commands it has handed to the driver (`issued`).
 *   - Not modelled: approval and decision expiry, tickets, revalidating the
 *     page and adapter evidence in `ready`, approval consumption, receipt
 *     sequence numbers, and P4's fresh inspection after a handback. An
 *     approval that expires is a person's "no" here.
 *   - MAX_EPOCH bounds takeover, handback and restart; a cut can add one more
 *     epoch. Revokes are bounded by MAX_REV, not by the fault budget.
 *
 * Ghost variables (never compared with an implementation): `sent` counts the
 * commands the browser actually received; `dispatchAt`, `dispatchEpoch`,
 * `dispatchSynced`, `dispatchUp` and `dispatchRevoked` record when and how
 * an operation entered `dispatching`; `ackSeen` records the relay host
 * accepting a reserving ack, `ackRevoked` latch sending one after the lease
 * was revoked, `evidenced` adapter evidence, `afterHeld` a dispatch or
 * command while latch held the operation's hold for a person, `pending` a
 * query answer naming an unfinished operation, and `pagedCut` a cut applied
 * from a sync page.
 *
 * Decisions this model makes where the prose was silent (SEAM.md records them):
 *   - Moving to `dispatching` needs the same freshness as admission: control,
 *     the operation's epoch, a connected provider channel, a synced
 *     revocation log and a heartbeat within TIMEOUT. Otherwise an operation
 *     decided before a partition could be dispatched after a revoke that the
 *     relay host has not heard about.
 *   - Latch refuses a dispatch intent for an operation it already has a
 *     receipt for, so a late intent never reserves for a finished operation.
 *   - The receipt_query answer names each asked operation once: a receipt if
 *     the operation is finished, pending if the relay host has it in its log
 *     unfinished, and missing only if it has no record of it. Latch keeps a
 *     pending hold dispatched and asks again later; it moves a dispatched
 *     hold to `held` only on missing, because only then can the relay host
 *     never dispatch it. (The relay host's log is durable here, so missing
 *     does not happen in this model.)
 *   - An approval waits on the channel until its gate decision has arrived.
 *   - A revoke of the lease closes every gate open for it: a person's answer
 *     afterwards sends nothing, not even a no.
 *   - The driver takes one command at a time, and control goes back to the
 *     agent only when it is idle (P4).
 *   - After a restart, an operation in `reserved` becomes `unknown` (latch may
 *     hold it as dispatched); earlier stages become `refused`.
 *   - A `refused` receipt releases a hold latch acked, because the relay host
 *     refuses only operations that never reached `dispatching`. `done` and
 *     `unknown` receipts leave it `held` until adapter evidence or a person
 *     settles it. A person reconciles only a `held` hold, so only an
 *     operation the relay host has finished, which it never dispatches again.
 *   - A dispatch ack counts only for an operation still `ready` in the epoch
 *     the intent named.
 *   - The relay host keeps two positions in the revocation log: `known`, the
 *     last entry applied, and `head`, the highest any provider message named
 *     (C5). It is synced only when they are equal, asks for entries after
 *     `known` while it is behind, and ignores a page or heartbeat below
 *     `head`. A page's entries at or below `known` answered an older request
 *     and are skipped, but its latest_seq still raises `head`. Latch answers
 *     with pages of one entry, the smallest page C5 allows, so syncing takes
 *     one round per missed entry.
 *
 * Checks (spec/p6/README.md): `quint test` runs every scenario below,
 * `quint run --invariant SAFETY` checks random traces, each observation
 * after SAFETY must be reached by a trace that also satisfies SAFETY, and
 * `quint verify` checks every trace of up to 3 steps from each bounded
 * window. Bounded checks prove nothing past their bounds.
 * Liveness (a receipt is eventually acked, a partition eventually heals) is
 * not checked.
 */
module p6 {
  // Bounds.
  pure val OPS = Set(1, 2)
  pure val CAP = 1
  pure val MAX_REV = 2
  pure val MAX_EPOCH = 5
  pure val MAX_TIME = 6
  pure val TIMEOUT = 2
  // Faults per trace: drops, disconnects, takeovers and restarts (MAX_REV
  // bounds revokes). Random simulation reaches the interesting states only if
  // most steps make progress; the scenarios below cover longer fault
  // sequences.
  pure val MAX_FAULTS = 2
  pure val NONE = -1
  pure val LONG_AGO = -100

  // Stages before `dispatching`: a revoke, takeover or epoch change refuses them.
  pure val PRE = Set("admitted", "described", "awaiting", "ready", "reserved")
  pure val FINAL = Set("done", "unknown", "refused")
  // Holds that count against the cap.
  pure val COUNTED = Set("dispatched", "held", "settled", "reconciled")
  // Holds waiting for, or closed by, a person.
  pure val HELD = Set("held", "reconciled")

  // A frame on the provider channel. `n` is an epoch or sequence number, `t`
  // an issue time and `x` a verdict, outcome, class or revoke target.
  type Msg = { kind: str, op: int, n: int, t: int, x: str }

  type Relay = {
    stage: int -> str,
    opEpoch: int -> int,
    spend: int -> bool,
    // Volatile: the command has been handed to the driver in this run.
    issued: int -> bool,
    // Latch acked the receipt, so the relay host stops resending it.
    acked: int -> bool,
    epoch: int,
    agent: bool,
    // The last revocation entry applied, and the highest any provider frame
    // has named. revocation_sync_required while known < head.
    known: int,
    head: int,
    // The agent's lease is revoked here.
    cut: bool,
    lastHb: int,
  }

  type Latch = {
    rev: int,
    // The sequence number of the entry that revoked the lease, or NONE.
    lease: int,
    revokedAt: int,
    // A gate is open and a person may answer it.
    gated: int -> bool,
    // none, dispatched, released, held, settled or reconciled.
    hold: int -> str,
    // The first receipt outcome recorded, or "".
    receipt: int -> str,
  }

  type State = {
    relay: Relay,
    latch: Latch,
    up: bool,
    now: int,
    toRelay: Set[Msg],
    toLatch: Set[Msg],
    sent: int -> int,
    dispatchAt: int -> int,
    dispatchEpoch: int -> int,
    dispatchSynced: int -> bool,
    dispatchUp: int -> bool,
    dispatchRevoked: int -> bool,
    ackSeen: int -> bool,
    ackRevoked: bool,
    evidenced: int -> bool,
    afterHeld: bool,
    pending: bool,
    // Latch sent an approval after the lease was revoked.
    approvalRevoked: bool,
    pagedCut: bool,
    // Environment faults taken so far, and the trace's budget for them.
    faults: int,
    budget: int,
    // Revocation entries the relay host applied from sync pages.
    paged: int,
  }

  // The step taken, for a driver that replays traces.
  type Act = { kind: str, op: int, arg: str, m: Msg }

  pure def msg(kind: str, op: int, n: int, t: int, x: str): Msg =
    { kind: kind, op: op, n: n, t: t, x: x }
  pure val NOMSG = msg("", 0, 0, 0, "")
  pure def max(a: int, b: int): int = if (a > b) a else b
  pure def mk(kind: str, op: int, arg: str, m: Msg): Act =
    { kind: kind, op: op, arg: arg, m: m }

  pure val INIT: State = {
    relay: {
      stage: OPS.mapBy(_ => "none"),
      opEpoch: OPS.mapBy(_ => 0),
      spend: OPS.mapBy(_ => false),
      issued: OPS.mapBy(_ => false),
      acked: OPS.mapBy(_ => false),
      epoch: 1,
      agent: true,
      known: 0,
      head: 0,
      cut: false,
      lastHb: LONG_AGO,
    },
    latch: {
      rev: 0,
      lease: NONE,
      revokedAt: NONE,
      gated: OPS.mapBy(_ => false),
      hold: OPS.mapBy(_ => "none"),
      receipt: OPS.mapBy(_ => ""),
    },
    up: true,
    now: 0,
    toRelay: Set(),
    toLatch: Set(),
    sent: OPS.mapBy(_ => 0),
    dispatchAt: OPS.mapBy(_ => NONE),
    dispatchEpoch: OPS.mapBy(_ => NONE),
    dispatchSynced: OPS.mapBy(_ => false),
    dispatchUp: OPS.mapBy(_ => false),
    dispatchRevoked: OPS.mapBy(_ => false),
    ackSeen: OPS.mapBy(_ => false),
    ackRevoked: false,
    evidenced: OPS.mapBy(_ => false),
    afterHeld: false,
    pending: false,
    approvalRevoked: false,
    pagedCut: false,
    faults: 0,
    budget: MAX_FAULTS,
    paged: 0,
  }

  var s: State
  var act: Act

  // Helpers.

  pure def refusePre(r: Relay): Relay =
    { ...r, stage: r.stage.keys().mapBy(o => if (PRE.contains(r.stage.get(o))) "refused" else r.stage.get(o)) }

  // C5: release the agent's claim, refuse what has not been dispatched and
  // rotate the epoch.
  pure def applyCut(r: Relay): Relay =
    { ...refusePre(r), cut: true, agent: false, epoch: r.epoch + 1 }

  pure def withStage(r: Relay, o: int, st: str): Relay =
    { ...r, stage: r.stage.set(o, st) }

  val revoked = s.latch.lease != NONE
  val fresh = s.now - s.relay.lastHb <= TIMEOUT
  val synced = s.relay.known == s.relay.head and not(s.relay.cut)
  val canFault = s.faults < s.budget
  val canAdmit = s.relay.agent and synced and fresh
  def current(o: int): bool = s.relay.agent and s.relay.opEpoch.get(o) == s.relay.epoch
  // The driver has no command outstanding (P4: one at a time).
  val idle = OPS.forall(o => s.relay.stage.get(o) != "dispatching")
  val counted = OPS.filter(o => COUNTED.contains(s.latch.hold.get(o))).size()

  action init = all {
    s' = INIT,
    act' = mk("init", 0, "", NOMSG),
  }

  // Scenarios script their faults, so they get a larger budget.
  action begin = all {
    s' = { ...INIT, budget: 8 },
    act' = mk("init", 0, "", NOMSG),
  }

  // Relay host: the operation log.

  action admit(o: int, spend: bool): bool = all {
    s.up,
    canAdmit,
    s.relay.stage.get(o) == "none",
    s' = { ...s, relay: { ...withStage(s.relay, o, "admitted"),
      opEpoch: s.relay.opEpoch.set(o, s.relay.epoch),
      spend: s.relay.spend.set(o, spend) } },
    act' = mk("admit", o, if (spend) "spend" else "plain", NOMSG),
  }

  action describe(o: int): bool = all {
    s.up,
    s.relay.stage.get(o) == "admitted",
    s' = { ...s,
      relay: withStage(s.relay, o, "described"),
      toLatch: s.toLatch.union(Set(msg("describe", o, 0, 0, if (s.relay.spend.get(o)) "spend" else "plain"))) },
    act' = mk("describe", o, "", NOMSG),
  }

  action relayDecision(m: Msg): bool =
    val o = m.op
    val nx =
      if (s.relay.stage.get(o) != "described") s.relay.stage.get(o)
      else if (not(synced) or not(current(o))) "refused"
      else if (m.x == "allow") "ready"
      else if (m.x == "gate") "awaiting"
      else "refused"
    all {
      s.toRelay.contains(m),
      m.kind == "decision",
      s' = { ...s, relay: withStage(s.relay, o, nx), toRelay: s.toRelay.exclude(Set(m)) },
      act' = mk("relayDecision", m.op, m.x, m),
    }

  // An approval that overtakes its gate decision waits on the channel.
  action relayApproval(m: Msg): bool =
    val o = m.op
    val nx =
      if (s.relay.stage.get(o) != "awaiting") s.relay.stage.get(o)
      else if (m.x == "yes" and synced and current(o)) "ready"
      else "refused"
    all {
      s.toRelay.contains(m),
      m.kind == "approval",
      s.relay.stage.get(o) != "described",
      s' = { ...s, relay: withStage(s.relay, o, nx), toRelay: s.toRelay.exclude(Set(m)) },
      act' = mk("relayApproval", m.op, m.x, m),
    }

  action sendIntent(o: int): bool = all {
    s.up,
    s.relay.stage.get(o) == "ready",
    s.relay.spend.get(o),
    current(o),
    s' = { ...s, toLatch: s.toLatch.union(Set(msg("intent", o, s.relay.opEpoch.get(o), 0, ""))) },
    act' = mk("sendIntent", o, "", NOMSG),
  }

  action relayAck(m: Msg): bool =
    val o = m.op
    val counts = s.relay.stage.get(o) == "ready" and m.n == s.relay.opEpoch.get(o) and current(o)
    val nx =
      if (not(counts)) s.relay.stage.get(o)
      else if (m.x == "reserved") "reserved"
      else "refused"
    all {
      s.toRelay.contains(m),
      m.kind == "ack",
      s' = { ...s, relay: withStage(s.relay, o, nx), toRelay: s.toRelay.exclude(Set(m)),
        ackSeen: if (nx == "reserved") s.ackSeen.set(o, true) else s.ackSeen },
      act' = mk("relayAck", m.op, m.x, m),
    }

  // Written to the log before the command goes to the driver; the approval is
  // consumed here.
  action dispatch(o: int): bool =
    val st = s.relay.stage.get(o)
    val sp = s.relay.spend.get(o)
    all {
      or { st == "ready" and not(sp), st == "reserved" and sp },
      current(o),
      idle,
      s.up,
      synced,
      fresh,
      s' = { ...s,
        relay: withStage(s.relay, o, "dispatching"),
        dispatchAt: s.dispatchAt.set(o, s.now),
        dispatchEpoch: s.dispatchEpoch.set(o, s.relay.epoch),
        dispatchSynced: s.dispatchSynced.set(o, synced),
        dispatchUp: s.dispatchUp.set(o, s.up),
        dispatchRevoked: s.dispatchRevoked.set(o, revoked),
        afterHeld: s.afterHeld or HELD.contains(s.latch.hold.get(o)) },
      act' = mk("dispatch", o, "", NOMSG),
    }

  // The driver sends the command to the browser.
  action sendCommand(o: int): bool = all {
    s.relay.stage.get(o) == "dispatching",
    not(s.relay.issued.get(o)),
    s' = { ...s,
      relay: { ...s.relay, issued: s.relay.issued.set(o, true) },
      sent: s.sent.setBy(o, n => n + 1),
      afterHeld: s.afterHeld or HELD.contains(s.latch.hold.get(o)) },
    act' = mk("sendCommand", o, "", NOMSG),
  }

  // Driver completion, or no reply in time.
  action driverReply(o: int, outcome: str): bool = all {
    s.relay.stage.get(o) == "dispatching",
    s.relay.issued.get(o),
    Set("done", "unknown").contains(outcome),
    s' = { ...s, relay: withStage(s.relay, o, outcome) },
    act' = mk("driverReply", o, outcome, NOMSG),
  }

  action sendReceipt(o: int): bool = all {
    s.up,
    FINAL.contains(s.relay.stage.get(o)),
    not(s.relay.acked.get(o)),
    s' = { ...s, toLatch: s.toLatch.union(Set(msg("receipt", o, 0, 0, s.relay.stage.get(o)))) },
    act' = mk("sendReceipt", o, "", NOMSG),
  }

  action relayReceiptAck(m: Msg): bool = all {
    s.toRelay.contains(m),
    m.kind == "receipt_ack",
    s' = { ...s,
      relay: { ...s.relay, acked: s.relay.acked.set(m.op, true) },
      toRelay: s.toRelay.exclude(Set(m)) },
    act' = mk("relayReceiptAck", m.op, "", m),
  }

  // receipt_query: the relay host answers from its log, naming the operation
  // once: its receipt if it has finished, pending if it is unfinished, and
  // missing only if the log has no record of it.
  action relayQuery(m: Msg): bool =
    val st = s.relay.stage.get(m.op)
    val answer =
      if (FINAL.contains(st)) msg("receipt", m.op, 0, 0, st)
      else if (st == "none") msg("missing", m.op, 0, 0, "")
      else msg("pending", m.op, 0, 0, "")
    all {
      s.toRelay.contains(m),
      m.kind == "receipt_query",
      s' = { ...s,
        toRelay: s.toRelay.exclude(Set(m)),
        toLatch: s.toLatch.union(Set(answer)) },
      act' = mk("relayQuery", m.op, "", m),
    }

  // Relay host: the revocation log (C5).

  action relayRevoke(m: Msg): bool =
    val r = s.relay
    val applied = { ...r, known: m.n, head: max(r.head, m.n) }
    val r2 =
      if (m.n == r.known + 1) (if (m.x == "lease") applyCut(applied) else applied)
      else if (m.n > r.known + 1) { ...r, head: max(r.head, m.n) }
      else r
    all {
      s.toRelay.contains(m),
      m.kind == "revoke",
      s' = { ...s, relay: r2, toRelay: s.toRelay.exclude(Set(m)) },
      act' = mk("relayRevoke", 0, m.x, m),
    }

  action relayHeartbeat(m: Msg): bool =
    val r = s.relay
    val r2 =
      if (m.n < r.head) r
      else if (m.n > r.known) { ...r, head: m.n }
      else { ...r, lastHb: max(r.lastHb, m.t) }
    all {
      s.toRelay.contains(m),
      m.kind == "heartbeat",
      s' = { ...s, relay: r2, toRelay: s.toRelay.exclude(Set(m)) },
      act' = mk("relayHeartbeat", 0, "", m),
    }

  action requestSync: bool = all {
    s.up,
    s.relay.known < s.relay.head,
    s' = { ...s, toLatch: s.toLatch.union(Set(msg("revocation_sync", 0, s.relay.known, 0, ""))) },
    act' = mk("requestSync", 0, "", NOMSG),
  }

  // One page of a sync answer: `n` is the entry (or the position asked from,
  // for an empty page), `t` the log's latest sequence number and `x` the
  // entry's target, or "none". An entry at or below `known` answered an
  // older request and is skipped; latest_seq still raises `head`. A page
  // that leaves known < head is partial, and requestSync asks again from the
  // new position.
  action relayRevocations(m: Msg): bool =
    val r = s.relay
    val stale = m.t < r.head or m.t < r.known
    val fits = m.x != "none" and m.n == r.known + 1
    val raised = { ...r, head: max(r.head, m.t) }
    val applied = { ...raised, known: m.n }
    val r2 =
      if (stale) r
      else if (not(fits)) raised
      else if (m.x == "lease") applyCut(applied)
      else applied
    all {
      s.toRelay.contains(m),
      m.kind == "revocations",
      s' = { ...s, relay: r2, toRelay: s.toRelay.exclude(Set(m)),
        paged: if (not(stale) and fits) s.paged + 1 else s.paged,
        pagedCut: s.pagedCut or (not(stale) and fits and m.x == "lease") },
      act' = mk("relayRevocations", 0, m.x, m),
    }

  // Latch: decisions, approvals and the ledger.

  action latchDecide(m: Msg, verdict: str): bool =
    val v =
      if (revoked) "deny"
      else if (m.x == "spend" and counted >= CAP) "deny"
      else verdict
    all {
      s.toLatch.contains(m),
      m.kind == "describe",
      Set("allow", "gate", "deny").contains(verdict),
      s' = { ...s,
        latch: { ...s.latch, gated: s.latch.gated.set(m.op, v == "gate") },
        toLatch: s.toLatch.exclude(Set(m)),
        toRelay: s.toRelay.union(Set(msg("decision", m.op, 0, 0, v))) },
      act' = mk("latchDecide", m.op, verdict, m),
    }

  // A person answers a gate, or it expires (no).
  action latchAnswer(o: int, yes: bool): bool =
    val v = if (yes and not(revoked)) "yes" else "no"
    all {
      s.up,
      s.latch.gated.get(o),
      s' = { ...s,
        latch: { ...s.latch, gated: s.latch.gated.set(o, false) },
        approvalRevoked: s.approvalRevoked or revoked,
        toRelay: s.toRelay.union(Set(msg("approval", o, 0, 0, v))) },
      act' = mk("latchAnswer", o, if (yes) "yes" else "no", NOMSG),
    }

  // A repeated intent for a hold already dispatched is acked again; an intent
  // for an operation with a receipt, or after the revoke, is refused.
  action latchIntent(m: Msg): bool =
    val o = m.op
    val h = s.latch.hold.get(o)
    val open = not(revoked) and s.latch.receipt.get(o) == ""
    val grant = open and h == "none" and counted < CAP
    val outcome = if (grant or (open and h == "dispatched")) "reserved" else "refused"
    all {
      s.toLatch.contains(m),
      m.kind == "intent",
      s' = { ...s,
        latch: { ...s.latch, hold: if (grant) s.latch.hold.set(o, "dispatched") else s.latch.hold },
        ackRevoked: s.ackRevoked or (outcome == "reserved" and revoked),
        toLatch: s.toLatch.exclude(Set(m)),
        toRelay: s.toRelay.union(Set(msg("ack", o, m.n, 0, outcome))) },
      act' = mk("latchIntent", o, outcome, m),
    }

  // Latch de-duplicates by operation and accepts late or out-of-order receipts.
  action latchReceipt(m: Msg): bool =
    val o = m.op
    val first = s.latch.receipt.get(o) == ""
    val h = s.latch.hold.get(o)
    val h2 =
      if (not(first) or not(Set("dispatched", "held").contains(h))) h
      else if (m.x == "refused") "released"
      else "held"
    all {
      s.toLatch.contains(m),
      m.kind == "receipt",
      s' = { ...s,
        latch: { ...s.latch,
          receipt: if (first) s.latch.receipt.set(o, m.x) else s.latch.receipt,
          hold: s.latch.hold.set(o, h2) },
        toLatch: s.toLatch.exclude(Set(m)),
        toRelay: s.toRelay.union(Set(msg("receipt_ack", o, 0, 0, ""))) },
      act' = mk("latchReceipt", o, m.x, m),
    }

  // The relay host has no record of a hold latch asked about, so it can never
  // dispatch it: the hold stays `held` until a person reconciles it.
  action latchMissing(m: Msg): bool =
    val o = m.op
    val resolve = s.latch.hold.get(o) == "dispatched" and s.latch.receipt.get(o) == ""
    all {
      s.toLatch.contains(m),
      m.kind == "missing",
      s' = { ...s,
        latch: { ...s.latch, hold: if (resolve) s.latch.hold.set(o, "held") else s.latch.hold },
        toLatch: s.toLatch.exclude(Set(m)) },
      act' = mk("latchMissing", o, "", m),
    }

  // The relay host has the operation unfinished: latch keeps the hold
  // dispatched, takes a resent intent for it and asks again later.
  action latchPending(m: Msg): bool = all {
    s.toLatch.contains(m),
    m.kind == "pending",
    s' = { ...s, pending: true, toLatch: s.toLatch.exclude(Set(m)) },
    act' = mk("latchPending", m.op, "", m),
  }

  // After either side restarts (or at any time), latch asks about a dispatched
  // hold it has no receipt for.
  action latchQuery(o: int): bool = all {
    s.up,
    s.latch.hold.get(o) == "dispatched",
    s.latch.receipt.get(o) == "",
    s' = { ...s, toRelay: s.toRelay.union(Set(msg("receipt_query", o, 0, 0, ""))) },
    act' = mk("latchQuery", o, "", NOMSG),
  }

  // Adapter evidence read after the fact. It exists only if the browser
  // actually received the command.
  action evidence(o: int): bool = all {
    Set("dispatched", "held").contains(s.latch.hold.get(o)),
    s.sent.get(o) > 0,
    s' = { ...s, latch: { ...s.latch, hold: s.latch.hold.set(o, "settled") },
      evidenced: s.evidenced.set(o, true) },
    act' = mk("evidence", o, "", NOMSG),
  }

  action reconcile(o: int): bool = all {
    s.latch.hold.get(o) == "held",
    s' = { ...s, latch: { ...s.latch, hold: s.latch.hold.set(o, "reconciled") } },
    act' = mk("reconcile", o, "", NOMSG),
  }

  // Latch: the revocation log and heartbeats (C5).

  action revoke(lease: bool): bool =
    val seq = s.latch.rev + 1
    val target = if (lease) "lease" else "other"
    all {
      s.latch.rev < MAX_REV,
      not(lease and revoked),
      s' = { ...s,
        latch: { ...s.latch,
          rev: seq,
          lease: if (lease) seq else s.latch.lease,
          revokedAt: if (lease) s.now else s.latch.revokedAt,
          // The lease covers every open gate: none can be answered now.
          gated: if (lease) OPS.mapBy(_ => false) else s.latch.gated },
        toRelay: if (s.up) s.toRelay.union(Set(msg("revoke", 0, seq, 0, target))) else s.toRelay },
      act' = mk("revoke", 0, target, NOMSG),
    }

  action heartbeat: bool = all {
    s.up,
    s' = { ...s, toRelay: s.toRelay.union(Set(msg("heartbeat", 0, s.latch.rev, s.now, ""))) },
    act' = mk("heartbeat", 0, "", NOMSG),
  }

  // The answer is one page, here of a single entry: the first after the one
  // the relay host named, or none if it is at the latest.
  action latchSync(m: Msg): bool =
    val first = m.n + 1
    val target =
      if (s.latch.rev < first) "none"
      else if (s.latch.lease == first) "lease"
      else "other"
    val entry = if (target == "none") m.n else first
    all {
      s.toLatch.contains(m),
      m.kind == "revocation_sync",
      s' = { ...s,
        toLatch: s.toLatch.exclude(Set(m)),
        toRelay: s.toRelay.union(Set(msg("revocations", 0, entry, s.latch.rev, target))) },
      act' = mk("latchSync", 0, target, m),
    }

  // Environment: time, the connection, people and crashes.

  action tick: bool = all {
    s.now < MAX_TIME,
    s' = { ...s, now: s.now + 1 },
    act' = mk("tick", 0, "", NOMSG),
  }

  action disconnect: bool = all {
    s.up,
    canFault,
    s' = { ...s, up: false, toRelay: Set(), toLatch: Set(), faults: s.faults + 1 },
    act' = mk("disconnect", 0, "", NOMSG),
  }

  // The handshake's welcome carries latch's latest revocation sequence number.
  action connect: bool = all {
    not(s.up),
    s' = { ...s, up: true, relay: { ...s.relay, head: max(s.relay.head, s.latch.rev) } },
    act' = mk("connect", 0, "", NOMSG),
  }

  action dropToRelay(m: Msg): bool = all {
    s.toRelay.contains(m),
    canFault,
    s' = { ...s, toRelay: s.toRelay.exclude(Set(m)), faults: s.faults + 1 },
    act' = mk("dropToRelay", m.op, "", m),
  }

  action dropToLatch(m: Msg): bool = all {
    s.toLatch.contains(m),
    canFault,
    s' = { ...s, toLatch: s.toLatch.exclude(Set(m)), faults: s.faults + 1 },
    act' = mk("dropToLatch", m.op, "", m),
  }

  // P4: a person takes control; the epoch changes at once.
  action takeover: bool = all {
    s.relay.agent,
    s.relay.epoch < MAX_EPOCH,
    canFault,
    s' = { ...s, relay: { ...refusePre(s.relay), agent: false, epoch: s.relay.epoch + 1 },
      faults: s.faults + 1 },
    act' = mk("takeover", 0, "", NOMSG),
  }

  // P4: control goes back to the agent only when the driver is idle.
  action handback: bool = all {
    not(s.relay.agent),
    not(s.relay.cut),
    idle,
    s.relay.epoch < MAX_EPOCH,
    s' = { ...s, relay: { ...s.relay, agent: true, epoch: s.relay.epoch + 1 } },
    act' = mk("handback", 0, "", NOMSG),
  }

  // The relay host crashes and starts again on the same log. An operation in
  // `dispatching` with no outcome becomes `unknown`; so does `reserved`,
  // because latch may hold it as dispatched. The agent stays out until a
  // person hands control back (P4).
  action relayRestart: bool =
    val r = s.relay
    val stage2 = r.stage.keys().mapBy(o =>
      val st = r.stage.get(o)
      if (st == "reserved" or st == "dispatching") "unknown"
      else if (PRE.contains(st)) "refused"
      else st)
    all {
      s.relay.epoch < MAX_EPOCH,
      canFault,
      s' = { ...s,
        faults: s.faults + 1,
        relay: { ...r,
          stage: stage2,
          issued: OPS.mapBy(_ => false),
          epoch: r.epoch + 1,
          agent: false,
          lastHb: LONG_AGO },
        up: false,
        toRelay: Set(),
        toLatch: Set() },
      act' = mk("relayRestart", 0, "", NOMSG),
    }

  action latchRestart: bool = all {
    canFault,
    s' = { ...s, up: false, toRelay: Set(), toLatch: Set(), faults: s.faults + 1 },
    act' = mk("latchRestart", 0, "", NOMSG),
  }

  // Each step is progress (the operation log, the ledger and delivery), a
  // background step (heartbeats, resends, queries, time) or a budgeted fault.
  // Progress is listed several times: the simulator picks among enabled
  // branches, so this weights traces toward finishing operations.
  action progress = {
    nondet o = OPS.oneOf()
    nondet yes = Set(true, false).oneOf()
    nondet verdict = Set("allow", "gate", "deny").oneOf()
    nondet outcome = Set("done", "unknown").oneOf()
    any {
      admit(o, yes), describe(o), sendIntent(o), dispatch(o), sendCommand(o),
      driverReply(o, outcome), latchAnswer(o, yes),
      all {
        s.toRelay != Set(),
        nondet m = s.toRelay.oneOf()
        any {
          relayDecision(m), relayApproval(m), relayAck(m), relayReceiptAck(m),
          relayQuery(m), relayRevoke(m), relayHeartbeat(m), relayRevocations(m),
        },
      },
      all {
        s.toLatch != Set(),
        nondet m = s.toLatch.oneOf()
        any { latchDecide(m, verdict), latchIntent(m), latchReceipt(m), latchMissing(m), latchPending(m), latchSync(m) },
      },
    }
  }

  action background = {
    nondet o = OPS.oneOf()
    any {
      sendReceipt(o), requestSync, latchQuery(o), evidence(o), reconcile(o),
      heartbeat, tick, connect, handback,
    }
  }

  action fault = {
    nondet yes = Set(true, false).oneOf()
    any {
      revoke(yes), disconnect, takeover, relayRestart, latchRestart,
      all { s.toRelay != Set(), nondet m = s.toRelay.oneOf() dropToRelay(m) },
      all { s.toLatch != Set(), nondet m = s.toLatch.oneOf() dropToLatch(m) },
    }
  }

  action step = any { progress, progress, progress, progress, background, background, fault }

  // Safety.

  // Nothing is ever dispatched twice, across restarts.
  val dispatchOnce = OPS.forall(o => s.sent.get(o) <= 1)

  // A command reaches the browser only from `dispatching`, and a refused
  // operation never reaches it.
  val sentOnlyDispatched = OPS.forall(o =>
    s.sent.get(o) > 0 implies Set("dispatching", "done", "unknown").contains(s.relay.stage.get(o)))

  // An operation is dispatched only in the epoch it was admitted in (P4).
  val sameEpoch = OPS.forall(o =>
    s.dispatchAt.get(o) != NONE implies s.dispatchEpoch.get(o) == s.relay.opEpoch.get(o))

  // Takeover, restart and revoke leave nothing pending from an older epoch.
  val noStalePending = OPS.forall(o =>
    PRE.contains(s.relay.stage.get(o)) implies (current(o) and not(s.relay.cut)))

  // A class with spend reaches the browser only under a hold latch acked
  // and the relay host received that ack.
  val spendHeld = OPS.forall(o =>
    (s.relay.spend.get(o) and s.sent.get(o) > 0) implies (s.ackSeen.get(o) and COUNTED.contains(s.latch.hold.get(o))))

  // Latch never sends a reserving ack once the lease is revoked.
  val noAckAfterRevoke = not(s.ackRevoked)

  // A released hold was never dispatched; a refused receipt leaves nothing
  // counting against the cap; only adapter evidence settles.
  val releasedNotSent = OPS.forall(o => s.latch.hold.get(o) == "released" implies s.sent.get(o) == 0)
  val refusedResolved = OPS.forall(o =>
    s.latch.receipt.get(o) == "refused" implies not(COUNTED.contains(s.latch.hold.get(o))))
  // A hold waits for a person, or a person reconciles it, only once the relay
  // host has finished the operation, and nothing enters `dispatching` or
  // reaches the browser after that.
  val heldFinished = OPS.forall(o =>
    HELD.contains(s.latch.hold.get(o)) implies FINAL.contains(s.relay.stage.get(o)))
  val noDispatchAfterHeld = not(s.afterHeld)

  // At most one command is outstanding at the driver, across takeover and
  // handback (P4).
  val oneInFlight = OPS.filter(o => s.relay.stage.get(o) == "dispatching").size() <= 1

  // A revoke closes every gate it covers: latch sends no approval, not even
  // a no, after it.
  val noApprovalAfterRevoke = not(s.approvalRevoked)
  val settledOnlyEvidence = OPS.forall(o =>
    s.latch.hold.get(o) == "settled" implies (s.evidenced.get(o) and s.sent.get(o) > 0))

  // The cap holds (P3, one window).
  val withinCap = counted <= CAP

  // Latch records the outcome the relay host logged, never another one.
  val receiptTruth = OPS.forall(o =>
    s.latch.receipt.get(o) != "" implies s.latch.receipt.get(o) == s.relay.stage.get(o))

  // A relay host that has applied the lease's revoke entry has cut the lease.
  val appliedCuts = (revoked and s.relay.known >= s.latch.lease) implies s.relay.cut

  // Nothing enters `dispatching` while the revocation log is behind, and a
  // class with spend only while the provider channel is up.
  val dispatchedSynced = OPS.forall(o => s.dispatchAt.get(o) != NONE implies s.dispatchSynced.get(o))
  val spendConnected = OPS.forall(o =>
    (s.relay.spend.get(o) and s.dispatchAt.get(o) != NONE) implies s.dispatchUp.get(o))

  // P1's bound: an operation that enters `dispatching` after latch revoked
  // the lease does so within the heartbeat timeout, however the channel
  // behaves.
  val cutBound = OPS.forall(o =>
    s.dispatchRevoked.get(o) implies s.dispatchAt.get(o) - s.latch.revokedAt <= TIMEOUT)

  val SAFETY = and {
    dispatchOnce, sentOnlyDispatched, sameEpoch, noStalePending, spendHeld, noAckAfterRevoke,
    releasedNotSent, refusedResolved, heldFinished, noDispatchAfterHeld, oneInFlight, noApprovalAfterRevoke,
    settledOnlyEvidence, withinCap, receiptTruth, appliedCuts, dispatchedSynced, spendConnected, cutBound,
  }

  // Observations. Each is a state SAFETY constrains; CI runs the simulator
  // with SAFETY and fails unless some trace reaches each one, so SAFETY is
  // never checked only over traces that miss them.
  val spendSent = OPS.exists(o => s.relay.spend.get(o) and s.sent.get(o) > 0)
  val settled = OPS.exists(o => s.latch.hold.get(o) == "settled")
  val released = OPS.exists(o => s.latch.hold.get(o) == "released")
  val reconciled = OPS.exists(o => s.latch.hold.get(o) == "reconciled")
  val receiptAcked = OPS.exists(o => s.relay.acked.get(o))
  // Entered `dispatching` after latch revoked the lease, before the relay
  // host heard of it.
  val dispatchAfterRevoke = OPS.exists(o => s.dispatchRevoked.get(o))
  val pagedCut = s.pagedCut
  val queryPending = s.pending

  // Bounded windows. Each starts from a state a scenario above reaches,
  // just before a race the reviews found, and `quint verify` (Apalache)
  // checks SAFETY over every trace of up to --max-steps steps from it
  // (spec/p6/README.md, Bounded checks).

  // Payment 1 reserved in epoch 1; latch acked and the relay host has the ack.
  pure val RESERVED: State = { ...INIT,
    relay: { ...INIT.relay,
      stage: INIT.relay.stage.set(1, "reserved"),
      opEpoch: INIT.relay.opEpoch.set(1, 1),
      spend: INIT.relay.spend.set(1, true),
      lastHb: 0 },
    latch: { ...INIT.latch, hold: INIT.latch.hold.set(1, "dispatched") },
    ackSeen: INIT.ackSeen.set(1, true) }

  // Window 1 (re-review P0 1 and 2): latch restarted after reserving and its
  // receipt_query for the payment is on the wire. Every answer, reconcile,
  // dispatch, refusal and receipt from here.
  pure val QUERY: State = { ...RESERVED, faults: 1,
    toRelay: Set(msg("receipt_query", 1, 0, 0, "")) }
  action initQuery = all { s' = QUERY, act' = mk("init", 0, "query", NOMSG) }

  // Window 2 (P1's bound, re-review P1 4): at time 3 a heartbeat issued at
  // time 1 is still on the wire; latch revoked the lease at time 1 and the
  // revoke was dropped. Operation 1 is allowed and waiting to dispatch.
  pure val LATE_HEARTBEAT: State = { ...INIT, now: 3, faults: 1,
    relay: { ...INIT.relay,
      stage: INIT.relay.stage.set(1, "ready"),
      opEpoch: INIT.relay.opEpoch.set(1, 1),
      lastHb: 0 },
    latch: { ...INIT.latch, rev: 1, lease: 1, revokedAt: 1 },
    toRelay: Set(msg("heartbeat", 0, 0, 1, "")) }
  action initLateHeartbeat = all { s' = LATE_HEARTBEAT, act' = mk("init", 0, "late-heartbeat", NOMSG) }

  // Scenarios.

  pure def hb(n: int, t: int): Msg = msg("heartbeat", 0, n, t, "")
  pure def desc(o: int, cls: str): Msg = msg("describe", o, 0, 0, cls)
  pure def dec(o: int, v: str): Msg = msg("decision", o, 0, 0, v)
  pure def intent(o: int, e: int): Msg = msg("intent", o, e, 0, "")
  pure def ack(o: int, e: int, x: str): Msg = msg("ack", o, e, 0, x)
  pure def rcpt(o: int, x: str): Msg = msg("receipt", o, 0, 0, x)
  pure def rack(o: int): Msg = msg("receipt_ack", o, 0, 0, "")
  pure def rv(seq: int, target: str): Msg = msg("revoke", 0, seq, 0, target)

  // A heartbeat at time 0 makes the relay host fresh.
  action warm = heartbeat.then(relayHeartbeat(hb(0, 0)))

  // Admit, describe and allow operation o of the given class.
  action allowed(o: int, spend: bool): bool =
    val cls = if (spend) "spend" else "plain"
    admit(o, spend).then(describe(o)).then(latchDecide(desc(o, cls), "allow")).then(relayDecision(dec(o, "allow")))

  // An operation with spend reaches `reserved` in epoch 1.
  action reservedOne =
    warm.then(allowed(1, true)).then(sendIntent(1)).then(latchIntent(intent(1, 1))).then(relayAck(ack(1, 1, "reserved")))

  run plainLifecycleTest =
    begin.then(warm).then(allowed(1, false))
      .then(dispatch(1)).then(sendCommand(1)).then(driverReply(1, "done"))
      .then(sendReceipt(1)).then(latchReceipt(rcpt(1, "done"))).then(relayReceiptAck(rack(1)))
      .expect(s.relay.acked.get(1) and s.latch.receipt.get(1) == "done" and s.latch.hold.get(1) == "none" and SAFETY)

  // A revoke after `dispatching` cannot refuse the payment; its outcome is
  // `done` and only adapter evidence settles the hold.
  run revokeDuringPaymentTest =
    begin.then(reservedOne).then(dispatch(1)).then(sendCommand(1))
      .then(revoke(true)).then(relayRevoke(rv(1, "lease")))
      .expect(s.relay.cut and s.relay.stage.get(1) == "dispatching")
      .then(driverReply(1, "done")).then(sendReceipt(1)).then(latchReceipt(rcpt(1, "done")))
      .expect(s.latch.hold.get(1) == "held")
      .then(evidence(1))
      .expect(s.latch.hold.get(1) == "settled" and SAFETY)

  // A revoke before `dispatching` refuses the payment and releases its hold.
  run revokeBeforeDispatchTest =
    begin.then(reservedOne)
      .then(revoke(true)).then(relayRevoke(rv(1, "lease")))
      .expect(s.relay.stage.get(1) == "refused" and s.latch.hold.get(1) == "dispatched")
      .then(sendReceipt(1)).then(latchReceipt(rcpt(1, "refused")))
      .expect(s.latch.hold.get(1) == "released" and s.sent.get(1) == 0 and SAFETY)

  // Latch refuses an intent that arrives after the revoke.
  run intentAfterRevokeTest =
    begin.then(warm).then(allowed(1, true)).then(sendIntent(1))
      .then(revoke(true)).then(latchIntent(intent(1, 1)))
      .expect(s.latch.hold.get(1) == "none" and s.toRelay.contains(ack(1, 1, "refused")))
      .then(dropToRelay(rv(1, "lease"))).then(relayAck(ack(1, 1, "refused")))
      .expect(s.relay.stage.get(1) == "refused" and SAFETY)

  // Takeover during a pending gate refuses the operation; a late approval is
  // ignored.
  run takeoverDuringGateTest =
    begin.then(warm).then(admit(1, false)).then(describe(1))
      .then(latchDecide(desc(1, "plain"), "gate")).then(relayDecision(dec(1, "gate")))
      .expect(s.relay.stage.get(1) == "awaiting")
      .then(takeover)
      .expect(s.relay.stage.get(1) == "refused" and s.relay.epoch == 2)
      .then(latchAnswer(1, true)).then(relayApproval(msg("approval", 1, 0, 0, "yes")))
      .expect(s.relay.stage.get(1) == "refused")
      .then(handback).then(admit(2, false))
      .expect(s.relay.opEpoch.get(2) == 3 and SAFETY)

  // A dispatch ack that arrives after a takeover is ignored and the hold is
  // released by the refused receipt.
  run lateAckTest =
    begin.then(warm).then(allowed(1, true)).then(sendIntent(1)).then(latchIntent(intent(1, 1)))
      .then(takeover).then(relayAck(ack(1, 1, "reserved")))
      .expect(s.relay.stage.get(1) == "refused" and s.latch.hold.get(1) == "dispatched")
      .then(sendReceipt(1)).then(latchReceipt(rcpt(1, "refused")))
      .expect(s.latch.hold.get(1) == "released" and SAFETY)

  // The connection drops after dispatch; the receipt is resent after
  // reconnecting and latch records it once.
  run disconnectAfterDispatchTest =
    begin.then(warm).then(allowed(1, false)).then(dispatch(1)).then(sendCommand(1))
      .then(disconnect).then(driverReply(1, "unknown"))
      .expect(not(s.up) and s.relay.stage.get(1) == "unknown")
      .then(connect).then(sendReceipt(1)).then(latchReceipt(rcpt(1, "unknown")))
      .then(sendReceipt(1)).then(latchReceipt(rcpt(1, "unknown")))
      .then(relayReceiptAck(rack(1)))
      .expect(s.latch.receipt.get(1) == "unknown" and s.relay.acked.get(1) and s.sent.get(1) == 1 and SAFETY)

  // The relay host crashes after `dispatching` is written and before the
  // command is sent: the outcome is `unknown` and nothing is sent later.
  run restartInDispatchingTest =
    begin.then(warm).then(allowed(1, false)).then(dispatch(1)).then(relayRestart)
      .expect(s.relay.stage.get(1) == "unknown" and not(s.relay.agent))
      .then(connect).then(sendReceipt(1)).then(latchReceipt(rcpt(1, "unknown")))
      .expect(s.sent.get(1) == 0 and SAFETY)

  // A crash after latch's ack and before dispatch: the hold stays dispatched,
  // the outcome is `unknown`, and a person reconciles it.
  run restartAfterAckTest =
    begin.then(reservedOne).then(relayRestart)
      .expect(s.relay.stage.get(1) == "unknown")
      .then(connect).then(sendReceipt(1)).then(latchReceipt(rcpt(1, "unknown")))
      .expect(s.latch.hold.get(1) == "held")
      .then(reconcile(1))
      .expect(s.latch.hold.get(1) == "reconciled" and s.sent.get(1) == 0 and SAFETY)

  // Latch restarts, loses the receipt in flight and asks for it.
  run latchRestartQueryTest =
    begin.then(reservedOne).then(dispatch(1)).then(sendCommand(1)).then(driverReply(1, "done"))
      .then(sendReceipt(1)).then(latchRestart).then(connect)
      .then(latchQuery(1)).then(relayQuery(msg("receipt_query", 1, 0, 0, "")))
      .then(latchReceipt(rcpt(1, "done")))
      .expect(s.latch.receipt.get(1) == "done" and s.latch.hold.get(1) == "held" and SAFETY)

  pure def sync(after: int): Msg = msg("revocation_sync", 0, after, 0, "")
  pure def page(n: int, latest: int, x: str): Msg = msg("revocations", 0, n, latest, x)

  // A missed revoke entry shows as a gap: the relay host stops admitting and
  // syncs one page at a time, applying the lease's revoke from the second.
  run revocationGapTest =
    begin.then(warm)
      .then(revoke(false)).then(dropToRelay(rv(1, "other")))
      .then(revoke(true)).then(relayRevoke(rv(2, "lease")))
      .expect(s.relay.head == 2 and s.relay.known == 0 and not(s.relay.cut))
      .expect(not(canAdmit))
      .then(requestSync).then(latchSync(sync(0))).then(relayRevocations(page(1, 2, "other")))
      .expect(s.relay.known == 1 and not(synced) and not(s.relay.cut))
      .then(requestSync).then(latchSync(sync(1))).then(relayRevocations(page(2, 2, "lease")))
      .expect(s.relay.cut and s.relay.known == 2 and s.relay.head == 2 and s.paged == 2 and SAFETY)

  // A page older than the highest position the relay host has seen is
  // ignored; the next request starts again from what it applied.
  run stalePageTest =
    begin.then(warm)
      .then(revoke(false)).then(dropToRelay(rv(1, "other")))
      .then(heartbeat).then(relayHeartbeat(hb(1, 0)))
      .then(requestSync).then(latchSync(sync(0)))
      .then(revoke(true)).then(relayRevoke(rv(2, "lease")))
      .expect(s.relay.head == 2)
      .then(relayRevocations(page(1, 1, "other")))
      .expect(s.relay.known == 0)
      .then(requestSync).then(latchSync(sync(0))).then(relayRevocations(page(1, 2, "other")))
      .then(requestSync).then(latchSync(sync(1))).then(relayRevocations(page(2, 2, "lease")))
      .expect(s.relay.cut and synced == false and s.relay.known == 2 and SAFETY)

  // An empty page at the relay host's position leaves it synced. Nothing in
  // the model asks for one, so the scenario puts the request on the wire.
  run emptyPageTest =
    begin.then(warm)
      .then(heartbeat).then(relayHeartbeat(hb(0, 0)))
      .then(all { s' = { ...s, toLatch: s.toLatch.union(Set(sync(0))) }, act' = act })
      .then(latchSync(sync(0))).then(relayRevocations(page(0, 0, "none")))
      .expect(synced and s.relay.known == 0 and SAFETY)

  // A heartbeat ahead of the applied log has the same effect, and the
  // heartbeat itself does not count.
  run heartbeatAheadTest =
    begin.then(warm).then(tick)
      .then(revoke(false)).then(dropToRelay(rv(1, "other")))
      .then(heartbeat).then(relayHeartbeat(hb(1, 1)))
      .expect(s.relay.head == 1 and s.relay.lastHb == 0)
      .then(requestSync).then(latchSync(sync(0)))
      .then(relayRevocations(page(1, 1, "other")))
      .then(heartbeat).then(relayHeartbeat(hb(1, 1)))
      .expect(synced and s.relay.lastHb == 1 and SAFETY)

  // Without a heartbeat for longer than the timeout, an allowed operation
  // waits. The window P1 states is the timeout itself.
  run staleHeartbeatTest =
    begin.then(warm).then(allowed(1, false))
      .then(revoke(true)).then(dropToRelay(rv(1, "lease")))
      .then(tick).then(tick)
      .then(dispatch(1))
      .expect(s.dispatchAt.get(1) - s.latch.revokedAt == TIMEOUT and SAFETY)
      .then(tick)
      .expect(not(fresh) and not(canAdmit))
      .then(admit(2, false).fail())

  // The second operation with spend is refused at the cap.
  run capTest =
    begin.then(reservedOne).then(admit(2, true)).then(describe(2))
      .then(latchDecide(desc(2, "spend"), "allow"))
      .expect(s.toRelay.contains(dec(2, "deny")))
      .then(relayDecision(dec(2, "deny")))
      .expect(s.relay.stage.get(2) == "refused" and SAFETY)

  // A refused receipt overtakes its dispatch intent: latch refuses the late
  // intent, so no hold is left counting against the cap.
  run lateIntentTest =
    begin.then(warm).then(allowed(1, true)).then(sendIntent(1))
      .then(takeover).then(sendReceipt(1)).then(latchReceipt(rcpt(1, "refused"))).then(relayReceiptAck(rack(1)))
      .then(latchIntent(intent(1, 1)))
      .expect(s.latch.hold.get(1) == "none" and s.toRelay.contains(ack(1, 1, "refused")) and SAFETY)

  // A resent intent after the revoke is refused even though latch already
  // holds the amount as dispatched.
  run resentIntentAfterRevokeTest =
    begin.then(warm).then(allowed(1, true)).then(sendIntent(1)).then(latchIntent(intent(1, 1)))
      .then(dropToRelay(ack(1, 1, "reserved"))).then(revoke(true)).then(sendIntent(1)).then(latchIntent(intent(1, 1)))
      .expect(s.toRelay.contains(ack(1, 1, "refused")) and not(s.ackRevoked) and SAFETY)

  // A disconnect after the ack stops a payment from dispatching, though the
  // last heartbeat is still fresh.
  run offlineDispatchTest =
    begin.then(reservedOne).then(disconnect)
      .expect(fresh and synced and s.relay.stage.get(1) == "reserved")
      .then(dispatch(1).fail())

  // A heartbeat ahead of the applied log stops dispatch at once, though the
  // relay host is still fresh.
  run unsyncedDispatchTest =
    begin.then(warm).then(allowed(1, false))
      .then(revoke(false)).then(dropToRelay(rv(1, "other")))
      .then(heartbeat).then(relayHeartbeat(hb(1, 0)))
      .expect(fresh and not(synced))
      .then(dispatch(1).fail())

  // A sync page answering an older request repeats an entry the relay host
  // applied live; it is skipped and the page's latest_seq still counts.
  run overlapPageTest =
    begin.then(warm)
      .then(revoke(false)).then(heartbeat).then(relayHeartbeat(hb(1, 0)))
      .then(requestSync).then(relayRevoke(rv(1, "other")))
      .expect(s.relay.known == 1 and s.relay.head == 1)
      .then(revoke(true)).then(dropToRelay(rv(2, "lease")))
      .then(latchSync(sync(0))).then(relayRevocations(page(1, 2, "other")))
      .expect(s.relay.known == 1 and s.relay.head == 2 and not(canAdmit))
      .then(requestSync).then(latchSync(sync(1))).then(relayRevocations(page(2, 2, "lease")))
      .expect(s.relay.cut and s.pagedCut and SAFETY)

  pure def query(o: int): Msg = msg("receipt_query", o, 0, 0, "")

  // Latch restarts after reserving but before the relay host has the ack. Its
  // query is answered pending, the hold stays dispatched, the resent intent
  // is acked again, and the payment runs once.
  run queryPendingTest =
    begin.then(warm).then(allowed(1, true)).then(sendIntent(1)).then(latchIntent(intent(1, 1)))
      .then(latchRestart).then(connect).then(latchQuery(1))
      .then(relayQuery(query(1)))
      .expect(s.toLatch.contains(msg("pending", 1, 0, 0, "")))
      .then(latchPending(msg("pending", 1, 0, 0, "")))
      .expect(s.latch.hold.get(1) == "dispatched" and s.relay.stage.get(1) == "ready")
      .then(sendIntent(1)).then(latchIntent(intent(1, 1))).then(relayAck(ack(1, 1, "reserved")))
      .then(warm).then(dispatch(1)).then(sendCommand(1)).then(driverReply(1, "done"))
      .then(sendReceipt(1)).then(latchReceipt(rcpt(1, "done"))).then(evidence(1))
      .expect(s.latch.hold.get(1) == "settled" and s.sent.get(1) == 1 and SAFETY)

  // The review's trace: the reserving ack is lost to a latch restart and the
  // query finds the payment unfinished. No person can reconcile the hold
  // while the relay host may still dispatch it, so a later refusal releases
  // it and nothing stays counted.
  run reconcileWaitsTest =
    begin.then(reservedOne).then(latchRestart).then(connect)
      .then(latchQuery(1)).then(relayQuery(query(1))).then(latchPending(msg("pending", 1, 0, 0, "")))
      .then(reconcile(1).fail())

  run refusedAfterQueryTest =
    begin.then(reservedOne).then(latchRestart).then(connect)
      .then(latchQuery(1)).then(relayQuery(query(1))).then(latchPending(msg("pending", 1, 0, 0, "")))
      .then(takeover).then(sendReceipt(1)).then(latchReceipt(rcpt(1, "refused")))
      .expect(s.latch.hold.get(1) == "released" and counted == 0 and SAFETY)

  // A payment whose reserving ack is still on the wire cannot dispatch.
  run unackedSpendTest =
    begin.then(warm).then(allowed(1, true)).then(sendIntent(1)).then(latchIntent(intent(1, 1)))
      .expect(s.toRelay.contains(ack(1, 1, "reserved")) and s.relay.stage.get(1) == "ready")
      .then(dispatch(1).fail())

  // One tick past the timeout after a dropped revoke, dispatch waits.
  run pastTimeoutTest =
    begin.then(warm).then(allowed(1, false))
      .then(revoke(true)).then(dropToRelay(rv(1, "lease")))
      .then(tick).then(tick).then(tick)
      .then(dispatch(1).fail())

  // A heartbeat issued just before a revoke and delivered late counts from
  // its issue time, so the window stays the timeout (review P1 4).
  run lateHeartbeatTest =
    begin.then(warm).then(allowed(1, false)).then(tick)
      .then(heartbeat).then(revoke(true)).then(dropToRelay(rv(1, "lease")))
      .then(tick).then(relayHeartbeat(hb(0, 1)))
      .expect(s.relay.lastHb == 1)
      .then(tick).then(tick)
      .then(dispatch(1).fail())

  // Each bounded window's state is reached from `init`, with the random
  // runs' fault budget, exactly.
  run queryWindowReachedTest =
    init.then(reservedOne).then(latchRestart).then(connect).then(latchQuery(1))
      .expect(s == QUERY and SAFETY)

  run lateHeartbeatWindowReachedTest =
    init.then(warm).then(allowed(1, false)).then(tick)
      .then(heartbeat).then(revoke(true)).then(dropToRelay(rv(1, "lease")))
      .then(tick).then(tick)
      .expect(s == LATE_HEARTBEAT and SAFETY)

  // A takeover while a command is at the driver: control cannot go back to
  // the agent, and nothing else dispatches, until the driver answers (P4).
  run busyHandbackTest =
    begin.then(warm).then(allowed(1, false)).then(dispatch(1)).then(sendCommand(1))
      .then(takeover)
      .then(handback.fail())

  run busyDispatchTest =
    begin.then(warm).then(allowed(1, false)).then(allowed(2, false)).then(dispatch(1))
      .then(dispatch(2).fail())

  run idleHandbackTest =
    begin.then(warm).then(allowed(1, false)).then(dispatch(1)).then(sendCommand(1))
      .then(takeover).then(driverReply(1, "done")).then(handback)
      .expect(s.relay.agent and SAFETY)

  // A revoke closes the open gate: a person's answer afterwards sends
  // nothing (Relay's shared suite requires the same).
  run gateClosedByRevokeTest =
    begin.then(warm).then(admit(1, false)).then(describe(1))
      .then(latchDecide(desc(1, "plain"), "gate")).then(revoke(true))
      .expect(not(s.latch.gated.get(1)))
      .then(latchAnswer(1, true).fail())

  // An approval that overtakes its gate decision waits for it.
  run approvalFirstTest =
    begin.then(warm).then(admit(1, false)).then(describe(1))
      .then(latchDecide(desc(1, "plain"), "gate")).then(latchAnswer(1, true))
      .then(relayDecision(dec(1, "gate")))
      .expect(s.relay.stage.get(1) == "awaiting" and s.toRelay.contains(msg("approval", 1, 0, 0, "yes")))
      .then(relayApproval(msg("approval", 1, 0, 0, "yes")))
      .expect(s.relay.stage.get(1) == "ready" and SAFETY)

  // The relay host does not take an approval before its gate decision.
  run approvalWaitsTest =
    begin.then(warm).then(admit(1, false)).then(describe(1))
      .then(latchDecide(desc(1, "plain"), "gate")).then(latchAnswer(1, true))
      .expect(s.relay.stage.get(1) == "described")
      .then(relayApproval(msg("approval", 1, 0, 0, "yes")).fail())
}
