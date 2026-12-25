// -*- mode: Bluespec; -*-
/**
 * P2: OAuth custody, as latch moves it (docs/SEAM.md, Formal models; PLAN L7).
 *
 * Owner: lane M. Version: 2. Change this model, spec/p2/README.md and the
 * driver that replays it (spec/connect/tests/p2.rs) in the same pull request
 * as any change to the behaviour modelled here.
 *
 * One OAuth token family. The provider rotates: each refresh retires the
 * refresh token it was made with, and only the newest one works. Two hosts,
 * and one of latch's two ways of moving the token, chosen in `init`:
 *
 *   hub       `latch push`, laptop `a` to Hub `b` (hub/custody_sync*.rs). When
 *             the push fails, it asks the Hub to call the transfer off.
 *   not hub   `latch send --move-oauth`, laptop to laptop, either way
 *             (peer_transfer.rs). The receiver connects to the sender, so the
 *             sender can't ask anything later. A person repeats the command.
 *
 * A host `holds` a token it may refresh, or keeps one `fenced`, which it may
 * not (custody/moving.rs, store/custody_moves.rs). One command:
 *
 *   send      the source, holding the refresh lock, fences its token under a
 *             new transfer ID and offers it. A token already fenced is offered
 *             again under the ID it has.
 *   deliver   the offer arrives. The destination decides each ID once: it
 *             stores the token and records that it took it. One it has decided
 *             changes nothing.
 *   reply     the source reads the decision. `took` deletes its token,
 *             `refused` gives it back.
 *   cut       the offer is lost.
 *   delay     the source's connection breaks, but the offer is still on its
 *             way, and may `arrive` at any later time.
 *   loseReply the offer was decided, and the decision is lost.
 *   callOff   (hub) the source asks to call the transfer off. The Hub refuses
 *             an ID it does not know, for good.
 *   calledOff (hub) the source reads that decision.
 *   giveUp    (hub) no answer to that either. The token stays fenced.
 *
 * The fence, its ID and the decisions are on disk, so a process that is killed
 * is a source that gives up. Refreshing takes two steps (custody/refresh.rs):
 *
 *   ask       the provider rotates, or refuses a retired token.
 *   store     the new token replaces the stored one.
 *
 * What holds in every state within the bounds below: `SAFETY`.
 *
 * spec/p2/p2_fenced.qnt models the same protocol message by message, with a
 * network that may also repeat and reorder all of them.
 */
module p2 {
  pure val HOSTS = Set("a", "b")
  // A token is its number in the family; NONE is no token.
  pure val NONE = 0
  pure val MAX_TOKEN = 4
  pure val MAX_TRANSFERS = 3
  pure val MAX_SENDS = 5
  pure val IDS = 1.to(MAX_TRANSFERS)

  // What the driver observes: the token each host may refresh, the one it has
  // fenced, the newest at the provider, and whether it saw a retired one.
  type Latch = { holds: str -> int, fenced: str -> int, newest: int, refused: bool }

  // `decided` is the destination's durable record: `open`, `took`, `refused`.
  type Transfer = { from: str, token: int, decided: str }

  type State = {
    latch: Latch,
    hub: bool,
    // Per host, the token a refresh under way will store, or NONE.
    refresh: str -> int,
    // Per host, the transfer its fenced token is offered under, or NONE.
    fence: str -> int,
    transfers: int -> Transfer,
    begun: int,
    sends: int,
    // The command under way: `idle`, `offered`, `decided`, `calling`, `called`.
    stage: str,
    id: int,
    // Offers still on their way after their command's connection broke.
    late: Set[int],
  }

  var s: State

  pure def other(h: str): str = if (h == "a") "b" else "a"

  // The host holds `active` to refresh and `kept` fenced under `id`.
  pure def keeps(st: State, h: str, active: int, kept: int, id: int): State = {
    ...st,
    latch: { ...st.latch, holds: st.latch.holds.set(h, active), fenced: st.latch.fenced.set(h, kept) },
    fence: st.fence.set(h, id),
  }

  pure def decide(st: State, id: int, d: str): State =
    { ...st, transfers: st.transfers.set(id, { ...st.transfers.get(id), decided: d }) }

  // The destination gets the offer of `id`.
  pure def taken(st: State, id: int): State = {
    val t = st.transfers.get(id)
    if (t.decided == "open") decide(st.keeps(other(t.from), t.token, NONE, NONE), id, "took")
    else st
  }

  // The source gets the decision about `id`.
  pure def settled(st: State, id: int): State = {
    val t = st.transfers.get(id)
    if (st.fence.get(t.from) != id) st
    else if (t.decided == "took") st.keeps(t.from, NONE, NONE, NONE)
    else if (t.decided == "refused") st.keeps(t.from, st.latch.fenced.get(t.from), NONE, NONE)
    else st
  }

  action init = {
    nondet hub = Set(true, false).oneOf()
    initR(hub)
  }
  action initR(hub: bool): bool = s' = {
    latch: { holds: Map("a" -> 1, "b" -> NONE), fenced: HOSTS.mapBy(_ => NONE), newest: 1, refused: false },
    hub: hub,
    refresh: HOSTS.mapBy(_ => NONE),
    fence: HOSTS.mapBy(_ => NONE),
    transfers: IDS.mapBy(_ => { from: "a", token: NONE, decided: "open" }),
    begun: 0,
    sends: 0,
    stage: "idle",
    id: NONE,
    late: Set(),
  }

  action sendR(h: str): bool = all {
    s.stage == "idle",
    s.sends < MAX_SENDS,
    s.hub implies h == "a",
    // The lock: a refresh under way ends first.
    s.refresh.get(h) == NONE,
    val again = s.latch.fenced.get(h) != NONE
    val token = s.latch.holds.get(h)
    val id = if (again) s.fence.get(h) else s.begun + 1
    val fenced = if (again) s else {
      ...s.keeps(h, NONE, token, id),
      transfers: s.transfers.set(id, { from: h, token: token, decided: "open" }),
      begun: id,
    }
    all {
      again or (token != NONE and s.begun < MAX_TRANSFERS),
      s' = { ...fenced, sends: s.sends + 1, stage: "offered", id: id },
    },
  }
  action send = { nondet h = HOSTS.oneOf() sendR(h) }

  action deliver = all {
    s.stage == "offered",
    s' = { ...taken(s, s.id), stage: "decided" },
  }

  action reply = all {
    s.stage == "decided",
    s' = { ...settled(s, s.id), stage: "idle" },
  }

  // A failed push goes on to call the transfer off. A failed send ends.
  pure def failed(st: State): State = { ...st, stage: if (st.hub) "calling" else "idle" }

  action cut = all { s.stage == "offered", s' = failed(s) }
  action delay = all { s.stage == "offered", s' = failed({ ...s, late: s.late.union(Set(s.id)) }) }
  action loseReply = all { s.stage == "decided", s' = failed(s) }

  action callOff = all {
    s.stage == "calling",
    val open = s.transfers.get(s.id).decided == "open"
    s' = { ...if (open) decide(s, s.id, "refused") else s, stage: "called" },
  }

  action calledOff = all {
    s.stage == "called",
    s' = { ...settled(s, s.id), stage: "idle" },
  }

  action giveUp = all {
    s.stage.in(Set("calling", "called")),
    s' = { ...s, stage: "idle" },
  }

  action arriveR(id: int): bool = all {
    s.late.contains(id),
    s' = { ...taken(s, id), late: s.late.exclude(Set(id)) },
  }
  action arrive = { nondet id = IDS.oneOf() arriveR(id) }

  action askR(h: str): bool = all {
    // The lock again: a host's own command holds it until it ends, also if
    // the token has come back meanwhile.
    s.stage != "idle" implies s.transfers.get(s.id).from != h,
    s.latch.holds.get(h) != NONE,
    s.refresh.get(h) == NONE,
    s.latch.newest < MAX_TOKEN,
    if (s.latch.holds.get(h) == s.latch.newest)
      s' = { ...s, latch: { ...s.latch, newest: s.latch.newest + 1 },
             refresh: s.refresh.set(h, s.latch.newest + 1) }
    else
      s' = { ...s, latch: { ...s.latch, refused: true } },
  }
  action ask = { nondet h = HOSTS.oneOf() askR(h) }

  action storeR(h: str): bool = all {
    s.refresh.get(h) != NONE,
    s' = { ...s, latch: { ...s.latch, holds: s.latch.holds.set(h, s.refresh.get(h)) },
           refresh: s.refresh.set(h, NONE) },
  }
  action store = { nondet h = HOSTS.oneOf() storeR(h) }

  action step = any {
    send, deliver, reply, cut, delay, loseReply, callOff, calledOff, giveUp, arrive, ask, store
  }

  // Safety.

  // At most one host may refresh, also while a move is under way.
  val oneAuthority = HOSTS.filter(h => s.latch.holds.get(h) != NONE).size() <= 1

  // Some host has the newest token, or its refresh is about to store it.
  val possession = HOSTS.exists(h => or {
    s.latch.holds.get(h) == s.latch.newest,
    s.latch.fenced.get(h) == s.latch.newest,
    s.refresh.get(h) == s.latch.newest,
  })

  val neverRetired = not(s.latch.refused)

  // A fenced token's transfer is undecided or refused, and it is the newest;
  // or it was taken, and the other host has the family.
  val resolvable = HOSTS.forall(h => s.latch.fenced.get(h) != NONE implies {
    val o = other(h)
    if (s.transfers.get(s.fence.get(h)).decided == "took")
      s.latch.holds.get(o) != NONE or s.latch.fenced.get(o) != NONE
    else
      s.latch.fenced.get(h) == s.latch.newest and s.latch.holds.get(o) == NONE
  })

  val SAFETY = and { oneAuthority, possession, neverRetired, resolvable }

  // Observations: states SAFETY allows, each of which CI requires some trace
  // to reach.
  val moved = s.stage == "idle" and s.latch.holds.get("b") == s.latch.newest and s.latch.fenced.get("a") == NONE
  // After a lost reply the destination refreshes, and the source still asks.
  val heldBehind = s.latch.fenced.get("a") != NONE and s.latch.holds.get("b") > s.latch.fenced.get("a")
  val gotBack = s.hub and s.latch.holds.get("a") != NONE and s.transfers.get(1).decided == "refused"
  val calledOffTooLate = s.stage == "called" and s.transfers.get(s.id).decided == "took"
  val lateAndRefused = s.latch.holds.get("a") != NONE and s.late.exists(id => s.transfers.get(id).decided == "refused")
  val cameBack = not(s.hub) and s.latch.holds.get("a") > 1 and s.transfers.get(2).from == "b"

  // Scenarios. The driver replays those of the same names.

  // A clean move, then the destination refreshes.
  run moveTest =
    initR(true).then(sendR("a"))
      .expect(all { s.latch.fenced.get("a") == 1, SAFETY })
      .then(askR("a").fail())
  run moveTakenTest =
    initR(true).then(sendR("a")).then(deliver).then(askR("b")).then(storeR("b")).then(reply)
      .expect(all { moved, s.latch.holds.get("b") == 2, SAFETY })

  // The offer is lost, and called off: the source has its token back.
  run cutTest =
    initR(true).then(sendR("a")).then(cut).then(callOff).then(calledOff)
      .expect(all { gotBack, SAFETY })

  // The reply is lost, and the Hub says that it took the token.
  run lostReplyTest =
    initR(true).then(sendR("a")).then(deliver).then(loseReply).then(callOff)
      .expect(all { calledOffTooLate, SAFETY })
      .then(calledOff)
      .expect(all { moved, SAFETY })

  // Nobody answers. The destination refreshes, and the repeated move takes
  // nothing from it.
  run repeatTest =
    initR(false).then(sendR("a")).then(deliver).then(loseReply)
      .then(askR("b")).then(storeR("b"))
      .expect(all { heldBehind, SAFETY })
      .then(sendR("a")).then(deliver).then(reply)
      .expect(all { moved, s.latch.holds.get("b") == 2, SAFETY })

  // The same, while the destination refreshes.
  run repeatDuringRefreshTest =
    initR(false).then(sendR("a")).then(deliver).then(loseReply)
      .then(askR("b")).then(sendR("a")).then(deliver).then(storeR("b")).then(reply)
      .expect(all { moved, s.latch.holds.get("b") == 2, SAFETY })

  // The offer arrives after the transfer was called off, and does nothing.
  run lateTest =
    initR(true).then(sendR("a")).then(delay).then(callOff).then(calledOff)
      .expect(all { lateAndRefused, SAFETY })
      .then(askR("a")).then(storeR("a")).then(arriveR(1))
      .expect(all { s.latch.holds == Map("a" -> 2, "b" -> NONE), SAFETY })

  // It arrives while the source has no answer, and is taken once.
  run lateTakenTest =
    initR(false).then(sendR("a")).then(delay).then(arriveR(1))
      .then(askR("b")).then(storeR("b")).then(sendR("a")).then(deliver).then(reply)
      .expect(all { moved, SAFETY })

  // The token is sent back before the source knew it had been taken.
  run cameBackTest =
    initR(false).then(sendR("a")).then(deliver).then(loseReply)
      .then(askR("b")).then(storeR("b")).then(sendR("b")).then(deliver).then(reply)
      .expect(all { cameBack, s.latch.fenced.get("a") == NONE, SAFETY })

  // It comes back while the source still sends it. The source refreshes it
  // once its own command has ended.
  run cameBackDuringMoveTest =
    initR(false).then(sendR("a")).then(deliver).then(loseReply)
      .then(sendR("b")).then(delay).then(sendR("a")).then(deliver).then(arriveR(2))
      .expect(all { s.latch.holds.get("a") == 1, SAFETY })
      .then(askR("a").fail())

  // A move waits for the source's refresh, and sends the new token.
  run moveWaitsTest =
    initR(true).then(askR("a")).then(sendR("a").fail())
}
