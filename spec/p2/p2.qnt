// -*- mode: Bluespec; -*-
/**
 * P2: OAuth custody, as latch moves it today (docs/SEAM.md, Formal models;
 * PLAN L7).
 *
 * Owner: lane M. Version: 1. Change this model, spec/p2/README.md and the
 * driver that replays it (spec/connect/tests/p2.rs) in the same pull request
 * as any change to the behaviour modelled here.
 *
 * One OAuth token family. The provider rotates: each refresh retires the
 * refresh token it was made with, and only the newest one works. A source
 * hands its token to a destination: `latch hub push` (laptop to Hub,
 * hub/custody_sync*.rs), or `latch send --move-oauth` (laptop to laptop,
 * peer_transfer.rs). Both do the same four things:
 *
 *   read      the source reads its stored token and starts to send it. From
 *             here until the move ends it holds the account's refresh lock,
 *             so it waits for a refresh under way and starts none.
 *   activate  the destination stores what it was sent, over whatever it
 *             holds, and may use it from then on.
 *   ack       the source reads the reply and deletes the token it sent.
 *   lose      the reply is lost after the destination activated. The source
 *             reports an error and keeps its token.
 *   drop      the request is lost. The destination never sees it.
 *
 * Either side refreshes on its own (custody/refresh.rs), in two steps:
 *
 *   ask       the provider rotates, or refuses a retired token.
 *   store     the new token replaces the stored one, unless that changed or
 *             went in between.
 *
 * What holds, within the bounds below:
 *   - `cleanMove`: as long as no reply is lost, exactly one side holds a
 *     token outside a move, and that token, or the one a refresh is about to
 *     store, works.
 *
 * What does not hold, each a known bug with a trace replayed against latch
 * (spec/p2/README.md):
 *   - `oneAuthority`: after `lose`, both sides hold the token and refresh it.
 *   - `possession`: repeating a transfer whose reply was lost, once the
 *     destination has refreshed, leaves nobody with a working token.
 *
 * spec/p2/p2_fenced.qnt models a protocol for which both hold. It is not
 * built.
 */
module p2 {
  pure val HOSTS = Set("src", "dst")
  // A stored token is its number in the family; NONE is no token.
  pure val NONE = 0
  pure val MAX_TOKEN = 6
  pure val MAX_MOVES = 3

  // A refresh between `ask` and `store`: the token it will store, or NONE if
  // the provider refused, and whether what the host stores changed since.
  type Refresh = { on: bool, got: int, changed: bool }

  // What the driver observes: each side's stored token, the newest token at
  // the provider, and whether it was ever sent a retired one.
  type Latch = { holds: str -> int, newest: int, refused: bool }

  type State = {
    latch: Latch,
    refresh: str -> Refresh,
    // The transfer: idle, read or activated, and the token it carries.
    stage: str,
    sent: int,
    moves: int,
    // Ghost: whether a reply was lost.
    lost: bool,
  }

  var s: State

  pure val IDLE: Refresh = { on: false, got: NONE, changed: false }

  // The host's stored token becomes `t`, by a hand other than its refresh.
  pure def stored(st: State, h: str, t: int): State = {
    ...st,
    latch: { ...st.latch, holds: st.latch.holds.set(h, t) },
    refresh: st.refresh.set(h, { ...st.refresh.get(h), changed: true }),
  }

  action init = s' = {
    latch: { holds: Map("src" -> 1, "dst" -> NONE), newest: 1, refused: false },
    refresh: HOSTS.mapBy(_ => IDLE),
    stage: "idle",
    sent: NONE,
    moves: 0,
    lost: false,
  }

  action read = all {
    s.stage == "idle",
    s.moves < MAX_MOVES,
    s.latch.holds.get("src") != NONE,
    not(s.refresh.get("src").on),
    s' = { ...s, stage: "read", sent: s.latch.holds.get("src"), moves: s.moves + 1 },
  }

  action activate = all {
    s.stage == "read",
    s' = { ...stored(s, "dst", s.sent), stage: "activated" },
  }

  // The source deletes its token, which is still the one it sent.
  action ack = all {
    s.stage == "activated",
    s' = { ...stored(s, "src", NONE), stage: "idle" },
  }

  action lose = all {
    s.stage == "activated",
    s' = { ...s, stage: "idle", lost: true },
  }

  action drop = all {
    s.stage == "read",
    s' = { ...s, stage: "idle" },
  }

  action askR(h: str): bool = all {
    not(s.refresh.get(h).on),
    h == "src" implies s.stage == "idle",
    s.latch.holds.get(h) != NONE,
    s.latch.newest < MAX_TOKEN,
    val good = s.latch.holds.get(h) == s.latch.newest
    val fresh = s.latch.newest + 1
    s' = {
      ...s,
      latch: { ...s.latch,
        newest: if (good) fresh else s.latch.newest,
        refused: s.latch.refused or not(good) },
      refresh: s.refresh.set(h, { on: true, got: if (good) fresh else NONE, changed: false }),
    },
  }
  action ask = { nondet h = HOSTS.oneOf() askR(h) }

  action storeR(h: str): bool = all {
    s.refresh.get(h).on,
    val r = s.refresh.get(h)
    val holds = if (r.got != NONE and not(r.changed)) r.got else s.latch.holds.get(h)
    s' = { ...s, latch: { ...s.latch, holds: s.latch.holds.set(h, holds) },
           refresh: s.refresh.set(h, IDLE) },
  }
  action store = { nondet h = HOSTS.oneOf() storeR(h) }

  action step = any { read, activate, ack, lose, drop, ask, store }

  // A host's stored token works, or its refresh is about to store one that does.
  def works(h: str): bool = or {
    s.latch.holds.get(h) == s.latch.newest,
    s.refresh.get(h).on and not(s.refresh.get(h).changed) and s.refresh.get(h).got == s.latch.newest,
  }

  // Outside a transfer, at most one side holds a token it will refresh.
  val oneAuthority = s.stage == "idle" implies not(HOSTS.forall(h => s.latch.holds.get(h) != NONE))
  // Somebody can still use the account without a new login.
  val possession = HOSTS.exists(h => works(h))

  // Safety: what holds today.
  val cleanMove = not(s.lost) implies all {
    oneAuthority,
    possession,
    not(s.latch.refused),
  }
  // The provider takes only the newest token, so a refusal needs a fault.
  val storedExists = HOSTS.forall(h => s.latch.holds.get(h) <= s.latch.newest)

  val SAFETY = and { cleanMove, storedExists }

  // Observations: states SAFETY allows, each of which CI requires some trace
  // to reach. The first two are the known bugs.
  val twoAuthorities = not(oneAuthority)
  val possessionLost = not(possession)
  val moved = s.stage == "idle" and s.latch.holds.get("dst") != NONE and s.latch.holds.get("src") == NONE
  val movedThenRefreshed = moved and s.latch.holds.get("dst") > 1 and not(s.lost)

  // Scenarios.

  // A clean move, then the destination refreshes.
  run moveTest =
    init.then(read).then(activate)
      .expect(HOSTS.forall(h => s.latch.holds.get(h) == 1))
      .then(ack)
      .expect(all { s.latch.holds == Map("src" -> NONE, "dst" -> 1), oneAuthority, SAFETY })
      .then(askR("dst")).then(storeR("dst"))
      .expect(all { s.latch.holds.get("dst") == 2, movedThenRefreshed, SAFETY })

  // A lost request changes nothing.
  run dropTest =
    init.then(read).then(drop)
      .expect(all { s.latch.holds == Map("src" -> 1, "dst" -> NONE), possession, oneAuthority })

  // The destination may refresh before the source reads the reply.
  run refreshBeforeAckTest =
    init.then(read).then(activate).then(askR("dst")).then(storeR("dst")).then(ack)
      .expect(all { s.latch.holds == Map("src" -> NONE, "dst" -> 2), possession, SAFETY })

  // A refused refresh keeps the stored token.
  run refusedTest =
    init.then(read).then(activate).then(lose)
      .then(askR("dst")).then(storeR("dst"))
      .then(askR("src")).then(storeR("src"))
      .expect(all { s.latch.holds == Map("src" -> 1, "dst" -> 2), s.latch.refused })

  // Known bug: the reply is lost, and both sides hold the token.
  run lostReplyTest =
    init.then(read).then(activate).then(lose)
      .expect(all { twoAuthorities, SAFETY })

  // The source starts no refresh while it moves the token.
  run refreshWaitsTest =
    init.then(read).then(askR("src").fail())
  run refreshWaitsForReplyTest =
    init.then(read).then(activate).then(askR("src").fail())

  // A move waits for the source's refresh, and sends the new token.
  run moveWaitsTest =
    init.then(askR("src")).then(read.fail())
  run moveAfterRefreshTest =
    init.then(askR("src")).then(storeR("src")).then(read).then(activate).then(ack)
      .expect(all { s.latch.holds == Map("src" -> NONE, "dst" -> 2), possession, SAFETY })

  // Known bug: the same, while the destination refreshes. Its new token finds
  // the stored one changed, and is dropped.
  run repeatDuringRefreshTest =
    init.then(read).then(activate).then(lose)
      .then(askR("dst")).then(read).then(activate).then(storeR("dst"))
      .expect(all { s.latch.holds.get("dst") == 1, s.latch.newest == 2, possessionLost, SAFETY })

  // Known bug: the transfer is repeated after a lost reply, and puts the
  // retired token over the destination's newer one.
  run repeatTest =
    init.then(read).then(activate).then(lose)
      .then(askR("dst")).then(storeR("dst"))
      .then(read).then(activate)
      .expect(all { s.latch.holds.get("dst") == 1, s.latch.newest == 2, possessionLost })
      .then(ack)
      .expect(all { s.latch.holds == Map("src" -> NONE, "dst" -> 1), possessionLost, SAFETY })
}
