// -*- mode: Bluespec; -*-
/**
 * P2: OAuth custody with fencing and durable transfer IDs, message by message.
 * latch does this (custody/moving.rs). p2.qnt models its commands, and that
 * model is replayed against latch. This one is not: it shows that the protocol
 * itself stands a network that repeats, delays and reorders every message
 * (spec/p2/README.md).
 *
 * Owner: lane M. Version: 1.
 *
 * A host's copy of the token has a role. `active` may refresh it. `fenced`
 * keeps it, so it can be recovered, and may not refresh it: possession
 * without authority. Everything here is durable, so a crash between two
 * steps loses nothing, and the command resumes from the same transfer.
 *
 *   begin     in one transaction, with the refresh lock held so no refresh is
 *             under way, the source fences its token under a new transfer ID.
 *             Only then does it offer the token.
 *   offered   the destination decides each ID once. For a new one it stores
 *             the token as active and records `took`; for one it knows, it
 *             changes nothing. Either way it answers with what it decided.
 *   cancel    the source may ask to call the transfer off. The destination
 *             records an ID it does not know as `refused`, for good, and
 *             answers with what it decided. A late offer then does nothing.
 *   settled   the source reads an answer for its transfer: `took` deletes its
 *             token, `refused` makes it active again. Without an answer it
 *             stays fenced and asks again.
 *
 * The network may lose, repeat, delay and reorder every message: a message
 * once sent can be delivered at any later step, any number of times, or never.
 * Custody can go either way, so an old offer can arrive at a host that has
 * since handed the token back.
 *
 * What is proven, within the bounds below:
 *   - `oneAuthority`: at most one host may refresh, at every step.
 *   - `possession`: some host holds the newest token, or its refresh is about
 *     to store it.
 *   - `neverRetired`: the provider is never sent a retired token.
 *   - `resolvable`: a fenced source's transfer is undecided, or decided in a
 *     way that leaves exactly one of the two with the token to use.
 *
 * Assumed: a refresh the provider answered is stored (latch drains refreshes
 * before it exits; a kill in between loses the token under any protocol that
 * the provider's rotation allows). A destination that is gone for good leaves
 * the source fenced; a person ends that with a new login, which is a new
 * family and not modelled.
 */
module p2_fenced {
  pure val HOSTS = Set("a", "b")
  pure val NONE = 0
  pure val MAX_TOKEN = 5
  pure val MAX_TRANSFERS = 3
  pure val IDS = 1.to(MAX_TRANSFERS)

  type Copy = { role: str, token: int, transfer: int }
  type Transfer = { from: str, token: int, cancelling: bool, decided: str, answered: bool }

  type State = {
    copies: str -> Copy,
    // Begun transfers, by ID. `decided` is the destination's durable record:
    // `open`, `took` or `refused`. An offer is in the network from `begin`,
    // a cancel once `cancelling`, an answer once `answered`.
    transfers: int -> Transfer,
    begun: int,
    newest: int,
    // Per host, the token a refresh under way will store, or NONE.
    refresh: str -> int,
    retired: int,
  }

  var s: State

  pure def other(h: str): str = if (h == "a") "b" else "a"
  pure val EMPTY: Copy = { role: "none", token: NONE, transfer: NONE }
  pure val UNUSED: Transfer = { from: "a", token: NONE, cancelling: false, decided: "open", answered: false }

  action init = s' = {
    copies: Map("a" -> { role: "active", token: 1, transfer: NONE }, "b" -> EMPTY),
    transfers: IDS.mapBy(_ => UNUSED),
    begun: 0,
    newest: 1,
    refresh: HOSTS.mapBy(_ => NONE),
    retired: 0,
  }

  action beginR(h: str): bool = all {
    s.copies.get(h).role == "active",
    s.refresh.get(h) == NONE,
    s.begun < MAX_TRANSFERS,
    val id = s.begun + 1
    val token = s.copies.get(h).token
    s' = {
      ...s,
      begun: id,
      copies: s.copies.set(h, { role: "fenced", token: token, transfer: id }),
      transfers: s.transfers.set(id, { ...UNUSED, from: h, token: token }),
    },
  }
  action begin = { nondet h = HOSTS.oneOf() beginR(h) }

  // The offer of transfer `id` arrives, for the first time or again.
  action offeredR(id: int): bool = all {
    id <= s.begun,
    val t = s.transfers.get(id)
    val dest = other(t.from)
    s' = if (t.decided == "open") {
      ...s,
      copies: s.copies.set(dest, { role: "active", token: t.token, transfer: NONE }),
      transfers: s.transfers.set(id, { ...t, decided: "took", answered: true }),
    } else { ...s, transfers: s.transfers.set(id, { ...t, answered: true }) },
  }
  action offered = { nondet id = IDS.oneOf() offeredR(id) }

  action cancelR(id: int): bool = all {
    id <= s.begun,
    val t = s.transfers.get(id)
    all {
      s.copies.get(t.from).role == "fenced",
      s.copies.get(t.from).transfer == id,
      s' = { ...s, transfers: s.transfers.set(id, { ...t, cancelling: true }) },
    },
  }
  action cancel = { nondet id = IDS.oneOf() cancelR(id) }

  // The cancel of transfer `id` arrives, for the first time or again.
  action cancelledR(id: int): bool = all {
    id <= s.begun,
    s.transfers.get(id).cancelling,
    val t = s.transfers.get(id)
    s' = { ...s, transfers: s.transfers.set(id,
      { ...t, decided: if (t.decided == "open") "refused" else t.decided, answered: true }) },
  }
  action cancelled = { nondet id = IDS.oneOf() cancelledR(id) }

  // The source reads an answer; one for an older transfer does nothing.
  action settledR(id: int): bool = all {
    id <= s.begun,
    val t = s.transfers.get(id)
    val copy = s.copies.get(t.from)
    all {
      t.answered,
      copy.role == "fenced",
      copy.transfer == id,
      s' = { ...s, copies: s.copies.set(t.from,
        if (t.decided == "took") EMPTY
        else { role: "active", token: copy.token, transfer: NONE }) },
    },
  }
  action settled = { nondet id = IDS.oneOf() settledR(id) }

  action askR(h: str): bool = all {
    s.copies.get(h).role == "active",
    s.refresh.get(h) == NONE,
    s.newest < MAX_TOKEN,
    if (s.copies.get(h).token == s.newest)
      s' = { ...s, newest: s.newest + 1, refresh: s.refresh.set(h, s.newest + 1) }
    else
      s' = { ...s, retired: s.retired + 1 },
  }
  action ask = { nondet h = HOSTS.oneOf() askR(h) }

  action storeR(h: str): bool = all {
    s.refresh.get(h) != NONE,
    s' = { ...s, copies: s.copies.set(h, { ...s.copies.get(h), token: s.refresh.get(h) }),
           refresh: s.refresh.set(h, NONE) },
  }
  action store = { nondet h = HOSTS.oneOf() storeR(h) }

  action step = any { begin, offered, cancel, cancelled, settled, ask, store }

  // Safety.

  val oneAuthority = HOSTS.filter(h => s.copies.get(h).role == "active").size() <= 1

  val possession = HOSTS.exists(h => or {
    s.copies.get(h).token == s.newest,
    s.refresh.get(h) == s.newest,
  })

  val neverRetired = s.retired == 0

  val resolvable = HOSTS.forall(h => s.copies.get(h).role == "fenced" implies {
    val t = s.transfers.get(s.copies.get(h).transfer)
    or {
      // Undecided or refused: the source has the newest token to go back to.
      t.decided != "took" and s.copies.get(h).token == s.newest and s.copies.get(other(h)).role != "active",
      // Taken: the destination had it, whatever it did with it since.
      t.decided == "took" and s.copies.get(other(h)).role != "none",
    }
  })

  val SAFETY = and { oneAuthority, possession, neverRetired, resolvable }

  // Observations: states SAFETY constrains, each of which CI requires some
  // trace to reach.
  val undecided = HOSTS.exists(h => s.copies.get(h).role == "fenced"
    and s.transfers.get(s.copies.get(h).transfer).decided == "open")
  val takenUnread = HOSTS.exists(h => s.copies.get(h).role == "fenced"
    and s.transfers.get(s.copies.get(h).transfer).decided == "took" and s.copies.get(h).token < s.newest)
  val calledOff = s.copies.get("a").role == "active" and s.transfers.get(1).decided == "refused"
  val cancelledTooLate = s.transfers.get(1).cancelling and s.transfers.get(1).decided == "took"
  val cameBack = s.begun >= 2 and s.transfers.get(2).from == "b" and s.copies.get("a").role == "active"

  // Scenarios.

  // The reply is lost: the source keeps the token, fenced, while the
  // destination refreshes, and asking again settles it.
  run lostReplyTest =
    init.then(beginR("a")).then(offeredR(1))
      .then(askR("b")).then(storeR("b"))
      .expect(all { takenUnread, SAFETY })
      .then(askR("a").fail())

  run askAgainTest =
    init.then(beginR("a")).then(offeredR(1)).then(askR("b")).then(storeR("b"))
      .then(offeredR(1))
      .expect(s.copies.get("b").token == 2)
      .then(settledR(1))
      .expect(all { s.copies.get("a") == EMPTY, s.copies.get("b").role == "active", SAFETY })

  // The offer is lost: calling it off gives the source its authority back,
  // and the offer arriving late does nothing.
  run cancelTest =
    init.then(beginR("a")).then(cancelR(1)).then(cancelledR(1)).then(settledR(1))
      .expect(all { calledOff, SAFETY })
      .then(offeredR(1))
      .expect(all { s.copies.get("b") == EMPTY, oneAuthority })

  // A cancel that arrives after the offer cannot undo it.
  run cancelTooLateTest =
    init.then(beginR("a")).then(cancelR(1)).then(offeredR(1)).then(cancelledR(1)).then(settledR(1))
      .expect(all { s.copies.get("a") == EMPTY, s.copies.get("b").role == "active", cancelledTooLate, SAFETY })

  // The token comes back, and the first offer arrives once more.
  run comeBackTest =
    init.then(beginR("a")).then(offeredR(1)).then(settledR(1))
      .then(askR("b")).then(storeR("b"))
      .then(beginR("b")).then(offeredR(2)).then(settledR(2))
      .expect(all { cameBack, s.copies.get("a").token == 2, s.copies.get("b") == EMPTY })
      .then(offeredR(1))
      .expect(all { s.copies.get("b") == EMPTY, SAFETY })

  // The token is offered back before the source has read that it was taken.
  run comeBackUnreadTest =
    init.then(beginR("a")).then(offeredR(1)).then(beginR("b"))
      .expect(all { HOSTS.forall(h => s.copies.get(h).role == "fenced"), SAFETY })
      .then(offeredR(2)).then(settledR(2))
      .expect(all { s.copies.get("a").role == "active", s.copies.get("b") == EMPTY, SAFETY })
      .then(settledR(1).fail())

  // A refresh under way holds the transfer back.
  run refreshFirstTest =
    init.then(askR("a")).then(beginR("a").fail())
}
