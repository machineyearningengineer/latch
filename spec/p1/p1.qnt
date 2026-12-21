// -*- mode: Bluespec; -*-
/**
 * P1: revoke (docs/SEAM.md, Formal models; PLAN L7).
 *
 * Owner: lane M. Version: 1. Change this model, spec/p1/README.md and the
 * driver that replays it (spec/connect/tests/p1.rs) in the same pull request
 * as any change to the behaviour modelled here.
 *
 * Two parts share one revoke:
 *
 *   latch   latch's own proxy for one agent lease: requests on that lease,
 *           response streams already flowing when the revoke lands, and the
 *           OIDC token exchange that gives the lease cloud credentials. This
 *           part is replayed against the real code: each action below is one
 *           call of the driver, and each field of `s.latch` one field it
 *           observes.
 *   relay   a relay host that hears of the revoke through C5: live revoke
 *           messages, heartbeats and revocation-log sync over the provider
 *           channel. This part is checked in the model only, until lane D1
 *           builds latch's provider side; it uses P6's rules (spec/p6), which
 *           compose the same cut with the action lifecycle.
 *
 * When a revoke takes effect (the linearization point): the moment latch
 * marks the lease revoked. In latch's proxy that is `revoke_lease` signalling
 * the lease and dropping its token, before it purges cached credentials and
 * writes the store; every check after that point refuses. A revoke is one
 * atomic step here because the driver calls `revoke_lease` between steps.
 *
 * Bytes already sent cannot be recalled. A chunk the client received before
 * the revoke stays received (`got` never falls). What the revoke stops is
 * every byte after it: a chunk the upstream sends after the revoke never
 * reaches the client, which gets the cut instead.
 *
 * The time bound (C5). Latch cuts its own streams at once. A relay host cuts
 * when it applies the revoke entry, which needs the provider channel. While
 * the channel is down the relay host keeps admitting only while its newest
 * heartbeat is fresh: issued no more than TIMEOUT before now. So after a
 * revoke at time T the relay host admits nothing later than T + TIMEOUT,
 * whatever the channel does (`cutBound`). One clock stands for both sides;
 * across machines the bound grows by how far latch's clock runs ahead of the
 * relay host's (SEAM.md C5).
 *
 * Token exchange after revoke is refused at every point it can race:
 *   - asked after the revoke: refused before the provider is called;
 *   - asked before, answered after: the answer is dropped, nothing is
 *     cached and no request goes upstream with it;
 *   - cached before: the revoke purges it, so a later request is refused.
 *
 * Abstractions:
 *   - One agent lease and one revoke. Streams are 1 and 2, each of at most
 *     CHUNKS chunks. One exchange at a time.
 *   - Time is one counter that `tick` advances; TIMEOUT stands for C5's 15
 *     seconds of silence. Heartbeats carry their issue time and may arrive
 *     late, in any order, or never (a disconnect drops what is in flight).
 *   - Ghost fields (never compared with the implementation) live outside
 *     `s.latch`: `cached`, the time of the revoke and what was counted then.
 *
 * Checks (spec/p1/README.md): `quint test` runs the scenarios below, `quint
 * run --invariant SAFETY` checks random traces, each observation must be
 * reached under SAFETY, spec/p1/mutants.mjs must be caught, and the driver
 * replays random traces against latch. Bounded checks prove nothing past
 * their bounds, or that the code refines the model beyond the traces
 * replayed. Liveness (a cut stream eventually closes) is not checked.
 */
module p1 {
  // Bounds.
  pure val STREAMS = Set(1, 2)
  pure val CHUNKS = 2
  pure val TIMEOUT = 2
  pure val MAX_TIME = 6
  pure val MAX_FAULTS = 2
  pure val NONE = -1
  pure val TIMES = 0.to(MAX_TIME)

  // What the driver observes of latch, field for field.
  type Latch = {
    // The lease is revoked.
    revoked: bool,
    // Each stream: idle, open (response flowing), done, refused (never
    // reached the upstream) or cut (ended by the revoke).
    stream: int -> str,
    // Chunks the client received on each stream.
    got: int -> int,
    // Stream requests that reached the upstream.
    streamHits: int,
    // The latest exchange request: idle, waiting (the provider has it),
    // ok (credentials used upstream) or refused.
    exchange: str,
    // Calls the token provider received.
    stsCalls: int,
    // Requests that reached the cloud upstream with exchanged credentials.
    cloudHits: int,
  }

  type Relay = {
    // The provider channel is connected.
    up: bool,
    // Revocation log positions (C5): last entry applied, highest named.
    known: int,
    head: int,
    // Issue time of the newest heartbeat accepted.
    lastHb: int,
    // The relay host has applied the lease's revoke entry.
    cut: bool,
  }

  type State = {
    latch: Latch,
    // Model only.
    cached: bool,
    relay: Relay,
    // Heartbeats in flight, by issue time, with the log position they name.
    heartbeats: Set[{ t: int, n: int }],
    // The live revoke message is in flight.
    revokeMsg: bool,
    // Latch's revocation log length: 0, or 1 once the lease is revoked.
    rev: int,
    now: int,
    faults: int,
    // Ghosts: when latch revoked, what had been counted by then, and the
    // relay host's latest admission at or after it.
    revokedAt: int,
    gotAtRevoke: int -> int,
    openAtRevoke: Set[int],
    hitsAtRevoke: int,
    callsAtRevoke: int,
    cloudAtRevoke: int,
    lateAdmit: int,
    raced: bool,
  }

  pure val INIT: State = {
    latch: {
      revoked: false,
      stream: STREAMS.mapBy(_ => "idle"),
      got: STREAMS.mapBy(_ => 0),
      streamHits: 0,
      exchange: "idle",
      stsCalls: 0,
      cloudHits: 0,
    },
    cached: false,
    relay: { up: true, known: 0, head: 0, lastHb: 0, cut: false },
    heartbeats: Set(),
    revokeMsg: false,
    rev: 0,
    now: 0,
    faults: 0,
    revokedAt: NONE,
    gotAtRevoke: STREAMS.mapBy(_ => 0),
    openAtRevoke: Set(),
    hitsAtRevoke: 0,
    callsAtRevoke: 0,
    cloudAtRevoke: 0,
    lateAdmit: NONE,
    raced: false,
  }

  var s: State

  pure def max(a: int, b: int): int = if (a > b) a else b

  val revoked = s.latch.revoked
  val fresh = s.now - s.relay.lastHb <= TIMEOUT
  val synced = s.relay.known == s.relay.head
  val canAdmit = s.relay.up and synced and fresh and not(s.relay.cut)

  pure def withLatch(st: State, l: Latch): State = { ...st, latch: l }

  action init = s' = INIT

  // Latch: requests on the lease.

  // A request opens a stream. Admission asks whether the lease is revoked:
  // after the revoke it is refused and never reaches the upstream.
  action openR(r: int): bool =
    val l = s.latch
    all {
      l.stream.get(r) == "idle",
      s' = withLatch(s,
        if (revoked) { ...l, stream: l.stream.set(r, "refused") }
        else { ...l, stream: l.stream.set(r, "open"), streamHits: l.streamHits + 1 }),
    }
  action open = { nondet r = STREAMS.oneOf() openR(r) }

  // The upstream sends a chunk and the client receives it.
  action chunkR(r: int): bool =
    val l = s.latch
    all {
      not(revoked),
      l.stream.get(r) == "open",
      l.got.get(r) < CHUNKS,
      s' = withLatch(s, { ...l, got: l.got.set(r, l.got.get(r) + 1) }),
    }
  action chunk = { nondet r = STREAMS.oneOf() chunkR(r) }

  // The upstream ends the response and the client sees the end.
  action finishR(r: int): bool =
    val l = s.latch
    all {
      not(revoked),
      l.stream.get(r) == "open",
      s' = withLatch(s, { ...l, stream: l.stream.set(r, "done") }),
    }
  action finish = { nondet r = STREAMS.oneOf() finishR(r) }

  // After the revoke the upstream sends another chunk: the client gets the
  // cut, never the chunk.
  action lateChunkR(r: int): bool =
    val l = s.latch
    all {
      revoked,
      l.stream.get(r) == "open",
      s' = withLatch(s, { ...l, stream: l.stream.set(r, "cut") }),
    }
  action lateChunk = { nondet r = STREAMS.oneOf() lateChunkR(r) }

  // Latch: the OIDC exchange.

  // A request on the cloud route. Latch asks whether the lease is revoked
  // first, then uses cached credentials, else calls the provider and waits.
  action ask = {
    val l = s.latch
    all {
      l.exchange != "waiting",
      if (revoked) s' = withLatch(s, { ...l, exchange: "refused" })
      else if (s.cached) s' = withLatch(s, { ...l, exchange: "ok", cloudHits: l.cloudHits + 1 })
      else s' = withLatch(s, { ...l, exchange: "waiting", stsCalls: l.stsCalls + 1 }),
    }
  }

  // The provider answers. Latch asks again whether the lease is revoked, and
  // caches and uses the credentials only if not.
  action answer = {
    val l = s.latch
    all {
      l.exchange == "waiting",
      if (revoked) s' = { ...withLatch(s, { ...l, exchange: "refused" }), raced: true }
      else s' = { ...withLatch(s, { ...l, exchange: "ok", cloudHits: l.cloudHits + 1 }), cached: true },
    }
  }

  // Latch revokes the lease: the linearization point. It purges cached
  // credentials, appends to its revocation log and sends the live revoke if
  // the provider channel is up.
  action revoke = all {
    not(revoked),
    s' = { ...s,
      latch: { ...s.latch, revoked: true },
      cached: false,
      rev: 1,
      revokeMsg: s.relay.up,
      revokedAt: s.now,
      gotAtRevoke: s.latch.got,
      openAtRevoke: STREAMS.filter(r => s.latch.stream.get(r) == "open"),
      hitsAtRevoke: s.latch.streamHits,
      callsAtRevoke: s.latch.stsCalls,
      cloudAtRevoke: s.latch.cloudHits },
  }

  // Relay host (C5, model only).

  action heartbeat = all {
    s.relay.up,
    s' = { ...s, heartbeats: s.heartbeats.union(Set({ t: s.now, n: s.rev })) },
  }

  // A heartbeat naming an entry the relay host has not applied puts it
  // behind; otherwise it refreshes the silence window from its issue time.
  action relayHeartbeatAt(t: int, n: int): bool =
    val hb = { t: t, n: n }
    val r = s.relay
    all {
      s.heartbeats.contains(hb),
      s' = { ...s,
        heartbeats: s.heartbeats.exclude(Set(hb)),
        relay: if (hb.n > r.known) { ...r, head: max(r.head, hb.n) }
               else { ...r, lastHb: max(r.lastHb, hb.t) } },
    }
  action relayHeartbeat = {
    nondet t = TIMES.oneOf()
    nondet n = Set(0, 1).oneOf()
    relayHeartbeatAt(t, n)
  }

  action relayRevoke = all {
    s.revokeMsg,
    s' = { ...s, revokeMsg: false,
      relay: { ...s.relay, known: 1, head: max(s.relay.head, 1), cut: true } },
  }

  // revocation_sync and its answer: the relay host applies what it missed.
  action relaySync = all {
    s.relay.up,
    s.relay.known < s.relay.head,
    s' = { ...s, relay: { ...s.relay, known: s.rev, head: s.rev, cut: s.relay.cut or s.rev == 1 } },
  }

  // The relay host admits something that needs a provider decision.
  action relayAdmit = all {
    canAdmit,
    s' = { ...s, lateAdmit: if (revoked) s.now else s.lateAdmit },
  }

  action tick = all {
    s.now < MAX_TIME,
    s' = { ...s, now: s.now + 1 },
  }

  // The live revoke message is lost while the channel stays up.
  action dropRevoke = all {
    s.revokeMsg,
    s.faults < MAX_FAULTS,
    s' = { ...s, revokeMsg: false, faults: s.faults + 1 },
  }

  action disconnect = all {
    s.relay.up,
    s.faults < MAX_FAULTS,
    s' = { ...s, relay: { ...s.relay, up: false }, heartbeats: Set(), revokeMsg: false,
      faults: s.faults + 1 },
  }

  // The handshake's welcome names latch's latest revocation position.
  action connect = all {
    not(s.relay.up),
    s' = { ...s, relay: { ...s.relay, up: true, head: max(s.relay.head, s.rev) } },
  }

  action step = any {
    open, chunk, finish, lateChunk, ask, answer, revoke,
    heartbeat, relayHeartbeat, relayRevoke, relaySync, relayAdmit, tick, dropRevoke, disconnect, connect,
  }

  // Safety.

  // Nothing is admitted after the revoke.
  val noAdmitAfterRevoke = revoked implies s.latch.streamHits == s.hitsAtRevoke

  // No chunk reaches the client after the revoke, and none received is lost.
  val noBytesAfterRevoke = STREAMS.forall(r =>
    revoked implies s.latch.got.get(r) == s.gotAtRevoke.get(r))

  // A stream open at the revoke ends cut, never done: the client never sees
  // a clean end it could take for a complete response.
  val cutNotDone = s.openAtRevoke.forall(r => s.latch.stream.get(r) != "done")

  // No provider call and no credentialed request after the revoke, and no
  // credentials kept.
  val noExchangeAfterRevoke = revoked implies and {
    s.latch.stsCalls == s.callsAtRevoke,
    s.latch.cloudHits == s.cloudAtRevoke,
    not(s.cached),
  }

  // C5: a relay host that applied the entry has cut, and nothing is admitted
  // later than TIMEOUT after the revoke, however the channel behaves.
  val appliedCuts = s.relay.known >= 1 implies s.relay.cut
  val cutBound = s.lateAdmit != NONE implies s.lateAdmit - s.revokedAt <= TIMEOUT

  val SAFETY = and {
    noAdmitAfterRevoke, noBytesAfterRevoke, cutNotDone, noExchangeAfterRevoke,
    appliedCuts, cutBound,
  }

  // Observations: states SAFETY constrains, each of which CI requires some
  // trace to reach.
  val streamCut = STREAMS.exists(r => s.latch.stream.get(r) == "cut" and s.latch.got.get(r) > 0)
  val refusedOpen = STREAMS.exists(r => s.latch.stream.get(r) == "refused")
  val racedExchange = s.raced
  val refusedFromCache = revoked and s.latch.exchange == "refused" and s.cloudAtRevoke > 0
  val lateRelayAdmit = s.lateAdmit > s.revokedAt
  val relayCut = s.relay.cut

  // Scenarios.

  // A stream mid-response when the revoke lands keeps what it received and
  // gets the cut for the next chunk; a request after the revoke is refused.
  run streamCutTest =
    init
      .then(openR(1)).then(chunkR(1))
      .then(revoke)
      .then(lateChunkR(1)).expect(all { s.latch.stream.get(1) == "cut", s.latch.got.get(1) == 1, streamCut })
      .then(openR(2)).expect(all { s.latch.stream.get(2) == "refused", s.latch.streamHits == 1, SAFETY })
      .then(chunkR(1).fail())

  // Exchange answered after the revoke: refused, nothing cached, no upstream.
  run racedExchangeTest =
    init
      .then(ask).expect(s.latch.exchange == "waiting")
      .then(revoke)
      .then(answer).expect(all {
        s.latch.exchange == "refused", not(s.cached), s.latch.cloudHits == 0, s.latch.stsCalls == 1, SAFETY })

  // Credentials cached before the revoke are not used after it.
  run cachedExchangeTest =
    init
      .then(ask).then(answer).expect(s.cached and s.latch.cloudHits == 1)
      .then(ask).expect(s.latch.cloudHits == 2 and s.latch.stsCalls == 1)
      .then(revoke)
      .then(ask).expect(all {
        s.latch.exchange == "refused", s.latch.stsCalls == 1, s.latch.cloudHits == 2, refusedFromCache, SAFETY })

  // A disconnect drops the revoke in flight; the relay host admits nothing
  // while down, and the welcome on reconnecting puts it behind until it syncs,
  // which cuts.
  run partitionTest =
    init
      .then(heartbeat).then(relayHeartbeatAt(0, 0))
      .then(revoke).expect(s.revokeMsg)
      .then(disconnect).expect(not(s.revokeMsg) and not(canAdmit))
      .then(connect).expect(s.relay.head == 1 and not(canAdmit))
      .then(relaySync).expect(s.relay.cut and SAFETY)

  // The revoke message is lost on a live channel. The relay host admits while
  // its newest heartbeat is fresh, and no later than TIMEOUT after the
  // revoke: a heartbeat issued before the revoke and delivered late counts
  // from its issue time, and one issued after names the entry and puts the
  // relay host behind.
  run lostRevokeTest =
    init
      .then(heartbeat)
      .then(revoke).then(dropRevoke)
      .then(tick).then(tick)
      .then(relayHeartbeatAt(0, 0)).expect(s.relay.lastHb == 0)
      .then(relayAdmit).expect(all { s.lateAdmit == 2, lateRelayAdmit, SAFETY })
      .then(tick).expect(not(canAdmit))
      .then(heartbeat).then(relayHeartbeatAt(3, 1)).expect(s.relay.head == 1)
      .then(relaySync).expect(relayCut and SAFETY)
      .then(relayAdmit.fail())
}
