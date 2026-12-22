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
 * marks the lease revoked. In latch's proxy that is `revoke_lease`
 * signalling the lease and dropping its token, before it purges cached
 * credentials and writes the store; every check after that point refuses.
 * A revoke is one atomic step here because the driver calls `revoke_lease`
 * between steps.
 *
 * Bytes already sent cannot be recalled. The boundary is latch writing a
 * chunk to the client's connection (`fwd`): a chunk written before the
 * revoke is sent, and the client may read it (`got`) after the revoke. What
 * the revoke stops is every write after it: latch cuts each open stream at
 * once, without waiting for the upstream, and a chunk or end the upstream
 * sends afterwards is never written. The client reads what was written,
 * then the cut.
 *
 * At the revoke latch also closes each open stream's connection
 * (`closed`), so the client is not left waiting on a stream the upstream
 * never ends; the driver requires that within its wait of the revoke.
 * A client that never reads (HTTP/1.1) or grants no window (HTTP/2) does
 * not stop this: latch drops that response a second after the revoke (#104).
 * The driver's client always reads, so end-to-end tests cover it.
 *
 * The driver cannot schedule two races here, because it waits for each
 * chunk to reach the client before the next step (spec/p1/README.md): a
 * chunk ready at the same moment as the revoke (#73), and chunks queued for
 * a client that was not reading (#77). Latch's stream loop prefers the
 * revoke, and the response body asks whether the lease is revoked before it
 * yields each queued chunk; unit tests in `pipe/http_proxy/helpers.rs`
 * cover both.
 *
 * The time bound (C5). Latch cuts its own streams at once. A relay host cuts
 * when it applies the revoke entry, which needs the provider channel. While
 * the channel is up but silent (messages lost) the relay host keeps
 * admitting only while its newest heartbeat is fresh: issued no more than
 * TIMEOUT before now. While it is disconnected the relay host admits
 * nothing, as in P6 (`canAdmit` needs `up`). So after a
 * revoke at time T the relay host admits nothing later than T + TIMEOUT,
 * whatever the channel does (`cutBound`). One clock stands for both sides;
 * across machines the bound grows by how far latch's clock runs ahead of the
 * relay host's (SEAM.md C5).
 *
 * Token exchange after revoke is refused at every point it can race:
 *   - asked after the revoke: refused before the provider is called. The
 *     check and the provider call are one step here; in latch the call
 *     races the revoke's purge and loses to it, so a revoke between the
 *     last check and the call stops the call (#78);
 *   - asked before, still waiting at the revoke: latch abandons the call at
 *     the revoke and refuses the request, so nothing is cached and no
 *     request goes upstream; the provider's answer, if any, reaches no one;
 *   - cached before: the revoke purges it, so a later request is refused.
 *
 * Abstractions:
 *   - One agent lease and one revoke. Streams are 1 and 2, each of at most
 *     CHUNKS chunks. One exchange at a time.
 *   - Time is one counter that `tick` advances; TIMEOUT stands for C5's 15
 *     seconds of silence. Heartbeats carry their issue time and may arrive
 *     late, in any order, or never (a disconnect drops what is in flight).
 *   - Every revoke goes through latch's own proxy, which wakes a waiting
 *     exchange. A revoke recorded in the store alone, by another process,
 *     does not wake it: latch sees that one only after the provider answers,
 *     then refuses the request and caches nothing. No trace covers it;
 *     `a_revoke_during_the_exchange_wins` in `oidc/exchange_tests.rs` does.
 *   - The driver compares `s.latch` and `s.cached` (the latter with latch's
 *     credential cache, through `HttpProxyState::oidc_cached`, #74). Every
 *     other field is never compared with the implementation: latch's side
 *     of each stream (`phase`), the relay host, and ghosts such as the time
 *     of the revoke and what was counted then.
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
    // The lease is revoked, both in the proxy and in the store.
    revoked: bool,
    // Each stream as the client sees it: idle, open (headers received),
    // refused (turned away before the upstream), done (clean end read) or
    // cut (the connection ended without the end).
    stream: int -> str,
    // Chunks latch has written to the client's connection on each stream:
    // sent, and not recallable, whether or not the client has read them.
    fwd: int -> int,
    // Chunks the client has read on each stream.
    got: int -> int,
    // Latch closed the stream's connection without writing the end.
    closed: int -> bool,
    // Latch wrote some byte, even part of a chunk, on a stream's connection
    // after the revoke.
    wroteAfterRevoke: bool,
    // Stream requests that reached the upstream.
    streamHits: int,
    // The latest exchange request: idle, waiting (the provider has it),
    // ok (credentials used upstream) or refused (latch's revoke refusal).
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
    // Model only: latch's side of each stream (idle, open, ended once the
    // end is written, cut, refused), and whether credentials are cached.
    phase: int -> str,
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
    // Ghosts: when latch revoked, what had been counted by then, what the
    // upstream sent afterwards, and the relay host's latest admission at or
    // after the revoke.
    revokedAt: int,
    fwdAtRevoke: int -> int,
    gotAtRevoke: int -> int,
    openAtRevoke: Set[int],
    hitsAtRevoke: int,
    callsAtRevoke: int,
    cloudAtRevoke: int,
    // What the upstream sent on a cut stream: a chunk, and its end.
    lateChunk: int -> bool,
    lateEnd: int -> bool,
    // The client read the cut after the upstream's late end.
    endThenCut: int -> bool,
    lateAdmit: int,
    // The relay host admitted after it had cut the lease.
    admittedCut: bool,
    raced: bool,
  }

  // A heartbeat issued this long ago is stale from the start, as in P6.
  pure val LONG_AGO = -TIMEOUT - 1

  pure val INIT: State = {
    latch: {
      revoked: false,
      stream: STREAMS.mapBy(_ => "idle"),
      fwd: STREAMS.mapBy(_ => 0),
      got: STREAMS.mapBy(_ => 0),
      closed: STREAMS.mapBy(_ => false),
      wroteAfterRevoke: false,
      streamHits: 0,
      exchange: "idle",
      stsCalls: 0,
      cloudHits: 0,
    },
    phase: STREAMS.mapBy(_ => "idle"),
    cached: false,
    relay: { up: true, known: 0, head: 0, lastHb: LONG_AGO, cut: false },
    heartbeats: Set(),
    revokeMsg: false,
    rev: 0,
    now: 0,
    faults: 0,
    revokedAt: NONE,
    fwdAtRevoke: STREAMS.mapBy(_ => 0),
    gotAtRevoke: STREAMS.mapBy(_ => 0),
    openAtRevoke: Set(),
    hitsAtRevoke: 0,
    callsAtRevoke: 0,
    cloudAtRevoke: 0,
    lateChunk: STREAMS.mapBy(_ => false),
    lateEnd: STREAMS.mapBy(_ => false),
    endThenCut: STREAMS.mapBy(_ => false),
    lateAdmit: NONE,
    admittedCut: false,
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
      if (revoked)
        s' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "refused") }), phase: s.phase.set(r, "refused") }
      else
        s' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "open"), streamHits: l.streamHits + 1 }),
               phase: s.phase.set(r, "open") },
    }
  action open = { nondet r = STREAMS.oneOf() openR(r) }

  // The upstream sends a chunk and latch writes it to the client's
  // connection. The client has not read it yet.
  action chunkR(r: int): bool =
    val l = s.latch
    all {
      not(revoked),
      s.phase.get(r) == "open",
      l.fwd.get(r) < CHUNKS,
      s' = withLatch(s, { ...l, fwd: l.fwd.set(r, l.fwd.get(r) + 1) }),
    }
  action chunk = { nondet r = STREAMS.oneOf() chunkR(r) }

  // The upstream ends the response and latch writes the end.
  action finishR(r: int): bool = all {
    not(revoked),
    s.phase.get(r) == "open",
    s' = { ...s, phase: s.phase.set(r, "ended") },
  }
  action finish = { nondet r = STREAMS.oneOf() finishR(r) }

  // After the revoke the upstream sends a chunk, or its end, on a stream
  // latch cut: latch writes neither.
  action lateChunkR(r: int): bool = all {
    s.phase.get(r) == "cut",
    not(s.lateChunk.get(r)),
    not(s.lateEnd.get(r)),
    s' = { ...s, lateChunk: s.lateChunk.set(r, true) },
  }
  action lateChunk = { nondet r = STREAMS.oneOf() lateChunkR(r) }
  action lateFinishR(r: int): bool = all {
    s.phase.get(r) == "cut",
    not(s.lateEnd.get(r)),
    s' = { ...s, lateEnd: s.lateEnd.set(r, true) },
  }
  action lateFinish = { nondet r = STREAMS.oneOf() lateFinishR(r) }

  // The client reads the next thing on its connection: a chunk latch wrote,
  // then the end or the cut. Chunks written before the revoke are still read
  // after it. With nothing written yet the read would wait, so it is not
  // taken.
  action readR(r: int): bool =
    val l = s.latch
    all {
      l.stream.get(r) == "open",
      if (l.got.get(r) < l.fwd.get(r))
        s' = withLatch(s, { ...l, got: l.got.set(r, l.got.get(r) + 1) })
      else if (s.phase.get(r) == "ended")
        s' = withLatch(s, { ...l, stream: l.stream.set(r, "done") })
      else all {
        s.phase.get(r) == "cut",
        s' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "cut") }),
               endThenCut: s.endThenCut.set(r, s.lateEnd.get(r)) },
      },
    }
  action read = { nondet r = STREAMS.oneOf() readR(r) }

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

  // The provider answers. Only an exchange still waiting can be answered,
  // and the revoke ends every waiting one, so the lease is not revoked here:
  // latch caches and uses the credentials.
  action answer = {
    val l = s.latch
    all {
      l.exchange == "waiting",
      s' = { ...withLatch(s, { ...l, exchange: "ok", cloudHits: l.cloudHits + 1 }), cached: true },
    }
  }

  // Latch revokes the lease: the linearization point. It cuts every open
  // stream at once, whether or not the upstream sends anything more,
  // abandons an exchange waiting on the provider and refuses its request,
  // purges cached credentials, appends to its revocation log and sends the
  // live revoke if the provider channel is up.
  action revoke = all {
    not(revoked),
    s' = { ...s,
      latch: { ...s.latch, revoked: true,
        exchange: if (s.latch.exchange == "waiting") "refused" else s.latch.exchange,
        closed: STREAMS.mapBy(r => s.latch.closed.get(r) or s.phase.get(r) == "open") },
      raced: s.raced or s.latch.exchange == "waiting",
      phase: STREAMS.mapBy(r => if (s.phase.get(r) == "open") "cut" else s.phase.get(r)),
      cached: false,
      rev: 1,
      revokeMsg: s.relay.up,
      revokedAt: s.now,
      fwdAtRevoke: s.latch.fwd,
      gotAtRevoke: s.latch.got,
      openAtRevoke: STREAMS.filter(r => s.phase.get(r) == "open"),
      hitsAtRevoke: s.latch.streamHits,
      callsAtRevoke: s.latch.stsCalls,
      cloudAtRevoke: s.latch.cloudHits },
  }

  // Relay host (C5, model only).

  action heartbeat = all {
    s.relay.up,
    s' = { ...s, heartbeats: s.heartbeats.union(Set({ t: s.now, n: s.rev })) },
  }

  // As in P6: a heartbeat naming an older position than the newest named is
  // stale and ignored; one naming an entry the relay host has not applied
  // puts it behind; otherwise it refreshes the silence window from its
  // issue time.
  action relayHeartbeatAt(t: int, n: int): bool =
    val hb = { t: t, n: n }
    val r = s.relay
    all {
      s.heartbeats.contains(hb),
      s' = { ...s,
        heartbeats: s.heartbeats.exclude(Set(hb)),
        relay: if (hb.n < r.head) r
               else if (hb.n > r.known) { ...r, head: hb.n }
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
    s' = { ...s, lateAdmit: if (revoked) s.now else s.lateAdmit, admittedCut: s.admittedCut or s.relay.cut },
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
    open, chunk, finish, lateChunk, lateFinish, read, ask, answer, revoke,
    heartbeat, relayHeartbeat, relayRevoke, relaySync, relayAdmit, tick, dropRevoke, disconnect, connect,
  }

  // Safety.

  // Nothing is admitted after the revoke.
  val noAdmitAfterRevoke = revoked implies s.latch.streamHits == s.hitsAtRevoke

  // Latch writes no chunk after the revoke. What it wrote before is sent
  // and may still be read; the client reads nothing latch did not write.
  val noBytesAfterRevoke = not(s.latch.wroteAfterRevoke) and STREAMS.forall(r => and {
    revoked implies s.latch.fwd.get(r) == s.fwdAtRevoke.get(r),
    s.latch.got.get(r) <= s.latch.fwd.get(r),
  })

  // Bounded closure: at the revoke latch cuts every stream that was open and
  // closes its connection, without waiting for the upstream or the client;
  // the client sees the cut once it has read what was written before. No
  // other stream is closed that way.
  val cutAtRevoke = STREAMS.forall(r => and {
    s.latch.closed.get(r) iff s.openAtRevoke.contains(r),
    s.openAtRevoke.contains(r) implies s.phase.get(r) == "cut",
    revoked implies s.phase.get(r) != "open",
  })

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
  // A relay host that has cut the lease admits nothing more on it.
  val cutRefuses = not(s.admittedCut)
  val cutBound = s.lateAdmit != NONE implies s.lateAdmit - s.revokedAt <= TIMEOUT
  // Relay closure: once TIMEOUT has passed since the revoke, the relay host
  // can admit nothing.
  val closedAfterTimeout = revoked and s.now - s.revokedAt > TIMEOUT implies not(canAdmit)

  val SAFETY = and {
    noAdmitAfterRevoke, noBytesAfterRevoke, cutAtRevoke, cutNotDone, noExchangeAfterRevoke,
    appliedCuts, cutRefuses, cutBound, closedAfterTimeout,
  }

  // Observations: states SAFETY constrains, each of which CI requires some
  // trace to reach.
  val streamCut = STREAMS.exists(r => s.latch.stream.get(r) == "cut" and s.latch.got.get(r) > 0)
  // A chunk written before the revoke and read after it, then the cut.
  val readAfterRevoke = STREAMS.exists(r => revoked and s.latch.got.get(r) > s.gotAtRevoke.get(r)
    and s.latch.stream.get(r) == "cut")
  // The upstream ended after the revoke, and the client then read the cut.
  val lateEndCut = STREAMS.exists(r => s.endThenCut.get(r))
  val refusedOpen = STREAMS.exists(r => s.latch.stream.get(r) == "refused")
  val racedExchange = s.raced
  val refusedFromCache = revoked and s.latch.exchange == "refused" and s.cloudAtRevoke > 0
  val lateRelayAdmit = s.lateAdmit > s.revokedAt
  val relayCut = s.relay.cut

  // Scenarios.

  // A chunk written before the revoke is read after it, then the cut; a
  // later chunk from the upstream is never written; a request after the
  // revoke is refused.
  run streamCutTest =
    init
      .then(openR(1)).then(chunkR(1))
      .expect(s.latch.fwd.get(1) == 1 and s.latch.got.get(1) == 0)
      .then(revoke)
      .then(lateChunkR(1)).expect(s.latch.fwd.get(1) == 1)
      .then(readR(1)).expect(s.latch.got.get(1) == 1 and s.latch.stream.get(1) == "open")
      .then(readR(1)).expect(all { s.latch.stream.get(1) == "cut", streamCut, readAfterRevoke })
      .then(openR(2)).expect(all { s.latch.stream.get(2) == "refused", s.latch.streamHits == 1, SAFETY })
      .then(chunkR(1).fail())

  // A silent upstream: the revoke alone cuts the stream.
  run silentCutTest =
    init
      .then(openR(1)).then(revoke).expect(s.latch.closed.get(1) and not(s.latch.closed.get(2)))
      .then(readR(1)).expect(s.latch.stream.get(1) == "cut" and SAFETY)

  // The upstream ends after the revoke: the client still sees the cut.
  run lateEndTest =
    init
      .then(openR(1)).then(chunkR(1)).then(readR(1))
      .then(revoke).then(lateFinishR(1))
      .then(readR(1)).expect(all { s.latch.stream.get(1) == "cut", s.latch.closed.get(1), lateEndCut, SAFETY })
      .then(finishR(1).fail())

  // An end written before the revoke is read after it as a clean end.
  run endBeforeRevokeTest =
    init
      .then(openR(1)).then(chunkR(1)).then(finishR(1))
      .then(revoke).expect(not(s.latch.closed.get(1)))
      .then(readR(1)).then(readR(1)).expect(all { s.latch.stream.get(1) == "done", SAFETY })

  // Exchange waiting at the revoke: abandoned and refused at once, nothing
  // cached, no upstream, and no answer can follow.
  run racedExchangeTest =
    init
      .then(ask).expect(s.latch.exchange == "waiting")
      .then(revoke).expect(all {
        s.latch.exchange == "refused", s.raced, not(s.cached), s.latch.cloudHits == 0,
        s.latch.stsCalls == 1, SAFETY })
      .then(answer.fail())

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
      .then(heartbeat).then(relayHeartbeatAt(0, 0)).expect(canAdmit)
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
      .then(tick).expect(not(canAdmit) and closedAfterTimeout)
      .then(heartbeat).then(relayHeartbeatAt(3, 1)).expect(s.relay.head == 1)
      .then(relaySync).expect(relayCut and SAFETY)
      .then(relayAdmit.fail())

  // A heartbeat older than the newest position named is ignored, as in P6,
  // and the relay host starts with no fresh heartbeat.
  run staleHeartbeatTest =
    init
      .expect(not(canAdmit))
      .then(tick).then(heartbeat)
      .then(revoke).then(dropRevoke)
      .then(heartbeat)
      .then(relayHeartbeatAt(1, 1)).expect(s.relay.head == 1)
      .then(relayHeartbeatAt(1, 0)).expect(s.relay.lastHb == LONG_AGO and not(canAdmit) and SAFETY)
}
