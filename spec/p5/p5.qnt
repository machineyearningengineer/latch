// -*- mode: Bluespec; -*-
/**
 * P5: login custody (docs/SEAM.md C2, D1 and D2). How a login jar moves from
 * the person's browser extension to the relay host, and how membership,
 * revoke, deletion, logout and the sync switch constrain it.
 *
 * Owner: lane S3. Version: 1. Change this model, spec/p5/README.md and the
 * drivers that replay it in the same pull request as any change to the
 * behaviour modelled here (SEAM.md, Formal models). The agent passkey's
 * one-assertion window is the second P5 model, passkey.qnt.
 *
 * Processes:
 *   devices  two extensions, each in one of the person's browsers. A device
 *            pairs with the relay host, signs every message with its device
 *            key and keeps an offline queue. Its key ID is kid(d, gen): a
 *            re-pairing is a new key (device key rotation).
 *   host     the relay host for one Identity: the sync switch and its strict
 *            lock, its sealing key generation, the site's epoch and
 *            selection, the stored jar and the browser's session for the
 *            site, the membership it has applied and the provider's
 *            revocation log position (C5).
 *   provider latch's Hub, or Relay's built-in provider: member grants and the
 *            revocation log. It never receives a jar: no frame to it carries
 *            one (the PMsg type below has no session field).
 *   site     the website: which session tokens it accepts now.
 *
 * Abstractions:
 *   - One site, with a checked-in recipe. A jar's `recipe` field is false
 *     when the extension used a recipe version the host does not have (or a
 *     site with none); the host must refuse it.
 *   - A session is a token. A jar carries the token of the device browser's
 *     session; the host's browser holds a token; the site accepts the tokens
 *     in `valid`. A copy shares its token, so the site invalidating it
 *     (logout, rotation) invalidates every copy.
 *   - The revocation log sync of C5 is one atomic `pull`; P6 checks the
 *     paging protocol. A heartbeat names the log's head when issued and
 *     counts from its issue time, as in P6. Membership changes ride that
 *     log: a member grant admits a key, and a `device` revoke removes it for
 *     good. The membership epoch is the log position the host has applied.
 *   - Time is one counter (`now`) for every process. QMAX stands for the 24
 *     hour offline queue limit and TIMEOUT for C5's 15 seconds of silence.
 *   - Extension-to-host transport is a lossy, reordering set of signed
 *     frames, which an attacker may replay (`replay`). A contact (the
 *     extension reading the host's sync state) is atomic.
 *   - A device whose key the provider revoked is treated as stolen: it keeps
 *     its key and may send a jar with any fields (`rogueJar`).
 *   - Member devices are honest: they follow the extension rules below.
 *     Every host-side rule holds whatever an extension does; the rules
 *     marked "extension" are F1's obligations, checked by the device
 *     invariants.
 *
 * Ghost fields (never compared with an implementation): a jar's `dels` (how
 * many deletions the host had made when it was exported) and `lo` (how many
 * logouts its device had made), a session slot's `del` and `lo` copied from
 * its jar, `imports`, `taken`, `loSeen`, `selDel`, `jarOk`, and the
 * flags `loadedOff` and `clobbered`.
 *
 * Decisions this model makes where the prose was silent (SEAM.md records
 * them):
 *   - Sync messages are one-way, extension to host. The host never sends a
 *     jar anywhere; an extension learns the host's state (switch, sealing
 *     key, site epoch, membership) from the host's signed reply.
 *   - A device becomes a member only through pairing with the relay host and
 *     the provider's member grant for that key. Removal is a `device` revoke
 *     in the revocation log and is permanent for that key; a late grant
 *     never undoes it. Re-pairing makes a new key.
 *   - The host accepts a sync message only while it could admit an agent
 *     operation: provider channel up, revocation log synced, heartbeat
 *     fresh. So a removed device's jar is accepted at most TIMEOUT after the
 *     removal, however the channel behaves (P1's bound).
 *   - Every message carries a per-key sequence number. The host records it
 *     for every message that passes the key check, whatever the outcome, and
 *     refuses one not above the last; an extension signs each send afresh.
 *   - A jar names the host sealing key generation, the site epoch and the
 *     recipe version it was made under, and its export time. The host
 *     refuses a retired sealing key (it destroyed it at rotation), another
 *     site epoch, an unknown recipe and an export older than QMAX.
 *   - Deleting a site (on the host or from an extension) is a tombstone: the
 *     host bumps the site epoch, deletes the stored jar and a browser
 *     session that came from sync, and refuses the site until a member
 *     re-selects it under the new epoch. An extension that sees a new epoch
 *     at contact drops its queued jars and its selection.
 *   - Logout on a device is sent to the host. The host deletes the stored
 *     jar and the browser session if they came from that device, and leaves
 *     a session from another device or a live sign-in. Per-key sequence
 *     numbers order a logout after every jar the device sent before it; the
 *     extension drops queued jars when the person logs out.
 *   - An import never replaces a valid browser session unless the jar says
 *     the person asked (`replace`). One import at a time per site; it is
 *     checked with the recipe's logged-in check, then committed or rolled
 *     back to the previous jar and session; a restart mid-import rolls back.
 *   - `sync = off` refuses every jar, select and delete; logouts still apply
 *     because they only remove. The strict lock forces off and nothing in
 *     the model turns it back on.
 *
 * Checks (spec/p5/README.md): `quint test` runs every scenario below,
 * `quint run --invariant SAFETY` checks random traces, each observation must
 * be reached by a trace that also satisfies SAFETY, and `quint verify`
 * checks every trace of up to 3 steps from each bounded window. Bounded
 * checks prove nothing past their bounds. Liveness (a jar eventually
 * arrives, a partition heals) is not checked.
 */
module p5 {
  // Bounds.
  pure val DEVICES = Set(1, 2)
  pure val MAX_GEN = 2
  pure val MAX_HK = 2
  pure val MAX_DEL = 2
  pure val MAX_TIME = 7
  pure val TIMEOUT = 2
  pure val QMAX = 3
  pure val MAX_FAULTS = 4
  pure val NONE = -1
  pure val LONG_AGO = -100
  // A browser session the person made by signing in on the host.
  pure val LIVE = 9

  // A device's key ID: re-pairing device d makes generation gen + 1.
  pure def kid(d: int, gen: int): int = d * 10 + gen
  pure val KIDS = Set(11, 12, 21, 22)

  // A frame from an extension to the relay host: jar, logout, select or
  // delete. epoch is the site epoch the extension knew. For a jar: hk the
  // sealing key generation, recipe whether the host has its recipe version,
  // t its export time, tok the session inside it and replace whether the
  // person asked to replace a valid session. dels and lo are ghost fields.
  type Msg = {
    kind: str, d: int, gen: int, seq: int, epoch: int, hk: int, recipe: bool,
    t: int, tok: int, replace: bool, dels: int, lo: int,
  }

  // A frame from the provider: grant(k), revoke(n, k) or heartbeat(n, t).
  type PMsg = { kind: str, n: int, k: int, t: int }

  // A session: in the host's browser, or the stored jar. src is the device
  // whose jar it came from, LIVE, or 0 for none.
  type Slot = { tok: int, src: int, del: int, lo: int }
  pure val EMPTY: Slot = { tok: 0, src: 0, del: 0, lo: 0 }

  type Device = {
    gen: int,
    // Holds a key it believes is paired. False once it learns of removal.
    paired: bool,
    removed: bool,
    online: bool,
    // The device browser's session token, 0 when signed out.
    tok: int,
    seq: int,
    selected: bool,
    // The host state it read at its last contact.
    contacted: bool,
    syncOn: bool,
    hk: int,
    epoch: int,
    queue: Set[Msg],
    logouts: int,
  }

  type Host = {
    up: bool,
    syncOn: bool,
    locked: bool,
    hk: int,
    epoch: int,
    selected: bool,
    jar: Slot,
    brw: Slot,
    checking: bool,
    prevJar: Slot,
    prevBrw: Slot,
    // Keys that completed pairing here, keys the provider granted, keys
    // whose revoke the host applied.
    paired: Set[int],
    grants: Set[int],
    revoked: Set[int],
    lastSeq: int -> int,
    // The last revocation entry applied, the highest any provider frame
    // named, and the newest counted heartbeat's issue time.
    known: int,
    head: int,
    lastHb: int,
  }

  type Provider = {
    rev: int,
    log: int -> int,
    requested: Set[int],
    granted: Set[int],
    revokedSeq: int -> int,
    revokedAt: int -> int,
  }

  type Imp = { k: int, at: int, t: int, hk: int, hostHk: int, recipe: bool, head: int }

  type State = {
    dev: int -> Device,
    host: Host,
    provider: Provider,
    valid: Set[int],
    nextTok: int,
    now: int,
    toHost: Set[Msg],
    toHostP: Set[PMsg],
    // Every frame an extension sent, for replay.
    wire: Set[Msg],
    // Ghosts.
    dels: int,
    loSeen: int -> int,
    selDel: int,
    jarOk: bool,
    prevOk: bool,
    imports: Set[Imp],
    // The highest sequence number that took effect, per key, and whether a
    // frame took effect at or below it.
    taken: int -> int,
    reordered: bool,
    loadedOff: bool,
    clobbered: bool,
    rolledBack: bool,
    kept: bool,
    faults: int,
    budget: int,
  }

  // The step taken, for a driver that replays traces.
  type Act = { kind: str, d: int, arg: str, m: Msg, p: PMsg }

  pure val NOMSG: Msg = {
    kind: "", d: 0, gen: 0, seq: 0, epoch: 0, hk: 0, recipe: false,
    t: 0, tok: 0, replace: false, dels: 0, lo: 0,
  }
  pure val NOPMSG: PMsg = { kind: "", n: 0, k: 0, t: 0 }
  pure def mk(kind: str, d: int, arg: str): Act = { kind: kind, d: d, arg: arg, m: NOMSG, p: NOPMSG }
  pure def mkm(kind: str, m: Msg, arg: str): Act = { kind: kind, d: m.d, arg: arg, m: m, p: NOPMSG }
  pure def mkp(kind: str, p: PMsg): Act = { kind: kind, d: 0, arg: "", m: NOMSG, p: p }
  pure def max(a: int, b: int): int = if (a > b) a else b

  pure val DEV0: Device = {
    gen: 0, paired: false, removed: false, online: true, tok: 0, seq: 0, selected: false,
    contacted: false, syncOn: false, hk: 0, epoch: 0, queue: Set(), logouts: 0,
  }

  // Device 1 is paired, granted and has selected the site; device 2 has not
  // paired yet. Nobody is signed in.
  pure val INIT: State = {
    dev: Map(
      1 -> { ...DEV0, gen: 1, paired: true, selected: true, contacted: true, syncOn: true, hk: 1 },
      2 -> DEV0),
    host: {
      up: true, syncOn: true, locked: false, hk: 1, epoch: 0, selected: true,
      jar: EMPTY, brw: EMPTY, checking: false, prevJar: EMPTY, prevBrw: EMPTY,
      paired: Set(11), grants: Set(11), revoked: Set(),
      lastSeq: KIDS.mapBy(_ => 0),
      known: 0, head: 0, lastHb: 0,
    },
    provider: {
      rev: 0, log: Map(), requested: Set(11), granted: Set(11),
      revokedSeq: KIDS.mapBy(_ => NONE), revokedAt: KIDS.mapBy(_ => NONE),
    },
    valid: Set(),
    nextTok: 1,
    now: 0,
    toHost: Set(),
    toHostP: Set(),
    wire: Set(),
    dels: 0,
    loSeen: DEVICES.mapBy(_ => 0),
    selDel: 0,
    jarOk: true,
    prevOk: true,
    imports: Set(),
    taken: KIDS.mapBy(_ => 0),
    reordered: false,
    loadedOff: false,
    clobbered: false,
    rolledBack: false,
    kept: false,
    faults: 0,
    budget: MAX_FAULTS,
  }

  var s: State
  var act: Act

  // Helpers.

  val h = s.host
  val synced = h.known == h.head
  val fresh = s.now - h.lastHb <= TIMEOUT
  // The host could admit an agent operation now (C5), so it may judge
  // membership.
  val current = h.up and synced and fresh
  val canFault = s.faults < s.budget
  def isValid(tok: int): bool = tok != 0 and s.valid.contains(tok)
  def member(k: int): bool = h.grants.contains(k) and not(h.revoked.contains(k))
  def setDev(d: int, dv: Device): int -> Device = s.dev.set(d, dv)

  action init = all { s' = INIT, act' = mk("init", 0, "") }
  // Scenarios script their faults, so they get a larger budget.
  action begin = all { s' = { ...INIT, budget: 10 }, act' = mk("init", 0, "") }

  // The site.

  // A browser signs in: the site issues a new session.
  pure def signIn(st: State): (State, int) =
    ({ ...st, valid: st.valid.union(Set(st.nextTok)), nextTok: st.nextTok + 1 }, st.nextTok)

  // Extensions.

  action login(d: int): bool =
    val dv = s.dev.get(d)
    val r = signIn(s)
    all {
      s' = { ...r._1, dev: setDev(d, { ...dv, tok: r._2 }) },
      act' = mk("login", d, ""),
    }

  // The site rotates the device's session: a new token, the old one dead
  // everywhere it was copied (concurrent session rotation).
  action deviceRotate(d: int): bool =
    val dv = s.dev.get(d)
    val r = signIn(s)
    all {
      isValid(dv.tok),
      s' = { ...r._1, valid: r._1.valid.exclude(Set(dv.tok)), dev: setDev(d, { ...dv, tok: r._2 }) },
      act' = mk("deviceRotate", d, ""),
    }

  // The person signs out in the device's browser. The site may or may not
  // end the session on its side. Extension: queue a logout and drop queued
  // jars, which hold the session just ended.
  action deviceLogout(d: int, serverSide: bool): bool =
    val dv = s.dev.get(d)
    val lo = dv.logouts + 1
    val m = { ...NOMSG, kind: "logout", d: d, gen: dv.gen, epoch: dv.epoch, lo: lo, dels: s.dels }
    all {
      dv.tok != 0,
      s' = { ...s,
        valid: if (serverSide) s.valid.exclude(Set(dv.tok)) else s.valid,
        dev: setDev(d, { ...dv, tok: 0, logouts: lo,
          queue: if (dv.paired and dv.contacted) dv.queue.filter(q => q.kind != "jar").union(Set(m)) else dv.queue }) },
      act' = mk("deviceLogout", d, if (serverSide) "server" else "local"),
    }

  // Extension: export the session into a jar sealed to the host key it
  // knows, under the site epoch it knows. The newest jar replaces a queued
  // one. `recipe` false stands for a recipe version the host lacks.
  action exportJar(d: int, replace: bool, recipe: bool): bool =
    val dv = s.dev.get(d)
    val m = { ...NOMSG, kind: "jar", d: d, gen: dv.gen, epoch: dv.epoch, hk: dv.hk, recipe: recipe,
      t: s.now, tok: dv.tok, replace: replace, dels: s.dels, lo: dv.logouts }
    all {
      dv.paired, dv.contacted, dv.syncOn, dv.selected, dv.tok != 0,
      s' = { ...s, dev: setDev(d, { ...dv, queue: dv.queue.filter(q => q.kind != "jar").union(Set(m)) }) },
      act' = mk("exportJar", d, if (replace) "replace" else if (recipe) "keep" else "unknown-recipe"),
    }

  // Extension: the person selects the site for sync on this device.
  action selectSite(d: int): bool =
    val dv = s.dev.get(d)
    val m = { ...NOMSG, kind: "select", d: d, gen: dv.gen, epoch: dv.epoch, dels: s.dels }
    all {
      dv.paired, dv.contacted, dv.syncOn, not(dv.selected),
      s' = { ...s, dev: setDev(d, { ...dv, selected: true, queue: dv.queue.union(Set(m)) }) },
      act' = mk("selectSite", d, ""),
    }

  // Extension: the person deletes the site from sync.
  action deleteFrom(d: int): bool =
    val dv = s.dev.get(d)
    val m = { ...NOMSG, kind: "delete", d: d, gen: dv.gen, epoch: dv.epoch, dels: s.dels }
    all {
      dv.paired, dv.contacted, dv.syncOn, dv.selected,
      canFault,
      s' = faulted({ ...s, dev: setDev(d, { ...dv, selected: false,
        queue: dv.queue.filter(q => q.kind != "jar").union(Set(m)) }) }),
      act' = mk("deleteFrom", d, ""),
    }

  // Extension: sign a queued frame with the next sequence number and send it.
  // Extension: a jar older than QMAX is dropped, never sent.
  action send(d: int, m: Msg): bool =
    val dv = s.dev.get(d)
    val f = { ...m, seq: dv.seq + 1 }
    all {
      dv.online, dv.paired, dv.queue.contains(m),
      m.kind != "jar" or s.now - m.t <= QMAX,
      s' = { ...s,
        dev: setDev(d, { ...dv, seq: dv.seq + 1, queue: dv.queue.exclude(Set(m)) }),
        toHost: s.toHost.union(Set(f)),
        wire: s.wire.union(Set(f)) },
      act' = mkm("send", f, ""),
    }

  action dropOld(d: int, m: Msg): bool =
    val dv = s.dev.get(d)
    all {
      dv.queue.contains(m), m.kind == "jar", s.now - m.t > QMAX,
      s' = { ...s, dev: setDev(d, { ...dv, queue: dv.queue.exclude(Set(m)) }) },
      act' = mkm("dropOld", m, ""),
    }

  // Extension: read the host's signed sync state. A removed device wipes its
  // queue and stops. Otherwise it learns the switch, the sealing key and the
  // site epoch; a new epoch means the site was deleted since, so it drops
  // its selection; it drops queued jars the host would refuse.
  action contact(d: int): bool =
    val dv = s.dev.get(d)
    val k = kid(d, dv.gen)
    val gone = h.revoked.contains(k)
    val deleted = dv.contacted and h.epoch != dv.epoch
    all {
      dv.online, dv.paired,
      s' = { ...s, dev: setDev(d,
        if (gone) { ...dv, paired: false, removed: true, selected: false, queue: Set() }
        else { ...dv, contacted: true, syncOn: h.syncOn, hk: h.hk, epoch: h.epoch,
          selected: dv.selected and not(deleted) and h.syncOn,
          queue: if (deleted) dv.queue.filter(q => q.kind == "logout") else dv.queue.filter(q => q.kind != "jar" or (h.syncOn and q.hk == h.hk and q.epoch == h.epoch)) }) },
      act' = mk("contact", d, if (gone) "removed" else ""),
    }

  // Pairing (SPAKE2+, C1) with the relay host makes a new device key; the
  // host asks the provider to admit it.
  action pair(d: int): bool =
    val dv = s.dev.get(d)
    val k = kid(d, dv.gen + 1)
    all {
      not(dv.paired), dv.online, dv.gen < MAX_GEN,
      s' = { ...s,
        dev: setDev(d, { ...DEV0, gen: dv.gen + 1, paired: true, online: true, tok: dv.tok, logouts: dv.logouts }),
        host: { ...h, paired: h.paired.union(Set(k)) },
        provider: { ...s.provider, requested: s.provider.requested.union(Set(k)) } },
      act' = mk("pair", d, ""),
    }

  // The relay host.

  // Roll an unfinished import back to the previous jar and session. A
  // previous session the site has since ended is not restored: the person
  // signs in live.
  def rollback(st: State): State =
    { ...st,
      host: { ...st.host, checking: false, jar: st.host.prevJar,
        brw: if (isValid(st.host.prevBrw.tok)) st.host.prevBrw else EMPTY },
      jarOk: st.prevOk,
      rolledBack: true }

  def tombstone(st: State): State =
    { ...st,
      host: { ...st.host, epoch: st.host.epoch + 1, selected: false, jar: EMPTY,
        brw: if (DEVICES.contains(st.host.brw.src)) EMPTY else st.host.brw },
      dels: st.dels + 1 }

  // Decide a frame from an extension. The order is the wire's precedence.
  action receive(m: Msg): bool =
    val k = kid(m.d, m.gen)
    val fresh2 = m.seq > h.lastSeq.get(k)
    val outcome =
      if (not(member(k))) "unknown_key"
      else if (not(fresh2)) "replay"
      else if (m.kind != "logout" and not(h.syncOn)) "sync_off"
      else if (not(current)) "unavailable"
      else if (h.checking and m.kind != "select") "busy"
      else if (m.kind == "logout") "logout"
      else if (m.kind == "jar" and m.hk != h.hk) "stale_host_key"
      else if (m.kind == "jar" and not(m.recipe)) "unknown_recipe"
      else if (m.epoch != h.epoch) "stale_epoch"
      else if (m.kind == "select") "select"
      else if (m.kind == "delete") "delete"
      else if (not(h.selected)) "not_selected"
      else if (s.now - m.t > QMAX) "expired"
      else if (isValid(h.brw.tok) and not(m.replace)) "kept"
      else "import"
    val authed = member(k) and fresh2
    // Extension: a frame refused for a reason that passes (busy, unavailable)
    // goes back in the queue, unsigned, to be signed afresh; a newer queued
    // jar wins. The stolen device's frames are the attacker's (rogueJar).
    val dv = s.dev.get(m.d)
    val retry = Set("busy", "unavailable").contains(outcome) and dv.gen == m.gen
      and s.provider.revokedSeq.get(k) == NONE
      and (m.kind != "jar" or dv.queue.forall(q => q.kind != "jar"))
    val st0 = { ...s,
      toHost: s.toHost.exclude(Set(m)),
      dev: if (retry) setDev(m.d, { ...dv, queue: dv.queue.union(Set({ ...m, seq: 0 })) }) else s.dev,
      host: { ...h, lastSeq: if (authed) h.lastSeq.set(k, m.seq) else h.lastSeq },
      taken: if (authed) s.taken.set(k, max(s.taken.get(k), m.seq)) else s.taken,
      reordered: s.reordered or (authed and m.seq <= s.taken.get(k)),
      kept: s.kept or outcome == "kept" }
    val h0 = st0.host
    val slot = { tok: m.tok, src: m.d, del: m.dels, lo: m.lo }
    val st1 =
      if (outcome == "import") { ...st0,
        host: { ...h0, checking: true, prevJar: h0.jar, prevBrw: h0.brw, jar: slot, brw: slot },
        prevOk: st0.jarOk,
        jarOk: false,
        imports: st0.imports.union(Set({ k: k, at: s.now, t: m.t, hk: m.hk, hostHk: h.hk,
          recipe: m.recipe, head: h.head })),
        loadedOff: st0.loadedOff or not(h.syncOn),
        clobbered: st0.clobbered or (isValid(h.brw.tok) and not(m.replace)) }
      else if (outcome == "logout") { ...st0,
        host: { ...h0,
          jar: if (h0.jar.src == m.d) EMPTY else h0.jar,
          brw: if (h0.brw.src == m.d) EMPTY else h0.brw },
        loSeen: st0.loSeen.set(m.d, max(st0.loSeen.get(m.d), m.lo)) }
      else if (outcome == "select") { ...st0, host: { ...h0, selected: true }, selDel: m.dels }
      else if (outcome == "delete") tombstone(st0)
      else st0
    all {
      s.toHost.contains(m),
      s' = st1,
      act' = mkm("receive", m, outcome),
    }

  // The recipe's logged-in check after an import: commit, or roll back.
  action check: bool = all {
    h.checking,
    s' = if (isValid(h.brw.tok)) { ...s, host: { ...h, checking: false }, jarOk: true } else rollback(s),
    act' = mk("check", 0, if (isValid(h.brw.tok)) "commit" else "rollback"),
  }

  // Load the stored jar when the browser has lost the session (C4: a missing
  // login loads a synced jar first). Only while sync is on, and only a jar
  // the site still accepts.
  action restore: bool = all {
    h.syncOn,
    not(h.checking),
    not(isValid(h.brw.tok)),
    DEVICES.contains(h.jar.src),
    isValid(h.jar.tok),
    s' = { ...s, host: { ...h, brw: h.jar }, loadedOff: s.loadedOff or not(h.syncOn) },
    act' = mk("restore", 0, ""),
  }

  // The person signs in on the host through the viewer.
  action liveSignIn: bool =
    val r = signIn(s)
    all {
      not(h.checking),
      not(isValid(h.brw.tok)),
      s' = { ...r._1, host: { ...h, brw: { tok: r._2, src: LIVE, del: 0, lo: 0 } } },
      act' = mk("liveSignIn", 0, ""),
    }

  // The site rotates the host browser's session (concurrent session
  // rotation). The stored jar keeps the old bytes.
  action hostRotate: bool =
    val r = signIn(s)
    all {
      not(h.checking),
      isValid(h.brw.tok),
      s' = { ...r._1, valid: r._1.valid.exclude(Set(h.brw.tok)), host: { ...h, brw: { ...h.brw, tok: r._2 } } },
      act' = mk("hostRotate", 0, ""),
    }

  // Signing out at the site from the host's browser (the agent or a person
  // clicks sign out). Cutting the agent (C5) is not this: it leaves the
  // session and the stored jar alone, so it is not a step here.
  action hostSignOut: bool = all {
    not(h.checking),
    isValid(h.brw.tok),
    s' = { ...s, valid: s.valid.exclude(Set(h.brw.tok)), host: { ...h, brw: EMPTY } },
    act' = mk("hostSignOut", 0, ""),
  }

  // The person deletes the site on the host: a tombstone.
  action deleteSite: bool = all {
    not(h.checking),
    s.dels < MAX_DEL,
    canFault,
      s' = faulted(tombstone(s)),
    act' = mk("deleteSite", 0, ""),
  }

  // The person turns sync on or off. Nothing turns it on under the lock.
  action setSync(on: bool): bool = all {
    on implies not(h.locked),
    canFault,
      s' = faulted({ ...s, host: { ...h, syncOn: on } }),
    act' = mk("setSync", 0, if (on) "on" else "off"),
  }

  // A strict install locks sync off.
  action lock: bool = all {
    canFault,
      s' = faulted({ ...s, host: { ...h, locked: true, syncOn: false } }),
    act' = mk("lock", 0, ""),
  }

  // A new sealing key; the old private key is destroyed.
  action rotateHostKey: bool = all {
    h.hk < MAX_HK,
    canFault,
      s' = faulted({ ...s, host: { ...h, hk: h.hk + 1 } }),
    act' = mk("rotateHostKey", 0, ""),
  }

  // Provider frames.
  action hostProvider(p: PMsg): bool =
    val h1 =
      if (p.kind == "grant") { ...h, grants: if (h.revoked.contains(p.k)) h.grants else h.grants.union(Set(p.k)) }
      else if (p.kind == "revoke")
        (if (p.n == h.known + 1) { ...h, revoked: h.revoked.union(Set(p.k)), known: p.n, head: max(h.head, p.n) }
         else { ...h, head: max(h.head, p.n) })
      else if (p.n <= h.known) { ...h, head: max(h.head, p.n), lastHb: max(h.lastHb, p.t) }
      else { ...h, head: max(h.head, p.n) }
    all {
      s.toHostP.contains(p),
      h.up,
      s' = { ...s, host: h1, toHostP: s.toHostP.exclude(Set(p)) },
      act' = mkp("hostProvider", p),
    }

  // Revocation sync (C5), as one step.
  action pull: bool =
    val p = s.provider
    all {
      h.up,
      h.known < p.rev or h.known < h.head,
      s' = { ...s, host: { ...h,
        revoked: h.revoked.union(p.log.keys().filter(i => i > h.known).map(i => p.log.get(i))),
        known: p.rev, head: max(h.head, p.rev) } },
      act' = mk("pull", 0, ""),
    }

  // The provider.

  action grant(k: int): bool = all {
    s.provider.requested.contains(k),
    not(s.provider.granted.contains(k)),
    s' = { ...s,
      provider: { ...s.provider, granted: s.provider.granted.union(Set(k)) },
      toHostP: s.toHostP.union(Set({ kind: "grant", n: 0, k: k, t: s.now })) },
    act' = mk("grant", k, ""),
  }

  // The person removes device d (its current key) in latch.
  action removeDevice(d: int): bool =
    val p = s.provider
    val k = kid(d, s.dev.get(d).gen)
    val n = p.rev + 1
    all {
      KIDS.contains(k),
      p.granted.contains(k),
      p.revokedSeq.get(k) == NONE,
      canFault,
      s' = faulted({ ...s,
        provider: { ...p, rev: n, log: p.log.put(n, k),
          revokedSeq: p.revokedSeq.set(k, n), revokedAt: p.revokedAt.set(k, s.now) },
        toHostP: s.toHostP.union(Set({ kind: "revoke", n: n, k: k, t: s.now })) }),
      act' = mk("removeDevice", d, ""),
    }

  action heartbeat: bool = all {
    s' = { ...s, toHostP: s.toHostP.union(Set({ kind: "heartbeat", n: s.provider.rev, k: 0, t: s.now })) },
    act' = mk("heartbeat", 0, ""),
  }

  // A stolen, removed device sends a jar for an account the attacker controls.
  action rogueJar(d: int): bool =
    val dv = s.dev.get(d)
    val k = kid(d, dv.gen)
    val r = signIn(s)
    val m = { ...NOMSG, kind: "jar", d: d, gen: dv.gen, seq: dv.seq + 1, epoch: h.epoch, hk: h.hk,
      recipe: true, t: s.now, tok: r._2, replace: true, dels: s.dels, lo: dv.logouts }
    all {
      dv.gen > 0,
      s.provider.revokedSeq.get(k) != NONE,
      canFault,
      s' = faulted({ ...r._1, dev: setDev(d, { ...dv, seq: dv.seq + 1 }), toHost: s.toHost.union(Set(m)) }),
      act' = mkm("rogueJar", m, ""),
    }

  // Environment.

  action tick: bool = all {
    s.now < MAX_TIME,
    s' = { ...s, now: s.now + 1 },
    act' = mk("tick", 0, ""),
  }

  action goOnline(d: int): bool = all {
    not(s.dev.get(d).online),
    s' = { ...s, dev: setDev(d, { ...s.dev.get(d), online: true }) },
    act' = mk("goOnline", d, ""),
  }

  action connect: bool = all {
    not(h.up),
    s' = { ...s, host: { ...h, up: true } },
    act' = mk("connect", 0, ""),
  }

  // Faults, bounded by the budget.
  def faulted(st: State): State = { ...st, faults: st.faults + 1 }

  action goOffline(d: int): bool = all {
    canFault,
    s.dev.get(d).online,
      s' = faulted({ ...s, dev: setDev(d, { ...s.dev.get(d), online: false }) }),
    act' = mk("goOffline", d, ""),
  }

  action disconnect: bool = all {
    canFault,
    h.up,
      s' = faulted({ ...s, host: { ...h, up: false }, toHostP: Set() }),
    act' = mk("disconnect", 0, ""),
  }

  action drop(m: Msg): bool = all {
    canFault,
    s.toHost.contains(m),
      s' = faulted({ ...s, toHost: s.toHost.exclude(Set(m)) }),
    act' = mkm("drop", m, ""),
  }

  action dropProvider(p: PMsg): bool = all {
    canFault,
    s.toHostP.contains(p),
      s' = faulted({ ...s, toHostP: s.toHostP.exclude(Set(p)) }),
    act' = mkp("dropProvider", p),
  }

  action replay(m: Msg): bool = all {
    canFault,
    s.wire.contains(m),
    not(s.toHost.contains(m)),
      s' = faulted({ ...s, toHost: s.toHost.union(Set(m)) }),
    act' = mkm("replay", m, ""),
  }

  // The relay host restarts: an unfinished import rolls back, the provider
  // channel drops and freshness starts again.
  action hostRestart: bool =
    val st = if (h.checking) rollback(s) else s
    all {
      canFault,
      s' = faulted({ ...st, host: { ...st.host, up: false, lastHb: LONG_AGO }, toHostP: Set() }),
      act' = mk("hostRestart", 0, ""),
    }

  // Steps, for device d and everything else. Progress is listed several
  // times: the simulator picks among enabled branches, so this weights traces
  // toward finishing transfers.
  action progress(d: int): bool = {
    nondet yes = Set(true, false).oneOf()
    nondet yes2 = Set(true, false).oneOf()
    any {
      login(d), exportJar(d, yes, yes2 or yes), contact(d), check,
      all { s.dev.get(d).queue != Set(), nondet m = s.dev.get(d).queue.oneOf() send(d, m) },
      all { s.toHost != Set(), nondet m = s.toHost.oneOf() receive(m) },
      all { s.toHostP != Set(), nondet p = s.toHostP.oneOf() hostProvider(p) },
      heartbeat, pull,
    }
  }

  action background(d: int): bool = {
    nondet yes = Set(true, false).oneOf()
    nondet k = KIDS.oneOf()
    any {
      deviceLogout(d, yes), deviceRotate(d), selectSite(d), pair(d), grant(k), goOnline(d), connect,
      restore, liveSignIn, hostRotate, hostSignOut, tick,
      all { s.dev.get(d).queue != Set(), nondet m = s.dev.get(d).queue.oneOf() dropOld(d, m) },
    }
  }

  action fault(d: int): bool = {
    nondet yes = Set(true, false).oneOf()
    any {
      goOffline(d), disconnect, hostRestart,
      all { s.toHost != Set(), nondet m = s.toHost.oneOf() drop(m) },
      all { s.toHostP != Set(), nondet p = s.toHostP.oneOf() dropProvider(p) },
      all { s.wire != Set(), nondet m = s.wire.oneOf() replay(m) },
      // Person, provider and attacker steps that end things count against
      // the budget too, or random traces spend themselves on them.
      removeDevice(d),
      deleteSite,
      deleteFrom(d),
      rotateHostKey,
      setSync(yes),
      lock,
      rogueJar(d),
    }
  }

  action step = {
    nondet d = DEVICES.oneOf()
    any { progress(d), progress(d), progress(d), progress(d), background(d), background(d), fault(d) }
  }

  // The bounded windows' step: every branch of `step` with the device fixed
  // to the window's, so Apalache explores 3 steps in minutes rather than
  // hours (spec/p5/README.md, Bounded checks).
  action windowStep(d: int): bool = any { progress(d), background(d), fault(d) }
  action stepDevice1 = windowStep(1)
  action stepDevice2 = windowStep(2)

  // Safety.

  // Pairing: the host imports only from a key the provider granted.
  val grantedOnly = s.imports.forall(i => s.provider.granted.contains(i.k))

  // Device removal: a jar from a removed key is imported at most TIMEOUT
  // after the removal, however the channel behaves (P1's bound) ...
  val removalBound = s.imports.forall(i =>
    s.provider.revokedAt.get(i.k) == NONE or i.at - s.provider.revokedAt.get(i.k) <= TIMEOUT)
  // ... and never once any provider frame the host accepted has named a log
  // position at or past the removal.
  val removalHeard = s.imports.forall(i =>
    s.provider.revokedSeq.get(i.k) == NONE or s.provider.revokedSeq.get(i.k) > i.head)

  // Replay: each signed frame takes effect once, and a key's frames in the
  // order it sent them.
  val noReplay = not(s.reordered)

  // Key rotation: a jar is opened only with the sealing key current at
  // import; a retired key is gone.
  val currentKey = s.imports.forall(i => i.hk == i.hostHk)

  // Stale offline copies: nothing older than the queue limit is imported,
  // and only a recipe the host has.
  val importFresh = s.imports.forall(i => i.at - i.t <= QMAX)
  val recipeOnly = s.imports.forall(i => i.recipe)

  // Deletion tombstones: no session made before a deletion survives it or is
  // imported after it, and only a select made after the last deletion
  // re-opens the site.
  def afterDeletions(x: Slot): bool = DEVICES.contains(x.src) implies x.del == s.dels
  val noDeletedSession = afterDeletions(h.jar) and afterDeletions(h.brw)
  val deletionHolds = h.selected implies s.selDel == s.dels

  // Logout propagation: once the host has the device's logout, it holds no
  // session from that device made before it.
  def afterLogouts(x: Slot): bool = DEVICES.contains(x.src) implies x.lo >= s.loSeen.get(x.src)
  val noLoggedOutSession = afterLogouts(h.jar) and afterLogouts(h.brw)

  // Concurrent session rotation and atomic replace: an import never replaces
  // a valid session unless the person asked, and outside an import the
  // stored jar is one that passed the logged-in check (or none).
  val validKept = not(s.clobbered)
  val storedChecked = not(h.checking) implies s.jarOk

  // The strict switch: nothing is imported or restored while sync is off,
  // and the lock keeps it off.
  val offNoLoad = not(s.loadedOff)
  val lockHolds = h.locked implies not(h.syncOn)

  // Offline devices (extension rules): a device that learned sync is off
  // queues no jar, and a device that learned of its removal holds nothing.
  val offQueueEmpty = DEVICES.forall(d =>
    val dv = s.dev.get(d)
    (dv.contacted and not(dv.syncOn)) implies dv.queue.forall(q => q.kind != "jar"))
  val removedWiped = DEVICES.forall(d =>
    val dv = s.dev.get(d)
    dv.removed implies (dv.queue == Set() and not(dv.selected)))

  val SAFETY = and {
    grantedOnly, removalBound, removalHeard, noReplay, currentKey, importFresh,
    recipeOnly, noDeletedSession, deletionHolds, noLoggedOutSession, validKept, storedChecked,
    offNoLoad, lockHolds, offQueueEmpty, removedWiped,
  }

  // Observations. Each is a state SAFETY constrains; CI fails unless some
  // random trace reaches each one under SAFETY.
  val imported = s.imports != Set() and not(h.checking) and DEVICES.contains(h.jar.src)
  val rolledBack = s.rolledBack
  val keptValid = s.kept
  val importAfterRemoval = s.imports.exists(i =>
    s.provider.revokedAt.get(i.k) != NONE and i.at >= s.provider.revokedAt.get(i.k))
  // A re-paired key (device key rotation) admitted while the old one is
  // revoked. An import from it is deeper than random runs reach; repairTest
  // covers that.
  val secondKey = DEVICES.exists(d => member(kid(d, 2)) and h.revoked.contains(kid(d, 1)))
  val reselected = s.dels > 0 and h.selected
  val logoutCleared = DEVICES.exists(d => s.loSeen.get(d) > 0) and s.imports != Set() and h.brw.src == 0
  val rotatedImport = s.imports.exists(i => i.hk == 2)

  pure def jarOf(d: int, gen: int, seq: int, epoch: int, hk: int, t: int, tok: int, replace: bool, dels: int, lo: int): Msg =
    { ...NOMSG, kind: "jar", d: d, gen: gen, seq: seq, epoch: epoch, hk: hk, recipe: true, t: t, tok: tok,
      replace: replace, dels: dels, lo: lo }
  pure def logoutOf(d: int, gen: int, seq: int, epoch: int, lo: int, dels: int): Msg =
    { ...NOMSG, kind: "logout", d: d, gen: gen, seq: seq, epoch: epoch, lo: lo, dels: dels }
  pure def selectOf(d: int, gen: int, seq: int, epoch: int, dels: int): Msg =
    { ...NOMSG, kind: "select", d: d, gen: gen, seq: seq, epoch: epoch, dels: dels }

  // Bounded windows. Each starts from a state a scenario below reaches, next
  // to a race, and `quint verify` checks SAFETY over every trace of up to 3
  // steps from it (spec/p5/README.md, Bounded checks).

  // Device 1 is signed in as token 1, and its jar was imported and committed
  // at time 0.
  pure val SYNCED: State = { ...INIT,
    valid: Set(1), nextTok: 2,
    dev: INIT.dev.set(1, { ...INIT.dev.get(1), tok: 1, seq: 1 }),
    host: { ...INIT.host,
      jar: { tok: 1, src: 1, del: 0, lo: 0 }, brw: { tok: 1, src: 1, del: 0, lo: 0 },
      lastSeq: INIT.host.lastSeq.set(11, 1) },
    imports: Set({ k: 11, at: 0, t: 0, hk: 1, hostHk: 1, recipe: true, head: 0 }),
    taken: INIT.taken.set(11, 1),
    wire: Set({ ...NOMSG, kind: "jar", d: 1, gen: 1, seq: 1, hk: 1, recipe: true, tok: 1 }) }

  // Window 1 (removal, past the timeout): at time 1 latch removed device 1
  // and the revoke was dropped. Two heartbeats are still on the wire: one
  // issued at time 0, before the removal, and one issued at time 1 that names
  // it. At time 3 the stolen device's jar for the attacker's session is on
  // the wire; the host's newest counted heartbeat is from time 0.
  pure val REVOKE1: PMsg = { kind: "revoke", n: 1, k: 11, t: 1 }
  pure val REMOVAL: State = { ...SYNCED, now: 3, faults: 3,
    valid: Set(1, 2), nextTok: 3,
    dev: SYNCED.dev.set(1, { ...SYNCED.dev.get(1), seq: 2 }),
    provider: { ...SYNCED.provider, rev: 1, log: Map(1 -> 11),
      revokedSeq: SYNCED.provider.revokedSeq.set(11, 1), revokedAt: SYNCED.provider.revokedAt.set(11, 1) },
    toHost: Set(jarOf(1, 1, 2, 0, 1, 3, 2, true, 0, 0)),
    toHostP: Set({ kind: "heartbeat", n: 0, k: 0, t: 0 }, { kind: "heartbeat", n: 1, k: 0, t: 1 }) }
  action initRemoval = all { s' = REMOVAL, act' = mk("init", 0, "removal") }

  // Window 2 (logout during an import): device 1's second jar (token 2) is
  // being checked. The person then signed out on device 1 without the site
  // ending the session; that logout is queued on the device, and the first
  // jar is replayed on the wire.
  pure val IMPORTING: State = { ...SYNCED, faults: 1,
    valid: Set(1, 2), nextTok: 3,
    dev: SYNCED.dev.set(1, { ...SYNCED.dev.get(1), tok: 0, seq: 2, logouts: 1,
      queue: Set(logoutOf(1, 1, 0, 0, 1, 0)) }),
    host: { ...SYNCED.host, checking: true,
      prevJar: SYNCED.host.jar, prevBrw: SYNCED.host.brw,
      jar: { tok: 2, src: 1, del: 0, lo: 0 }, brw: { tok: 2, src: 1, del: 0, lo: 0 },
      lastSeq: SYNCED.host.lastSeq.set(11, 2) },
    jarOk: false,
    imports: SYNCED.imports.union(Set({ k: 11, at: 0, t: 0, hk: 1, hostHk: 1, recipe: true, head: 0 })),
    taken: SYNCED.taken.set(11, 2),
    wire: SYNCED.wire.union(Set(jarOf(1, 1, 2, 0, 1, 0, 2, true, 0, 0))),
    toHost: Set(jarOf(1, 1, 1, 0, 1, 0, 1, false, 0, 0)) }
  action initImporting = all { s' = IMPORTING, act' = mk("init", 0, "importing") }

  // Window 3 (stale offline copy): device 2 paired, selected the site,
  // signed in as token 2 and went offline with its jar queued under epoch 0.
  // The person then deleted the site on the host, and device 1 re-selected
  // it under epoch 1; that select is on the wire. Device 2 is back online
  // and has not read the host's state yet.
  pure val SELECT2: Msg = selectOf(2, 1, 1, 0, 0)
  pure val SELECT1: Msg = selectOf(1, 1, 2, 1, 1)
  pure val STALE: State = { ...SYNCED, now: 1, faults: 2, dels: 1,
    valid: Set(1, 2), nextTok: 3,
    dev: SYNCED.dev
      .set(1, { ...SYNCED.dev.get(1), epoch: 1, seq: 2 })
      .set(2, { ...DEV0, gen: 1, paired: true, online: true, tok: 2, seq: 1, selected: true, contacted: true,
        syncOn: true, hk: 1, queue: Set(jarOf(2, 1, 0, 0, 1, 0, 2, false, 0, 0)) }),
    host: { ...SYNCED.host, epoch: 1, selected: false, jar: EMPTY, brw: EMPTY,
      paired: Set(11, 21), grants: Set(11, 21), lastSeq: SYNCED.host.lastSeq.set(21, 1) },
    provider: { ...SYNCED.provider, requested: Set(11, 21), granted: Set(11, 21) },
    taken: SYNCED.taken.set(21, 1),
    toHost: Set(SELECT1),
    wire: SYNCED.wire.union(Set(SELECT1, SELECT2)) }
  action initStale = all { s' = STALE, act' = mk("init", 0, "stale") }

  // Scenarios.

  // The one queued frame of device d.
  def queued(d: int): Msg = s.dev.get(d).queue.fold(NOMSG, (a, q) => q)
  // The one frame on the wire to the host.
  val inflight: Msg = s.toHost.fold(NOMSG, (a, q) => q)
  val inflightP: PMsg = s.toHostP.fold(NOPMSG, (a, q) => q)

  // Send device d's queued frame and have the host decide it.
  action deliver(d: int): bool = send(d, queued(d)).then(receive(inflight))
  // Device 1 signs in and its jar is imported and committed.
  action syncOne = login(1).then(exportJar(1, false, true)).then(deliver(1)).then(check)

  run syncTest =
    begin.then(syncOne)
      .expect(h.jar.tok == 1 and h.brw.src == 1 and not(h.checking) and s.jarOk and SAFETY)

  run syncedWindowReachedTest =
    init.then(syncOne).expect(s == SYNCED and SAFETY)

  // A jar never replaces a valid session unless the person asked.
  run keepValidTest =
    begin.then(syncOne).then(deviceRotate(1))
      .expect(not(isValid(1)) and not(isValid(h.brw.tok)))
      .then(liveSignIn)
      .then(exportJar(1, false, true)).then(deliver(1))
      .expect(act.arg == "kept" and h.brw.src == LIVE and SAFETY)
      .then(exportJar(1, true, true)).then(deliver(1)).then(check)
      .expect(h.brw.src == 1 and h.brw.tok == 2 and SAFETY)

  // The site rotated the host's copy, so the device's older copy is dead: it
  // is kept out because the host's session is valid; forced in with
  // replace, it fails the check and rolls back to the host's session.
  run rotationRollbackTest =
    begin.then(syncOne).then(hostRotate)
      .expect(h.brw.tok == 2 and not(isValid(1)))
      .then(exportJar(1, false, true)).then(deliver(1))
      .expect(act.arg == "kept")
      .then(exportJar(1, true, true)).then(deliver(1))
      .expect(h.checking and h.brw.tok == 1)
      .then(check)
      .expect(act.arg == "rollback" and h.brw.tok == 2 and h.jar.tok == 1 and s.jarOk and SAFETY)

  // An import whose session the site has already ended rolls back; with no
  // valid previous session the person signs in live.
  run deadImportTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(deviceLogout(1, true))
      .expect(queued(1).kind == "logout")
      .then(login(1)).then(exportJar(1, false, true))
      .then(all { s' = { ...s, valid: s.valid.exclude(Set(2)) }, act' = act })
      .then(send(1, s.dev.get(1).queue.filter(q => q.kind == "logout").fold(NOMSG, (a, q) => q)))
      .then(send(1, queued(1)))
      .then(receive(s.toHost.filter(q => q.kind == "jar").fold(NOMSG, (a, q) => q)))
      .expect(act.arg == "import")
      .then(check)
      .expect(act.arg == "rollback" and h.brw == EMPTY and h.jar == EMPTY and SAFETY)

  // Logout propagation: the session from that device is deleted on the host,
  // even when the site did not end it; a later login syncs again.
  run logoutTest =
    begin.then(syncOne).then(deviceLogout(1, false))
      .expect(isValid(1))
      .then(deliver(1))
      .expect(act.arg == "logout" and h.brw == EMPTY and h.jar == EMPTY and s.loSeen.get(1) == 1 and SAFETY)
      .then(restore.fail())

  // A logout from another device leaves this one's session.
  run logoutOtherDeviceTest =
    begin.then(syncOne).then(pair(2)).then(grant(21)).then(hostProvider(inflightP)).then(contact(2))
      .then(login(2)).then(deviceLogout(2, false)).then(deliver(2))
      .expect(act.arg == "logout" and h.brw.src == 1 and SAFETY)

  // A jar sent before the logout and delivered after it is refused.
  run logoutOvertakesJarTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(send(1, queued(1)))
      .then(deviceLogout(1, false)).then(send(1, queued(1)))
      .then(receive(s.toHost.filter(q => q.kind == "logout").fold(NOMSG, (a, q) => q)))
      .then(receive(inflight))
      .expect(act.arg == "replay" and h.brw == EMPTY and SAFETY)

  // Replay of a captured jar after the logout is refused.
  run replayTest =
    begin.then(syncOne).then(deviceLogout(1, false)).then(deliver(1))
      .then(replay(jarOf(1, 1, 1, 0, 1, 0, 1, false, 0, 0)))
      .then(receive(inflight))
      .expect(act.arg == "replay" and h.brw == EMPTY and SAFETY)

  // Device removal: once the host applies the revoke, the device's jars are
  // refused and the device wipes its queue at its next contact.
  run removalTest =
    begin.then(syncOne).then(removeDevice(1)).then(hostProvider(inflightP))
      .expect(h.revoked.contains(11) and h.known == 1)
      .then(rogueJar(1)).then(receive(inflight))
      .expect(act.arg == "unknown_key" and h.brw.tok == 1)
      .then(exportJar(1, true, true)).then(contact(1))
      .expect(s.dev.get(1).removed and s.dev.get(1).queue == Set() and SAFETY)

  // A heartbeat naming the removal stops imports at once, before the revoke
  // itself arrives.
  run removalHeartbeatTest =
    begin.then(syncOne).then(removeDevice(1)).then(dropProvider(inflightP))
      .then(heartbeat).then(hostProvider(inflightP))
      .expect(h.head == 1 and not(synced))
      .then(rogueJar(1)).then(receive(inflight))
      .expect(act.arg == "unavailable")
      .then(pull)
      .expect(h.revoked.contains(11) and SAFETY)

  // With the revoke and every heartbeat lost, the stolen device's jar gets
  // in only within the heartbeat timeout of the removal.
  run removalBoundTest =
    begin.then(syncOne).then(removeDevice(1)).then(dropProvider(inflightP))
      .then(tick).then(tick)
      .then(rogueJar(1)).then(receive(inflight))
      .expect(act.arg == "import" and importAfterRemoval and SAFETY)
      .then(tick)
      .then(rogueJar(1)).then(receive(inflight))
      .expect(act.arg == "unavailable" and SAFETY)

  // A heartbeat issued before the removal and delivered late counts from its
  // issue time, so it does not stretch the window.
  run lateHeartbeatTest =
    begin.then(syncOne).then(heartbeat).then(tick).then(removeDevice(1)).then(dropProvider(REVOKE1))
      .then(tick).then(tick).then(hostProvider({ kind: "heartbeat", n: 0, k: 0, t: 0 }))
      .expect(h.lastHb == 0 and not(fresh))
      .then(rogueJar(1)).then(receive(inflight))
      .expect(act.arg == "unavailable" and SAFETY)

  // Device key rotation: removal, then pairing again with a new key, which
  // the provider must grant before its jars count.
  run repairTest =
    begin.then(syncOne).then(removeDevice(1)).then(hostProvider(inflightP)).then(contact(1))
      .then(pair(1))
      .expect(s.dev.get(1).gen == 2 and h.paired.contains(12))
      .then(contact(1)).then(selectSite(1)).then(deliver(1))
      .expect(act.arg == "unknown_key")
      .then(grant(12)).then(hostProvider(inflightP))
      .then(exportJar(1, true, true)).then(deliver(1)).then(check)
      .expect(s.imports.exists(i => i.k == 12) and secondKey and h.brw.src == 1 and SAFETY)

  // A grant that arrives after the key's revoke does not re-admit it.
  run lateGrantTest =
    begin.then(pair(2)).then(grant(21)).then(removeDevice(2))
      .then(hostProvider({ kind: "revoke", n: 1, k: 21, t: 0 }))
      .then(hostProvider({ kind: "grant", n: 0, k: 21, t: 0 }))
      .expect(not(member(21)) and SAFETY)

  // Host key rotation: a jar sealed to the retired key is refused; the
  // extension learns the new key at contact, drops the stale jar and
  // re-exports.
  run hostKeyRotationTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(rotateHostKey)
      .then(deliver(1))
      .expect(act.arg == "stale_host_key")
      .then(exportJar(1, false, true)).then(contact(1))
      .expect(s.dev.get(1).queue == Set() and s.dev.get(1).hk == 2)
      .then(exportJar(1, false, true)).then(deliver(1)).then(check)
      .expect(rotatedImport and h.brw.src == 1 and SAFETY)

  // Stale offline copy: a jar queued longer than the limit is never sent,
  // and the host refuses one that is.
  run staleCopyTest =
    begin.then(login(1)).then(exportJar(1, false, true))
      .then(tick).then(tick).then(tick).then(tick)
      .then(send(1, queued(1)).fail())

  run dropOldTest =
    begin.then(login(1)).then(exportJar(1, false, true))
      .then(tick).then(tick).then(tick).then(tick)
      .then(dropOld(1, queued(1)))
      .expect(s.dev.get(1).queue == Set() and s.wire == Set() and SAFETY)

  run expiredTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(send(1, queued(1)))
      .then(tick).then(tick).then(tick).then(tick)
      .then(heartbeat).then(hostProvider(inflightP))
      .then(receive(inflight))
      .expect(act.arg == "expired" and h.jar == EMPTY and SAFETY)

  // Deletion tombstone: an offline device's copy made before the deletion is
  // refused even after another device re-selects the site.
  run tombstoneTest =
    begin.then(pair(2)).then(grant(21)).then(hostProvider(inflightP)).then(contact(2))
      .then(selectSite(2)).then(deliver(2))
      .then(login(2)).then(exportJar(2, false, true)).then(goOffline(2))
      .then(deleteSite)
      .expect(h.epoch == 1 and not(h.selected))
      .then(contact(1))
      .expect(not(s.dev.get(1).selected))
      .then(selectSite(1)).then(deliver(1))
      .expect(act.arg == "select" and h.selected)
      .then(goOnline(2)).then(send(2, queued(2))).then(receive(inflight))
      .expect(act.arg == "stale_epoch" and h.jar == EMPTY and SAFETY)
      .then(contact(2))
      .expect(not(s.dev.get(2).selected) and s.dev.get(2).queue == Set())

  // Deletion clears the synced session and the stored jar, and a select made
  // before the deletion does not re-open the site.
  run deleteTest =
    begin.then(syncOne).then(deleteFrom(1)).then(deliver(1))
      .expect(act.arg == "delete" and h.jar == EMPTY and h.brw == EMPTY and not(h.selected))
      .then(contact(1)).then(selectSite(1)).then(send(1, queued(1)))
      .then(deleteSite).then(receive(inflight))
      .expect(act.arg == "stale_epoch" and not(h.selected) and SAFETY)

  // Deletion leaves a session the person signed in to on the host.
  run deleteKeepsLiveTest =
    begin.then(liveSignIn).then(deleteSite)
      .expect(h.brw.src == LIVE and SAFETY)

  // Sync off refuses jars at once; the extension drops its queue at contact;
  // logouts still apply; stored jars are not restored.
  run syncOffTest =
    begin.then(syncOne).then(hostSignOut).then(login(1)).then(exportJar(1, false, true)).then(send(1, queued(1)))
      .then(setSync(false))
      .then(receive(inflight))
      .expect(act.arg == "sync_off" and h.jar.tok == 1)
      .then(exportJar(1, false, true)).then(contact(1))
      .expect(s.dev.get(1).queue == Set() and not(s.dev.get(1).syncOn))
      .then(exportJar(1, false, true).fail())

  run syncOffRestoreTest =
    begin.then(syncOne).then(all { s' = { ...s, host: { ...h, brw: EMPTY } }, act' = act })
      .then(setSync(false))
      .then(restore.fail())

  run syncOffLogoutTest =
    begin.then(syncOne).then(setSync(false)).then(deviceLogout(1, false)).then(deliver(1))
      .expect(act.arg == "logout" and h.brw == EMPTY and SAFETY)

  // The strict lock: off, and nothing turns it on.
  run lockTest =
    begin.then(syncOne).then(lock)
      .expect(not(h.syncOn))
      .then(setSync(true).fail())

  // A recipe version the host does not have is refused.
  run unknownRecipeTest =
    begin.then(login(1)).then(exportJar(1, false, false)).then(deliver(1))
      .expect(act.arg == "unknown_recipe" and h.jar == EMPTY and SAFETY)

  // While the host is behind the provider, it refuses and the device's next
  // send is signed afresh.
  run unavailableTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(disconnect).then(deliver(1))
      .expect(act.arg == "unavailable" and h.lastSeq.get(11) == 1)
      .then(exportJar(1, false, true)).then(connect).then(heartbeat).then(hostProvider(inflightP))
      .then(deliver(1))
      .expect(act.arg == "import" and SAFETY)

  // One import at a time; a restart mid-import rolls back.
  run busyTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(deliver(1))
      .expect(h.checking)
      .then(exportJar(1, true, true)).then(deliver(1))
      .expect(act.arg == "busy" and SAFETY)

  run restartTest =
    begin.then(syncOne).then(hostSignOut).then(login(1)).then(exportJar(1, false, true)).then(deliver(1))
      .expect(h.checking and h.jar.tok == 2)
      .then(hostRestart)
      .expect(not(h.checking) and h.jar.tok == 1 and h.brw == EMPTY and s.jarOk and SAFETY)

  // Restore loads the stored jar after the browser lost the session.
  run restoreTest =
    begin.then(syncOne).then(all { s' = { ...s, host: { ...h, brw: EMPTY } }, act' = act })
      .then(restore)
      .expect(h.brw.tok == 1 and SAFETY)

  // Each bounded window's state is reached, with the random runs' budget.
  run removalWindowReachedTest =
    init.then(syncOne).then(heartbeat).then(tick).then(removeDevice(1)).then(dropProvider(REVOKE1))
      .then(heartbeat).then(tick).then(tick).then(rogueJar(1))
      .expect(s == REMOVAL and SAFETY)

  run importingWindowReachedTest =
    init.then(syncOne).then(login(1)).then(exportJar(1, true, true)).then(deliver(1))
      .then(deviceLogout(1, false))
      .then(replay(jarOf(1, 1, 1, 0, 1, 0, 1, false, 0, 0)))
      .expect(s == IMPORTING and SAFETY)

  run staleWindowReachedTest =
    init.then(syncOne).then(pair(2)).then(grant(21)).then(hostProvider(inflightP)).then(contact(2))
      .then(selectSite(2)).then(deliver(2))
      .then(login(2)).then(exportJar(2, false, true)).then(goOffline(2))
      .then(tick).then(deleteSite).then(contact(1)).then(selectSite(1)).then(send(1, queued(1)))
      .then(goOnline(2))
      .expect(s == STALE and SAFETY)

  // Extension: signing out drops a queued jar, which holds the session just
  // ended.
  run logoutDropsQueueTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(deviceLogout(1, false))
      .expect(s.dev.get(1).queue.forall(q => q.kind != "jar") and SAFETY)

  // A frame refused while the host is busy goes back in the queue and is
  // signed afresh.
  run retryTest =
    begin.then(login(1)).then(exportJar(1, false, true)).then(deliver(1))
      .then(deviceLogout(1, false)).then(deliver(1))
      .expect(act.arg == "busy" and queued(1).kind == "logout")
      .then(check).then(deliver(1))
      .expect(act.arg == "logout" and h.brw == EMPTY and h.lastSeq.get(11) == 3 and SAFETY)
}
