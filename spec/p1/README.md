# P1: revoke

[p1.qnt](p1.qnt) is a Quint model of what happens when latch revokes an
agent lease. It is P1 in latch's [`docs/SEAM.md`](../../docs/SEAM.md#formal-models-quint),
with the corrections in PLAN L7: when a revoke takes effect, bytes already
sent, the time bound with and without the provider channel, and token
exchange after the revoke.

- **Owner:** lane M. **Version:** 1.
- **Rule:** a pull request that changes modelled behaviour updates `p1.qnt`,
  this file and the driver [`spec/connect/tests/p1.rs`](../connect/tests/p1.rs)
  together.
- **Two halves.** The latch half (requests and response streams on one
  lease, and the OIDC token exchange) is replayed against latch's laptop
  proxy. The relay half (a relay host hearing of the revoke through C5) is
  checked in the model only, because latch's provider side does not exist
  yet; lane D1 builds it against this model and adds its driver calls. The
  relay half uses the same rules as [P6](../p6/README.md), which composes
  this cut with the action lifecycle: silence counts from a heartbeat's
  issue time, a heartbeat or welcome naming an unapplied entry puts the
  relay host behind, and it admits only while synced and fresh.

## When a revoke takes effect

At the moment latch marks the lease revoked. In the laptop proxy that is
`HttpProxyState::revoke_lease` signalling the lease and dropping its token,
before it purges cached credentials and writes the store. Every check
after that point refuses. The Hub's `revoke_target` writes the store first
and then signals: a new request that reads the store after the write is
refused there, and streams already open are cut at the signal. The Hub has
no driver yet (see Not modelled).

Bytes already sent cannot be recalled. The boundary is latch writing a
chunk to the client's connection (`fwd`). A chunk written before the revoke
is sent, and the client may read it (`got`) after the revoke. The revoke
stops every write after it: latch cuts each open stream at once and closes
its connection (`closed`), without waiting for the upstream or the client.
A chunk or end the upstream sends afterwards is never written, not even in
part, and the client reads what was written, then the cut. A stream whose
end was written before the revoke reads as a clean end.

The driver cannot schedule two races against this rule (see Races the
driver cannot schedule): a chunk ready at the same moment as the revoke
(#73), and chunks queued for a client that was not reading (#77). Latch
handles both, and unit tests cover them.

An OIDC exchange waiting on the provider when the revoke lands is
abandoned at the revoke: latch refuses its request at once with 403, and
the provider's answer, if it comes, reaches no one.

## Properties

`SAFETY` holds in every state:

| Property | Meaning |
|---|---|
| `noAdmitAfterRevoke` | No request on the lease reaches the upstream after the revoke. |
| `noBytesAfterRevoke` | Latch writes no byte after the revoke, not even part of a chunk, and the client reads nothing latch did not write. |
| `cutAtRevoke` | Bounded closure: at the revoke latch cuts every stream that was open and closes its connection, whatever the upstream or the client does; it closes no other stream that way. A client that is not reading is cut a second after the revoke (#104). |
| `cutNotDone` | A stream open at the revoke ends cut, never done. |
| `noExchangeAfterRevoke` | After the revoke: no provider call, no credentialed request upstream and no cached credentials, whether the exchange was asked after the revoke, waiting on the provider at the revoke, or cached before. The model takes the revoke check and the provider call as one step; in latch the call races the revoke's purge, which wins (#78). The driver compares the cache with latch's (#74). |
| `appliedCuts` | A relay host that applied the revoke entry has cut the lease. |
| `cutRefuses` | A relay host that has cut the lease admits nothing more on it. |
| `cutBound` | The relay host admits nothing later than `TIMEOUT` after the revoke, however the channel behaves (SEAM C5). |
| `closedAfterTimeout` | Once `TIMEOUT` has passed since the revoke, the relay host cannot admit. |

While the provider channel is up the relay host cuts when the live revoke
or the next sync arrives. Under a partition it stops when its newest
heartbeat goes stale, which `cutBound` states. One clock stands for both
sides; across machines the bound grows by how far latch's clock runs ahead
of the relay host's (C5).

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint typecheck spec/p1/p1.qnt
quint test spec/p1/p1.qnt
quint run spec/p1/p1.qnt --invariant SAFETY --max-steps 30 --max-samples 100000
quint run spec/p1/p1.qnt --invariant SAFETY --observation streamCut --max-steps 30 --max-samples 100000
quint verify spec/p1/p1.qnt --invariant SAFETY --max-steps 12
node spec/p1/mutants.mjs
QUINT_VERBOSE=1 cargo test -p latch-connect --test p1 -- --ignored --exact p1_pinned_traces --nocapture > pinned.log 2>&1
node spec/p1/replay-check.mjs pinned.log 100 --cover
QUINT_VERBOSE=1 cargo test -p latch-connect --test p1 -- --ignored --exact p1_random_traces --nocapture > replay.log 2>&1
node spec/p1/replay-check.mjs replay.log 100
```

CI (`.github/workflows/p1.yml`) runs all of them on every pull request.

- **Scenarios.** `quint test` runs nine scripted runs:
  - a chunk written before the revoke read after it, then the cut, a later
    chunk never written, and a request after the revoke refused;
  - a silent upstream cut, and its connection closed, by the revoke alone;
  - an end sent after the revoke, still read as the cut;
  - an end written before the revoke, read as a clean end;
  - an exchange waiting at the revoke, abandoned by it, and credentials
    cached before it;
  - a partition that drops the revoke;
  - a revoke lost on a live channel with a heartbeat delivered late;
  - a stale heartbeat ignored, as in P6, with no fresh heartbeat at start.
- **Random traces.** 100000 traces of up to 30 steps under `SAFETY`.
- **Observations.** Each names a state `SAFETY` talks about, which some
  trace must reach without violating it:
  - a stream cut after the client read data;
  - a chunk read after the revoke that was written before it (the client's
    reads on that stream grew after the revoke);
  - an end sent after the revoke, then the cut read on that stream;
  - a refused open, a raced exchange, a refusal of cached credentials;
  - a relay admit after the revoke, and a relay cut.

  Reaching each once does not mean every way into it is covered.
- **Bounded check.** `quint verify` (Apalache, pinned in
  `scripts/formal-tools.sh`) checks `SAFETY` over every trace of up to 12
  steps from `init`. Each race the scenarios script fits in 12 steps. Past
  12 steps, coverage is the random traces only.
- **Mutants.** `mutants.mjs` breaks one rule at a time. All 19 mutants are
  caught: 17 by a scenario, and `revoke-no-cut` and `cut-admits` by the
  random `SAFETY` run. The 12-step bounded check from `init` alone also
  catches 15 of them. The
  other four (`unsynced-admit`, `stale-heartbeat`, `warm-start`,
  `welcome-position`) change relay rules that `SAFETY` does not state, so
  the bounded check is not run on them; the scenarios pin each rule. (Run
  by hand, Apalache finds no `SAFETY` violation in `unsynced-admit` within
  8 steps.)
- **Replay (Quint Connect).** The driver generates traces of up to 30
  steps with `quint run --mbt` and replays each against a fresh laptop
  proxy, comparing `s.latch` after every step: 100 from a pinned seed and
  100 random ones. `replay-check.mjs` fails CI unless each replay test ran
  and passed and replayed exactly 100 traces, each starting at `init`, and, for the pinned seed,
  some trace reached each race, on the stream it names: an exchange
  waiting at the revoke, abandoned by it; a chunk sent after it; an end sent after it
  and then the cut read; a chunk written before it and read after it, then
  the cut read; a stream open at the revoke and closed by it; and a
  request after it. The pinned seed keeps that requirement from depending
  on the draw; the random traces' coverage is reported.

  In most replayed traces a send after the revoke finds latch's upstream
  connection already closed when the upstream checks, just before writing;
  when latch closed it is not observed. A few sends (7 to 13 of 48 in runs of
  the pinned seed since #104) are still accepted, because the client can see
  the cut just before latch closes the upstream; none is when the driver
  waits 5 ms first. Either way the late steps show that latch writes nothing
  more to the client. They do not schedule a frame that reaches latch while
  the client's connection is still open, which is the in-flight race of #73
  and #77 (covered by unit tests instead; see below). `replay-check.mjs` credits a late send only when the
  upstream itself saw the connection closed at that send, and counts any latch still accepted.
  Run against a model
  with a wrong rule (a late chunk written, a cut read as a clean end, or a
  revoke that does not close), the replay fails. A failure prints the seed; `QUINT_SEED=<seed>` replays it. No
  mismatch has been found, so there are no regression traces yet; a
  mismatch becomes one, under `spec/p1/traces/`, recording correct
  behaviour or linking the issue for a known bug.

### The driver

[`spec/connect/tests/p1.rs`](../connect/tests/p1.rs) starts, for each
trace, a `HttpProxyState` with one lease on two routes: `stream`, an
API-key route to an upstream the driver feeds one chunk at a time, and
`s3`, an OIDC route whose STS answers only when the trace says so, in front
of a mock S3. The stream client speaks HTTP/1.1 over a raw socket, so the
driver sees what latch wrote to the connection apart from what the client
has read of it. After every step, and when a trace is torn down (before anything is shut down), the driver
checks without waiting that nothing happened that no step asked for: no
byte or partial frame on a live connection, no close before the end except
by the revoke, and no held exchange that ended.

| Action | Driver call |
|---|---|
| `open(r)` | `GET /l/<token>/up/local/stream/s<r>` through the proxy, until the response head |
| `chunk(r)`, `finish(r)` | the driver first takes in anything latch has already written, which must be nothing; then the upstream writes a chunk, whose payload names its stream and its place (`r1c2`), or its end to latch, and latch must write exactly that frame (that payload, well framed, nothing after an end) to the client's connection within 10 s, and after an end close the connection within the same 10 s, or the trace fails. A panic or an unexpected stop on the upstream's side fails the trace too. |
| `lateChunk(r)`, `lateFinish(r)` | the upstream tries to write a chunk or its end after the revoke. Just before writing it checks whether latch has closed the connection; the outcome (`written`, `failed`, `closed`, or `gone` after an earlier failure) is logged with the stream as `p1-late:`. If the client's connection is still open, the driver watches it for 300 ms. |
| `revoke` | the driver takes in what latch has already written (a connection must not have closed before its end), then calls `HttpProxyState::revoke_lease`; every client connection, ended streams' included, must be seen closed within 10 s of the call, or the trace fails. The driver reads each to its end, so any byte after the revoke counts. An exchange waiting on the provider must be answered within the same 10 s while the provider still holds its answer, and that answer is its outcome. |
| `read(r)` | the client takes the next frame: a chunk, the end, or the connection closing without it (the cut) |
| `ask` | a request on `s3`; waiting while the STS call is held, else its outcome |
| `answer` | (before the revoke only) two separate checks: the request has not finished just before the driver opens the STS's gate, and once the request has ended the gate has released one more answer (counted at release, before the mock writes it). They do not show when latch received the answer, or that the request was still waiting when the gate opened. The request's outcome is compared |
| relay actions, `tick` | nothing (lane D1) |

| Field of `s.latch` | Observed as |
|---|---|
| `revoked` | the lease is gone from `active_lease_summaries` and the store records it revoked |
| `stream` | per stream: open (200 head), refused (latch's revoke refusal), done (end read) or cut (closed without the end) |
| `fwd`, `got` | chunks that arrived on the client's connection, and chunks the client took |
| `closed` | the connection ended without the response's end |
| `wroteAfterRevoke` | any byte arrived on a stream's connection after the revoke, a partial frame included |
| `streamHits` | requests the upstream received, counted by the upstream |
| `exchange` | the last `s3` request: waiting, ok (200) or refused. Refused means latch's revoke refusal: 401 for a dropped token, 403 with "revoked" in the body. Anything else is recorded as unexpected, which the model never matches |
| `stsCalls`, `cloudHits` | calls the mock STS and the mock S3 received |
| `cached` (in `s`, outside `s.latch`) | `HttpProxyState::oidc_cached() > 0` |

## Races the driver cannot schedule

Each was a known bug, fixed in latch with a unit test that fails without
the fix. The Hub's proxy has the same fixes.

- **#73:** a chunk ready at the same moment as the revoke. The stream loop
  prefers the revoke (`unless_revoked`, `pipe/http_proxy/helpers.rs`).
- **#77:** chunks queued for a client that was not reading. The response
  body asks whether the lease is revoked before it yields each queued
  frame, and ends with an error instead (`ProxyBody::stream_until_revoked`).
  Bytes hyper took from the body before the revoke may still reach the
  socket; nothing queued inside latch's channel does. The laptop's Hub
  tunnel follows the same rule.
- **#104:** a client that grants no window (HTTP/2) or never reads
  (HTTP/1.1), whose body hyper therefore never polls. One second after the
  revoke latch drops the future writing that response
  (`pipe/http_proxy/stalled.rs`): over HTTP/2 that resets the one stream,
  over HTTP/1.1 it closes the connection. An HTTP/1.1 response whose last
  chunk hyper already took counts as ended, and its connection stays open
  until the client reads. `crates/latch/tests/stalled_client_e2e.rs` covers
  the laptop and the Hub.
- **#78:** a revoke between the exchange's last check and the provider
  call. The laptop races the exchange against the lease's own revoke
  signal; the Hub wakes exchanges in flight under the lock that marks the
  lease, and each purge wakes them before it waits on the cache lock. The
  call loses to a revoke seen first (`oidc/exchange.rs`). A request already
  handed to the HTTP connection cannot be recalled; latch drops the call
  and never uses its answer. A lease revoked through the store alone, by
  another process, is not purged here, so its exchange is refused by the
  check after the answer instead (`a_revoke_during_the_exchange_wins`,
  `oidc/exchange_tests.rs`).
- **#74:** fixed: the driver reads the credential cache through
  `HttpProxyState::oidc_cached`, and a refused exchange answers 403.

## Bounds

The model has one agent lease and one revoke, two streams of at most two
chunks, one exchange at a time, a revocation log of one entry, time up to 6
with a timeout of two, and two faults per random trace (dropped
revoke, disconnect). Bounded checks prove nothing past these bounds, and
replay shows the code agrees with the model only on the traces replayed.
Latch's cut is checked as safety: every stream open at the revoke is cut
and closed by it, and the replay fails unless latch closes each such
connection within 10 seconds of the revoke, whatever the trace does next. That a partition eventually heals is not checked.

## Not modelled

- The Hub's own proxy (`hub/proxy.rs`) and its OIDC exchange; they follow
  the same rule and have their own end-to-end tests, but no driver here.
- More than one lease, renewal, and revoking a parent lease that cascades.
- Upstream errors and timeouts other than the cut.
- Leases revoked from another process through the store alone.
- Revoking a route, which cuts its MCP calls. Unit tests cover it
  (`crates/latch/src/pipe/mcp/revoke_tests.rs`).
