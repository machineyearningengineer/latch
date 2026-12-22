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
stops every write after it: latch cuts each open stream at once, without
waiting for the upstream. A chunk or end the upstream sends afterwards is
never written, and the client reads what was written, then the cut. A
stream whose end was written before the revoke reads as a clean end.

## Properties

`SAFETY` holds in every state:

| Property | Meaning |
|---|---|
| `noAdmitAfterRevoke` | No request on the lease reaches the upstream after the revoke. |
| `noBytesAfterRevoke` | Latch writes no chunk after the revoke, and the client reads nothing latch did not write. |
| `cutAtRevoke` | Bounded closure: latch has cut every open stream once the revoke takes effect, whatever the upstream does. |
| `cutNotDone` | A stream open at the revoke ends cut, never done. |
| `noExchangeAfterRevoke` | After the revoke: no provider call, no credentialed request upstream and no cached credentials, whether the exchange was asked after the revoke, asked before and answered after, or cached before. The cache part is checked in the model only (#74). |
| `appliedCuts` | A relay host that applied the revoke entry has cut the lease. |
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
QUINT_VERBOSE=1 cargo test -p latch-connect --test p1 -- --ignored --exact p1_random_traces --nocapture | tee replay.log
node spec/p1/replay-check.mjs replay.log 100
```

CI (`.github/workflows/p1.yml`) runs all of them on every pull request.

- **Scenarios.** `quint test` runs nine scripted runs:
  - a chunk written before the revoke read after it, then the cut, a later
    chunk never written, and a request after the revoke refused;
  - a silent upstream cut by the revoke alone;
  - an end sent after the revoke, still read as the cut;
  - an end written before the revoke, read as a clean end;
  - an exchange answered after the revoke, and credentials cached before it;
  - a partition that drops the revoke;
  - a revoke lost on a live channel with a heartbeat delivered late;
  - a stale heartbeat ignored, as in P6, with no fresh heartbeat at start.
- **Random traces.** 100000 traces of up to 30 steps under `SAFETY`.
- **Observations.** Each names a state `SAFETY` talks about, which some
  trace must reach without violating it:
  - a stream cut after the client read data;
  - a chunk written before the revoke and read after it;
  - an end sent after the revoke, read as the cut;
  - a refused open, a raced exchange, a refusal of cached credentials;
  - a relay admit after the revoke, and a relay cut.

  Reaching each once does not mean every way into it is covered.
- **Bounded check.** `quint verify` (Apalache, pinned in
  `scripts/formal-tools.sh`) checks `SAFETY` over every trace of up to 12
  steps from `init`. Each race the scenarios script fits in 12 steps. Past
  12 steps, coverage is the random traces only.
- **Mutants.** `node spec/p1/mutants.mjs` makes 16 copies of the model, each
  with one guard or rule removed, and fails unless the checks above catch
  every one. A scenario catches 15 of them and the random `SAFETY` run the
  last (a relay host that applies the revoke entry without cutting). The
  bounded check alone, from `init`, also catches the 12 whose violation
  fits in 12 steps; the other four (the relay host's sync, a stale
  heartbeat, a warm start, the welcome's position) need a partition or
  reconnect that does not, and the scenarios catch them.
- **Replay (Quint Connect).** The driver generates 100 random traces of up
  to 30 steps with `quint run --mbt` and replays each against a fresh
  laptop proxy, comparing `s.latch` after every step. `replay-check.mjs`
  fails CI unless the replay test ran and passed, replayed exactly 100
  traces, and some trace reached each race: an exchange answered after the
  revoke, a chunk and an end sent after it, a chunk written before it and
  read after it, and a request after it. Run against a model with a wrong
  rule (a late chunk written, or a cut read as a clean end), the replay
  fails. A failure prints the seed; `QUINT_SEED=<seed>` replays it. No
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
has read of it.

| Action | Driver call |
|---|---|
| `open(r)` | `GET /l/<token>/up/local/stream/s<r>` through the proxy, until the response head |
| `chunk(r)`, `finish(r)` | the upstream sends a chunk or its end; the driver waits until latch has written it to the client's connection |
| `lateChunk(r)`, `lateFinish(r)` | the upstream sends a chunk or its end after the revoke; the driver collects anything latch writes within 300 ms |
| `read(r)` | the client takes the next frame: a chunk, the end, or the connection closing without it (the cut) |
| `ask` | a request on `s3`; waiting while the STS call is held, else its outcome |
| `answer` | the STS answers; the request's outcome |
| `revoke` | `HttpProxyState::revoke_lease` |
| relay actions, `tick` | nothing (lane D1) |

| Field of `s.latch` | Observed as |
|---|---|
| `revoked` | the lease is gone from `active_lease_summaries` and the store records it revoked |
| `stream` | per stream: open (200 head), refused (latch's revoke refusal), done (end read) or cut (closed without the end) |
| `fwd`, `got` | chunks that arrived on the client's connection, and chunks the client took |
| `streamHits` | requests the upstream received, counted by the upstream |
| `exchange` | the last `s3` request: waiting, ok (200) or refused. Refused means latch's revoke refusal: 401 for a dropped token, 403 or 502 with "revoked" in the body. Anything else is recorded as unexpected, which the model never matches |
| `stsCalls`, `cloudHits` | calls the mock STS and the mock S3 received |

## Known bugs and gaps

- **#73:** the stream loop waits on the upstream and the revoke with an
  unbiased `select!`. A chunk already waiting at the proxy when the revoke
  lands may still be written, which breaks `noBytesAfterRevoke`. The driver
  cannot schedule that race, so replay passes; the model states the rule
  the fix restores.
- **#74:** the credential cache is visible to no public API, so the cache
  part of `noExchangeAfterRevoke` is checked in the model only. A raced
  refusal answers 502, not 403.

## Bounds

The model has one agent lease and one revoke, two streams of at most two
chunks, one exchange at a time, a revocation log of one entry, time up to 6
with a timeout of two, and two faults per random trace (dropped
revoke, disconnect). Bounded checks prove nothing past these bounds, and
replay shows the code agrees with the model only on the traces replayed.
Latch's cut is checked as safety: no stream is open once the revoke takes
effect, and the replay fails if the client does not see the cut within 10
seconds. That a partition eventually heals is not checked.

## Not modelled

- The Hub's own proxy (`hub/proxy.rs`) and its OIDC exchange; they follow
  the same rule and have their own end-to-end tests, but no driver here.
- More than one lease, renewal, and revoking a parent lease that cascades.
- Upstream errors and timeouts other than the cut.
- Leases revoked from another process through the store alone.
