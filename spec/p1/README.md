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

Bytes already sent cannot be recalled. A chunk the client received before
the revoke stays received. The revoke stops every byte after it: a chunk
the upstream sends after the revoke never reaches the client, which gets
the cut instead, and a stream open at the revoke never ends with a clean
end the client could take for a complete response.

## Properties

`SAFETY` holds in every state:

| Property | Meaning |
|---|---|
| `noAdmitAfterRevoke` | No request on the lease reaches the upstream after the revoke. |
| `noBytesAfterRevoke` | No chunk reaches the client after the revoke, and none it received is lost. |
| `cutNotDone` | A stream open at the revoke ends cut, never done. |
| `noExchangeAfterRevoke` | After the revoke: no provider call, no credentialed request upstream and no cached credentials, whether the exchange was asked after the revoke, asked before and answered after, or cached before. |
| `appliedCuts` | A relay host that applied the revoke entry has cut the lease. |
| `cutBound` | The relay host admits nothing later than `TIMEOUT` after the revoke, however the channel behaves (SEAM C5). |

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
cargo test -p latch-connect --test p1 -- --ignored
```

CI (`.github/workflows/p1.yml`) runs all of them on every pull request.

- **Scenarios.** `quint test` runs five scripted runs: a stream cut
  mid-response, an exchange answered after the revoke, credentials cached
  before it, a partition that drops the revoke, and a revoke lost on a live
  channel with a heartbeat delivered late.
- **Random traces.** 100000 traces of up to 30 steps under `SAFETY`.
- **Observations.** Each names a state `SAFETY` talks about, which some
  trace must reach without violating it: a stream cut after it received
  data, a refused open, a raced exchange, a refusal of cached credentials,
  a relay admit after the revoke and a relay cut. Reaching each once does
  not mean every way into it is covered.
- **Bounded check.** `quint verify` (Apalache, pinned in
  `scripts/formal-tools.sh`) checks `SAFETY` over every trace of up to 12
  steps from `init`, in about four minutes. Each race the scenarios script
  fits in 12 steps; the longest, a relay admit on a late heartbeat after a
  lost revoke, takes 7. Locally the
  same check passes at 14 steps in 13 minutes. Past 12 steps, coverage is
  the random traces only.
- **Mutants.** `mutants.mjs` removes one guard or rule at a time and fails
  unless the checks catch every one, using P6's runner: a scenario catch
  must be an assertion failure, a simulator or Apalache catch a
  `violation`. It covers each revoke check on a stream and on the
  exchange, the purge of cached credentials, the relay host's freshness
  and sync guards, counting silence from issue time, a heartbeat or
  welcome naming the log position, and the cut on applying the entry. All
  12 are caught by a scenario. The bounded check alone also catches 10 of
  them within 12 steps; the two it misses, admitting while the log is
  behind and a welcome that does not name the position, break no SAFETY
  property within the timeout, because the stale-heartbeat bound still
  holds, and are caught by the scenarios' expectations. The mutants show
  that these guards are checked, not that every guard is.
- **Replay (Quint Connect).** The driver generates 100 random traces of up
  to 30 steps with `quint run --mbt` and replays each against a fresh
  laptop proxy, comparing `s.latch` after every step. A failure prints the
  seed; `QUINT_SEED=<seed>` replays it. No mismatch has been found, so
  there are no regression traces yet; a mismatch becomes one, under
  `spec/p1/traces/`, recording correct behaviour or linking the issue for a
  known bug.

### The driver

[`spec/connect/tests/p1.rs`](../connect/tests/p1.rs) starts, for each
trace, a `HttpProxyState` with one lease on two routes: `stream`, an
API-key route to an upstream the driver feeds one chunk at a time, and
`s3`, an OIDC route whose STS answers only when the trace says so, in front
of a mock S3.

| Action | Driver call |
|---|---|
| `open(r)` | `GET /l/<token>/up/local/stream/s<r>` through the proxy |
| `chunk(r)`, `lateChunk(r)` | the upstream sends one chunk; the client reads the next chunk |
| `finish(r)` | the upstream ends the response; the client reads the end |
| `ask` | a request on `s3`; waiting while the STS call is held, else its status |
| `answer` | the STS answers; the request's status |
| `revoke` | `HttpProxyState::revoke_lease` |
| relay actions, `tick` | nothing (lane D1) |

| Field of `s.latch` | Observed as |
|---|---|
| `revoked` | the driver called `revoke_lease` |
| `stream`, `got` | per stream: refused (non-2xx), chunks received, clean end (done) or error (cut) |
| `streamHits` | requests the upstream received |
| `exchange` | the last `s3` request: waiting, ok (200) or refused |
| `stsCalls`, `cloudHits` | calls the mock STS and the mock S3 received |

## Bounds

The model has one agent lease and one revoke, two streams of at most two
chunks, one exchange at a time, a revocation log of one entry, time up to 6
with a timeout of two, and two faults per random trace (dropped
revoke, disconnect). Bounded checks prove nothing past these bounds, and
replay shows the code agrees with the model only on the traces replayed.
Liveness (a cut stream eventually closes, a partition heals) is not
checked.

## Not modelled

- The Hub's own proxy (`hub/proxy.rs`) and its OIDC exchange; they follow
  the same rule and have their own end-to-end tests, but no driver here.
- More than one lease, renewal, and revoking a parent lease that cascades.
- Upstream errors and timeouts other than the cut.
- Leases revoked from another process through the store alone.
