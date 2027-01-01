# P2: OAuth custody

Two Quint models of one OAuth token family whose refresh token rotates, and
of moving it from one machine to another. P2 is in latch's
[`docs/SEAM.md`](../../docs/SEAM.md#formal-models-quint), with the corrections
in PLAN L7.

| Model | What it is | Replayed against latch |
|---|---|---|
| [p2.qnt](p2.qnt) | latch's commands: `latch hub push`, and `latch send --move-oauth` either way | Yes, both |
| [p2_fenced.qnt](p2_fenced.qnt) | The same protocol, message by message, on a network that may lose, repeat, delay and reorder all of them | No |

**At most one machine may refresh the token, and a move that breaks at any
point can be settled without losing it.** Both hold in every state of both
models within their bounds.

- **Owner:** lane M. **Version:** 2.
- **Rule:** a pull request that changes modelled behaviour updates the model,
  this file and the driver [`spec/connect/tests/p2.rs`](../connect/tests/p2.rs)
  together.
- **Whose code:** lane M owns `hub/custody_sync*.rs`, `local_clone.rs`,
  `peer_transfer.rs`, `custody/moving.rs` and `store/custody_moves.rs`. P2
  does not govern F1 or F2: they move login jars, which is P5.

## What latch does

- **Fence.** The source takes the account's refresh lock, waiting for a
  refresh under way. In one transaction it moves its token out of
  `account_secrets`, where every refresh reads it, into `custody_fences`, with
  a new transfer ID and the destination. Only then does it send the token.
- **Decide.** The destination decides each ID once. It stores the token and
  records `took` in one transaction. For an ID it knows it changes nothing,
  and answers with what it recorded.
- **Settle.** On `took` the source deletes its token. On `refused` it may use
  it again. With no answer it stays fenced, over restarts too. The same
  command offers the same ID again.
- **Call off.** After a failed push the source asks the Hub to refuse the
  transfer, once. The Hub refuses an ID it does not know, for good, so a push
  that arrives later does nothing. Two laptops have no such step.

`SAFETY` holds in every state of both models:

| Property | Meaning |
|---|---|
| `oneAuthority` | At most one host may refresh, at every step. |
| `possession` | Some host holds the newest token, or its refresh is about to store it. |
| `neverRetired` | The provider is never sent a retired token. |
| `resolvable` | A fenced source's transfer is undecided or refused, and it has the newest token; or it was taken, and the other host has the family. |

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint test spec/p2/p2.qnt
quint run spec/p2/p2.qnt --invariant SAFETY --max-steps 30 --max-samples 100000
quint verify spec/p2/p2.qnt --invariant SAFETY --backend tlc
node spec/p2/mutants.mjs
cargo test -p latch-connect --test p2
QUINT_VERBOSE=1 cargo test -p latch-connect --test p2 -- --ignored --exact p2_pinned_traces --nocapture > pinned.log 2>&1
node spec/p2/replay-check.mjs pinned.log 200 --cover
```

CI (`.github/workflows/p2.yml`) runs all of them, for both models, on pull
requests that change the models, the driver or the code they model, and weekly
on main.

- **Every state.** `quint verify` with TLC visits every state within the
  bounds: 22,908 for `p2.qnt` and 8,659 for `p2_fenced.qnt`. The number of
  steps is not bounded.
- **Observations.** States that some trace must reach: a finished move, a
  source behind a destination that has refreshed, a token given back, a
  call-off that came too late, a late offer of a refused transfer, and a token
  that came back; and their like in `p2_fenced.qnt`.
- **Mutants.** `mutants.mjs` breaks one rule at a time. All 20 are caught, 16
  by a scenario and 4 by the random `SAFETY` run.
- **Replay (Quint Connect).** 200 traces of up to 20 steps from a pinned seed
  and 200 random ones, comparing `s.latch` after every step. Each trace picks
  a Hub or a second laptop. The pinned traces must reach every path in
  `replay-check.mjs`.
- **Scenarios against latch.** The scenarios of `p2.qnt` also run as ordinary
  tests, without Quint. Others stop a push before and after the Hub has the
  token, as a killed process would, or cut the connection to a second laptop
  then, and check that a request needing a refresh
  waits while the token moves, and that a move waits for a refresh.

### The driver

Each trace starts two real sides with their own databases and keys, a
provider that rotates, and a relay between the sides. The other side is a
running Hub, or a second laptop's state.

| Action | Driver call |
|---|---|
| `send(h)` | `push_routes_to_hub`, or `start_peer_transfer_server` and `receive_peer_transfer`, until the relay holds the offer |
| `deliver` | the relay passes the offer and holds the answer, until the destination's database has a decision |
| `reply`, `calledOff` | the relay passes the answer; the source must report as moved what the other side took |
| `cut`, `loseReply` | the relay closes both connections; a push then connects again |
| `delay` | the relay closes the source's connection and keeps the offer |
| `arrive(id)` | the relay passes the offer it kept |
| `callOff` | the relay passes the second request, until the Hub has a decision |
| `giveUp` | the relay closes that too; the source must name the command that settles the move |
| `ask(h)` | `RefreshCoordinator::get_or_refresh_bearer`, until the provider has decided; the Hub's own coordinator on the Hub |
| `store(h)` | the provider's answer arrives and the call ends |

| Field of `s.latch` | Observed as |
|---|---|
| `holds`, `fenced` | the refresh token in each side's `account_secrets` and `custody_fences`, unsealed with its key |
| `newest`, `refused` | what the provider issued, and whether it refused a token |

## Tested, not modelled

- A login while the older token is fenced or moving: the new token stays, and
  the old transfer's answer does not touch it (`custody/moving_tests.rs`).
- An older version on either side: no login moves, and the older side keeps
  its own (`peer_transfer_tests.rs`, `sync_e2e.rs`). An older build that opens
  a newer database finds no token for a fenced account
  (`custody_moves_tests.rs`).
- A push the Hub can't save to `hub.toml`, and one it refuses: the Hub stores
  nothing, and the source gets its token back (`push_e2e.rs`).
- A second laptop that can't apply what it was sent refuses the transfer
  itself, and the source gets its token back (`peer_transfer_tests.rs`). In
  the model only a Hub refuses.
- A transfer already decided, repeated after the destination's account got
  another credential: that one stays (`push_e2e.rs`).
- A newer credential put on the Hub directly (`latch login --hub`) while an
  older login is held for it: the Hub records the older one as taken as it
  stores the new one, and the source deletes it, also if that answer is lost
  and a push asks again (`push_e2e.rs`).
- A Hub that already has a credential for the route, under a transfer it never
  saw: it refuses the login, which then works on its laptop again, unless the
  push has `--replace` and names what the Hub has. Held, in use, copied, taken
  back, pushed twice, and pushed by two laptops at once. A Hub that does not
  know this check is asked to call the transfer off first (`push_e2e.rs`).
- A command that stores a new key or login at a new URL while the older login
  is held: the hold goes before the URL is saved, and comes back if it can't be
  saved (`custody/new_url.rs`, `local_clone_tests.rs`).
- `latch custody take-back`, which a person uses to end a fence without an
  answer. It gives up `oneAuthority` if the other machine has the token, and
  says so (`custody_hold_e2e.rs`).
- `latch home move`, which offers its logins as `latch send --move-oauth` does, under the same
  fences. Its record adds two things. The destination takes an undecided transfer only if the
  account still has what it had when the move began, and refuses it for good otherwise. A move
  that fails asks the destination to refuse each undecided transfer, as the model's `callOff`
  does, and each login it did take returns under a transfer of its own, which the old home takes
  only into an empty account (`home_safety_e2e.rs`, and at random in `home_random_e2e.rs`).

## Known gaps

- **A Hub restored from a backup** has forgotten later decisions. A repeated
  push then stores a token that the Hub had already taken and refreshed. The
  same holds for a Hub that goes back to a build without transfer IDs, if a
  push from before that arrives late.
- **A laptop with version 0.3.0** does not say what its login may replace, so it
  still replaces a newer one on the Hub. Nor does a second laptop
  check: `latch send --move-oauth`, repeated, replaces a login made there since.
- **`--keep-oauth`** copies the token on purpose, and warns about it.
- **A sending laptop killed during `latch send`** is not tested: its sender runs
  on after the driver stops waiting for it. Its fence is on disk by then, and
  `moving_tests.rs` checks that a fence outlives its process.
- **Not modelled:** a provider that revokes the whole session when a retired
  token is used; a process killed between the provider's answer and the store,
  which loses the token under any protocol; one command that begins on each
  side at the same time, which `p2_fenced.qnt` does cover.
- **Bounds.** One token family and two hosts. `p2.qnt`: 3 rotations, 3
  transfers and 5 commands. `p2_fenced.qnt`: 4 rotations and 3 transfers.
- **Liveness** (every transfer is settled in the end) is not checked. A
  destination that is gone for good leaves the source fenced until a person
  ends it.
