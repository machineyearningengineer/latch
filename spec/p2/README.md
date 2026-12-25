# P2: OAuth custody

Two Quint models of one OAuth token family whose refresh token rotates, and
of moving it from one machine to another. P2 is in latch's
[`docs/SEAM.md`](../../docs/SEAM.md#formal-models-quint), with the corrections
in PLAN L7.

| Model | What it is | Replayed against latch |
|---|---|---|
| [p2.qnt](p2.qnt) | What latch does today | Yes, both `latch hub push` and `latch send --move-oauth` |
| [p2_fenced.qnt](p2_fenced.qnt) | A design with fencing and durable transfer IDs | **No. It is not built** |

**A move whose reply is lost can leave two machines refreshing one token, and
repeating it can leave no machine with a token that works.** The replay
reproduces both against latch's own code (#183). The design has neither
problem, in any state within its bounds.

- **Owner:** lane M. **Version:** 1.
- **Rule:** a pull request that changes modelled behaviour updates the model,
  this file and the driver [`spec/connect/tests/p2.rs`](../connect/tests/p2.rs)
  together.
- **Whose code:** lane M owns `hub/custody_sync*.rs`, `local_clone.rs`,
  `peer_transfer.rs` and `custody/moving.rs`, and builds the design. It does
  not govern F1 or F2: they move login jars, which is P5.

## What latch does today

From `hub/custody_sync.rs`, `hub/custody_sync_client.rs`, `local_clone.rs`,
`peer_transfer.rs`, `custody/moving.rs` and `custody/refresh.rs`:

- **Read.** The source takes the account's refresh lock, waiting for a refresh
  under way, and reads its stored token. It holds the lock until the move
  ends, so no refresh starts meanwhile. `latch send` reads once a receiver has
  paired.
- **Activate.** The destination stores what it was sent over whatever it
  holds, and may refresh it from then on.
- **Confirm.** The source reads the reply and deletes the token it sent.
- **Lost reply.** The source reports an error and keeps its token.
- **Refresh.** The provider retires the old token as it issues the new one.
  The new one replaces the stored token only if that has not changed.

`SAFETY` holds in every state of `p2.qnt`:

| Property | Meaning |
|---|---|
| `cleanMove` | While no reply has been lost, at most one side holds a token outside a move, somebody has one that works, and the provider has refused nothing. |
| `storedExists` | Nobody holds a token the provider has not issued. |

Two properties custody needs do **not** hold:

| Property | Broken by | Issue |
|---|---|---|
| `possession`: somebody has a token that works, or a refresh is about to store one | a move repeated after a lost reply | #183 |
| `oneAuthority`: outside a move, at most one side holds a token it will refresh | a lost reply | #183 |

## The design

`p2_fenced.qnt` separates holding the token from being allowed to refresh
it. The source fences its token under a new transfer ID before it offers it.
The destination decides each ID once and answers a repeat with the same
decision. The source deletes its token only on `took`, and refreshes again only
on `refused`. Until it has an answer it stays fenced and asks again, or asks
to cancel. Messages may be lost, repeated, delayed and reordered, and custody
may come back the other way.

`SAFETY` holds in every state:

| Property | Meaning |
|---|---|
| `oneAuthority` | At most one host may refresh, at every step. |
| `possession` | Some host holds the newest token, or its refresh is about to store it. |
| `neverRetired` | The provider is never sent a retired token. |
| `resolvable` | A fenced source's transfer is undecided, or decided so that exactly one side has the token to use. |

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint test spec/p2/p2.qnt
quint run spec/p2/p2.qnt --invariant SAFETY --max-steps 30 --max-samples 100000
quint verify spec/p2/p2.qnt --invariant SAFETY --backend tlc
node spec/p2/mutants.mjs
cargo test -p latch-connect --test p2
QUINT_VERBOSE=1 cargo test -p latch-connect --test p2 -- --ignored --exact p2_hub_pinned_traces --nocapture > pinned.log 2>&1
node spec/p2/replay-check.mjs pinned.log 100 --cover
```

CI (`.github/workflows/p2.yml`) runs all of them, for both models, on pull
requests that change the models, the driver or the code they model.

- **Every state.** `quint verify` with TLC visits every state within the
  bounds: 2,736 for `p2.qnt` and 8,659 for `p2_fenced.qnt`. The number of
  steps is not bounded.
- **Observations.** States that some trace must reach: for `p2.qnt` the two
  known bugs, a finished move, and a refresh after it; for the design an
  undecided transfer, a taken one the source has not read, a cancel that
  worked, one that came too late, and custody that came back.
- **Mutants.** `mutants.mjs` breaks one rule at a time. All 18 are caught, 16
  by a scenario and 2 (`give-up`, `any-answer`) by the random `SAFETY` run.
- **Replay (Quint Connect).** For each way of moving a token, 100 traces of up
  to 16 steps from a pinned seed and 100 random ones, comparing `s.latch`
  after every step. The pinned traces must reach every path in
  `replay-check.mjs`, the known bugs included.
- **Scenarios against latch.** The scenarios of `p2.qnt` also run as ordinary
  tests, without Quint. Those named `known_bug` **record what latch does
  wrong**, each with its trace. They fail once latch is fixed, and the fix
  replaces them with tests of the correct result.
- **Waiting.** Four more tests check that a request needing a refresh waits
  while the token moves, and that a move waits for a refresh under way.

### The driver

Each trace starts two real sides with their own databases and keys, a
provider that rotates, and a relay between the sides. The other side is a
running Hub, or a second laptop's state.

| Action | Driver call |
|---|---|
| `read` | `push_routes_to_hub`, until it connects; or `start_peer_transfer_server` and `receive_peer_transfer`, until the bundle is sent, which the relay holds |
| `activate` | the relay passes the request and holds the reply, until the Hub's database has the token, or the receiver reports it and the relay holds its acknowledgement |
| `ack` | the relay passes the reply; the source must report the move |
| `lose` | the relay closes both connections; the source must report an error |
| `drop` | the relay closes before passing the token |
| `ask(h)` | `RefreshCoordinator::get_or_refresh_bearer`, until the provider has decided; the Hub's own coordinator on the Hub |
| `store(h)` | the provider's answer arrives and the call ends |

| Field of `s.latch` | Observed as |
|---|---|
| `holds` | the refresh token in each side's database, unsealed with its key |
| `newest`, `refused` | what the provider issued, and whether it refused a token |

## Known gaps

- **Not replayed:** the design.
- **Not modelled, tested in `custody/moving.rs`:** a login on the source while
  its token moves, whose new token stays; and a source that can't delete its
  token, which is reported as not moved.
- **Not modelled:** an archive from `latch backup --move-oauth`, which can be
  restored on two machines (#183); `latch login --hub`, which keeps the
  token only in a temporary database on the laptop; a provider that revokes the whole session when a
  retired token is used; a process killed between the provider's answer and
  the store, which loses the token under any protocol.
- **Assumed by the design:** the destination comes back. If it never does, a
  person logs in again.
- **Bounds.** One token family and two hosts. `p2.qnt`: 5 rotations and 3
  moves, one way. `p2_fenced.qnt`: 4 rotations and 3 transfers, either way.
- **Liveness** (every transfer is settled in the end) is not checked.
