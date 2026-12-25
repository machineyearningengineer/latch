# P6: the action lifecycle

[p6.qnt](p6.qnt) is a Quint model of one `action` going through the
[Action lifecycle](../../docs/SEAM.md#action-lifecycle): admission,
`describe`, the decision or approval, the dispatch intent and its ack,
dispatch, the receipt and its ack. It composes that table with the parts of
P1 (revoke and the C5 revocation log), P3 (holds against a cap) and P4
(epochs, takeover and handback) it depends on, over a lossy provider channel
where either side may restart. It is P6 in latch's `docs/SEAM.md`.

- **Owner:** lane S2. **Version:** 1.
- **Rule:** a pull request that changes modelled behaviour updates `p6.qnt`,
  this file and, once they exist, the drivers that replay it, together.
- **Not yet replayed.** The model is checked on its own. Replay of its
  traces against a real driver comes with Relay's provider client (lane G)
  and latch's provider side (lane D1); until then it constrains the seam
  contract and the prose, not code.

## Properties

`SAFETY` holds in every state. It is checked over 100000 random traces of
50 steps, and over every trace of up to 3 steps from each bounded window
(below):

| Property | Meaning |
|---|---|
| `dispatchOnce` | Nothing reaches the browser twice, across lost replies and restarts. |
| `sentOnlyDispatched` | A command reaches the browser only from `dispatching`; a refused operation never does. |
| `sameEpoch` | An operation is dispatched only in the epoch it was admitted in. |
| `noStalePending` | Takeover, restart and a cut leave nothing pending from an older epoch. |
| `spendHeld` | A class with spend reaches the browser only under a hold latch acked and the relay host received. |
| `noAckAfterRevoke` | Latch never sends a reserving ack once the lease is revoked, including a re-ack of a hold it already has. |
| `releasedNotSent` | A released hold was never dispatched. |
| `refusedResolved` | A refused receipt leaves nothing counting against the cap. |
| `heldFinished` | A hold waits for a person, or a person reconciles it, only once the relay host has finished the operation. |
| `noDispatchAfterHeld` | Nothing enters `dispatching` or reaches the browser while its hold waits for a person or after a person reconciled it. |
| `oneInFlight` | At most one command is outstanding at the driver, across takeover and handback (P4). |
| `noApprovalAfterRevoke` | Latch sends no approval, not even a no, after the lease is revoked: the revoke closed the gate. |
| `settledOnlyEvidence` | Only adapter evidence, for a dispatched operation, settles a hold. |
| `withinCap` | Holds never exceed the cap. |
| `receiptTruth` | Latch records the outcome the relay host logged, never another. |
| `appliedCuts` | A relay host that applied the lease's revoke entry has cut the lease. |
| `dispatchedSynced` | Nothing enters `dispatching` while the relay host's revocation log is behind. |
| `spendConnected` | A class with spend enters `dispatching` only while the provider channel is up. |
| `cutBound` | An operation that enters `dispatching` after latch revoked its lease does so within the heartbeat timeout, however the channel behaves (P1's bound). The timeout counts from a heartbeat's issue time. |

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint typecheck spec/p6/p6.qnt
quint test spec/p6/p6.qnt
quint run spec/p6/p6.qnt --invariant SAFETY --max-steps 50 --max-samples 100000
quint run spec/p6/p6.qnt --invariant SAFETY --observation spendSent --max-steps 50 --max-samples 100000
quint verify spec/p6/p6.qnt --init initQuery --invariant SAFETY --max-steps 3
node spec/p6/mutants.mjs
```

CI (`.github/workflows/p6.yml`) runs all of them on pull requests that change
the model or its tools, and weekly on main.

- **Scenarios.** `quint test` runs 35 scripted runs. They cover:
  - revoke during a payment, and takeover during a pending gate;
  - a late ack, and a late intent after a refused receipt;
  - a resent intent after a revoke;
  - disconnect before and after dispatch, and either side restarting;
  - a query answered `pending`, a person unable to reconcile a hold the
    relay host may still dispatch, and a refusal after that query;
  - a payment whose ack is still on the wire;
  - dispatch one tick past the timeout, and a heartbeat delivered late;
  - a missed revoke entry, an overlapping sync page and paged revocation
    sync;
  - an approval that overtakes its gate decision;
  - handback and a second dispatch while a command is at the driver;
  - a gate closed by a revoke;
  - reaching each bounded window's state exactly, from `init` with the
    random runs' fault budget.
- **Observations.** Random traces are only useful if they reach the states
  SAFETY talks about. Each observation names such a state:
  - a spend dispatched;
  - a hold settled, released or reconciled;
  - a query answered `pending`;
  - a receipt acked;
  - a dispatch after a revoke the relay host had not heard of;
  - a cut applied from a sync page.

  For each one CI runs the simulator with
  `--invariant SAFETY --observation NAME`. It exits 0 only when some trace
  reaches the state without first violating SAFETY. A violation, an
  unreached observation, an unknown name or a tool failure all fail the
  job. Reaching each state once does not mean the traces cover every way
  into it.
- **Bounded windows.** See Bounded checks below.
- **Mutants.** `mutants.mjs` (with the runner it shares with P5,
  `spec/tools/mutants.mjs`) removes one guard or rule at a time: the fix
  for each review finding, the freshness and sync guards on dispatch, the
  approval wait and the release on a refused receipt. It fails unless the
  checks catch every one. It reads Quint's structured `--out` results. A
  scenario catch must report only QNT508 (an expect that does not hold),
  QNT511 (the scenario returned false) or QNT513 (a scripted step is no
  longer enabled); the script re-runs failed
  scenarios to read those codes, because `--out` lists one that hit an
  evaluator error as failed too; both runs use one seed, so the re-run
  replays the run judged. A simulator catch must be a `violation` status,
  and an Apalache catch must also be a counterexample to SAFETY, not a
  deadlock. A typecheck failure, an evaluator error or any other
  tool failure fails the script. All 16 are caught by a scenario. The two
  mutants of the second review's findings are also caught by their
  bounded window on its own. The mutants show that these particular guards are checked, not that
  every guard is.

  The epoch checks on a decision or ack are not in the list. A takeover or
  restart refuses every operation of an older epoch before a stale reply
  can arrive, so removing those checks changes no reachable state. They
  are kept to match the prose.
- **Fault budget.** To reach the interesting states, a random trace spends
  at most `MAX_FAULTS` environment faults (disconnects, drops, takeover,
  restarts), and the step relation weights progress over background steps.

### Bounded checks

LANES asks for "P6 bounded checks". Random simulation alone does not meet
that. A clean SAFETY run shows that no violation turned up in 100000
traces of up to 50 steps. It does not show there is none, even inside the
bounds. The second review found two races (a refused payment that stayed
counted, a dispatch after a person reconciled) that the random runs had
missed.

So P6 adds exhaustive checks where the races are. `quint verify`
(Apalache, pinned in `scripts/formal-tools.sh`) checks SAFETY over every
trace of up to 3 steps from two window states. Each state is reachable,
and a scenario reaches it:

| Window | Starts at | What it covers |
|---|---|---|
| `initQuery` | Latch restarted after reserving, its `receipt_query` on the wire | Every answer, reconcile, dispatch, takeover, receipt and fault in the next 3 steps (re-review P0 1 and 2) |
| `initLateHeartbeat` | Time 3, a heartbeat issued at time 1 on the wire, the lease revoked at time 1 and its revoke dropped | Every delivery, tick and dispatch in the next 3 steps (P1's bound, re-review P1 4) |

Both of the second review's findings, put back as mutants, are caught
inside their window within 3 steps. That catch is the invariant that
names the bad state, not its full consequence. In `initQuery`,
`heldFinished` fails at step 2, when latch holds a payment for a person
that Relay has not finished. The dispatch that follows would come at step
4, and a refused receipt leaving it counted at step 6. Those later steps
are past the window; the invariant is what makes 3 steps enough. From `INIT`, Apalache needs over two minutes for 3
steps, and the full lifecycle needs 8 to 15. So the windows start next to
the races instead of from the beginning.

We read the row as met by these windows together with the random runs,
the observations and the mutants, within the bounds below. The claim is
limited to that: exhaustive within 3 steps of the two windows, random
elsewhere. A race that needs more than 3 steps from a window, or starts
elsewhere, is covered only by the random runs and the scenarios. Relay
#57 asks the same question for P4.

## Bounds

The model has:
- two operations, one agent lease and a cap of one;
- two revocation entries;
- five epochs (a cut may add a sixth);
- six time units with a timeout of two;
- two faults per random trace (scenarios get eight).

Revokes count against MAX_REV, not the fault budget. Sync pages hold one
entry, so a relay host behind by two entries syncs in two rounds. Bounded
checks prove nothing past these bounds, and nothing about whether the code
refines the model. Liveness (a receipt is eventually acked, a partition
eventually heals) is not checked.

## Not modelled

The model leaves out:
- approval and decision expiry (an approval that expires is a person's
  "no" here);
- tickets;
- revalidating the page and adapter evidence in `ready`;
- approval consumption;
- receipt sequence numbers;
- channel-bound heartbeat sequencing;
- P4's fresh inspection after a handback;
- a relay host that loses its log, so a query is never answered `missing`.

Time is one clock for both sides, as on one machine. Silence counts from a
heartbeat's issue time. Across machines the bound in `cutBound` grows by
how far the provider's clock runs ahead (SEAM.md C5).
