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

`SAFETY`, checked on every state of 100000 random traces of 50 steps:

| Property | Meaning |
|---|---|
| `dispatchOnce` | Nothing reaches the browser twice, across lost replies and restarts. |
| `sentOnlyDispatched` | A command reaches the browser only from `dispatching`; a refused operation never does. |
| `sameEpoch` | An operation is dispatched only in the epoch it was admitted in. |
| `noStalePending` | Takeover, restart and a cut leave nothing pending from an older epoch. |
| `spendHeld` | A class with spend reaches the browser only under a hold latch acked and the relay host received. |
| `noAckAfterRevoke` | Latch never sends a reserving ack once the lease is revoked, including a re-ack of a hold it already has. |
| `releasedNotSent` | A released hold was never dispatched. |
| `refusedResolved` | A refused receipt leaves no hold counting against the cap. |
| `settledOnlyEvidence` | Only adapter evidence, for a dispatched operation, settles a hold. |
| `withinCap` | Holds never exceed the cap. |
| `receiptTruth` | Latch records the outcome the relay host logged, never another. |
| `appliedCuts` | A relay host that applied the lease's revoke entry has cut the lease. |
| `dispatchedSynced` | Nothing enters `dispatching` while the relay host's revocation log is behind. |
| `spendConnected` | A class with spend enters `dispatching` only while the provider channel is up. |
| `cutBound` | An operation that enters `dispatching` after latch revoked its lease does so within the heartbeat timeout, however the channel behaves (P1's bound). |

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint typecheck spec/p6/p6.qnt
quint test spec/p6/p6.qnt
quint run spec/p6/p6.qnt --invariant SAFETY --max-steps 50 --max-samples 100000
quint run spec/p6/p6.qnt --invariant SAFETY --observation spendSent --max-steps 50 --max-samples 100000
node spec/p6/mutants.mjs
```

CI (`.github/workflows/p6.yml`) runs all of them.

- **Scenarios.** `quint test` runs 24 scripted runs: revoke during a
  payment, takeover during a pending gate, a late ack, a late intent after
  a refused receipt, a resent intent after a revoke, disconnect before and
  after dispatch, either side restarting, a query answered `missing`, a
  missed revoke entry, an overlapping sync page, paged revocation sync and
  an approval that overtakes its gate decision.
- **Observations.** Random traces are only useful if they reach the states
  SAFETY talks about. Each observation names such a state: a spend
  dispatched, a hold settled, released, reconciled or held after a
  `missing` answer, a receipt acked, a dispatch after a revoke the relay
  host had not heard of, and a cut applied from a sync page. For each one
  CI runs the simulator with `--invariant SAFETY --observation NAME`, which
  exits 0 only when some trace reaches the state without first violating
  SAFETY. A violation, an unreached observation, an unknown name or a tool
  failure all fail the job.
- **Mutants.** `mutants.mjs` removes one guard or rule at a time (the fix
  for each of the review's P0 and P1 findings, the freshness and sync
  guards on dispatch, the approval wait and the release on a refused
  receipt) and fails unless the scenarios or the SAFETY run catch every
  one. All 11 are caught: 9 by a scenario, 2 (`spend-unacked`,
  `stale-dispatch`) by SAFETY on random traces. The epoch checks on a
  decision or ack are not in the list: a takeover or restart refuses every
  operation of an older epoch before a stale reply can arrive, so removing
  them changes no reachable state. They are kept to match the prose.
- To reach the interesting states, a random trace spends at most
  `MAX_FAULTS` environment faults (disconnects, drops, takeover, restarts),
  and the step relation weights progress over background steps.

### Bounded checks

LANES asks for "P6 bounded checks". What runs is random simulation within
fixed bounds (below), not exhaustive model checking. A clean SAFETY run
shows that no violation turned up in 100000 traces of up to 50 steps; it
does not show there is none, even inside the bounds. Three things make up
for that: the observations show the traces reach every state SAFETY
constrains, the mutants show the checks catch each guard's removal, and
the scenarios pin the races the review found. Exhaustive checking was
tried: `quint verify` (Apalache, pinned in `scripts/formal-tools.sh`) takes
over two minutes for 3 steps of this model, while the violations the
review found need 8 to 15 steps, so it is not in CI. We read the row as
met by this combination, and say so here rather than call the random runs
a proof. Relay #57 asks the same question for P4.

## Bounds

Two operations, one agent lease, a cap of one, two revocation entries, five
epochs (a cut may add a sixth), six time units with a timeout of two, and
two faults per random trace (scenarios get eight). Revokes count against
MAX_REV, not the fault budget. Sync pages hold one entry, so a relay host
behind by two entries syncs in two rounds. Bounded checks prove nothing
past these bounds or that code refines the model. Liveness (a receipt is
eventually acked, a partition eventually heals) is not checked.

## Not modelled

Approval and decision expiry, tickets, revalidating the page and adapter
evidence in `ready`, approval consumption, receipt sequence numbers,
channel-bound heartbeat sequencing and P4's fresh inspection after a
handback. An approval that expires is a person's "no" here. Time is one
clock for both sides; the relay host measures silence from when a
heartbeat arrives, never earlier than its issue time, so the model's
freshness is the stricter of the two.
