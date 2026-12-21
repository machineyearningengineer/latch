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
| `spendHeld` | A class with spend reaches the browser only under a hold latch acked. |
| `noAckAfterRevoke` | Latch never acks a dispatch intent after the lease is revoked. |
| `releasedNotSent` | A released hold was never dispatched. |
| `settledOnlySent` | Only adapter evidence for a dispatched operation settles a hold. |
| `withinCap` | Holds never exceed the cap. |
| `receiptTruth` | Latch records the outcome the relay host logged, never another. |
| `appliedCuts` | A relay host that applied the lease's revoke entry has cut the lease. |
| `cutBound` | After a revoke, nothing enters `dispatching` later than the heartbeat timeout, however the channel behaves (P1's bound). |

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint typecheck spec/p6/p6.qnt
quint test spec/p6/p6.qnt
quint run spec/p6/p6.qnt --invariant SAFETY --max-steps 50 --max-samples 100000
```

`quint test` runs the scenarios, which script revoke during a payment,
takeover during a pending gate, a late ack, disconnect after dispatch, either
side restarting, a missed revoke entry and paged revocation sync.

Random traces are only useful if they reach the states SAFETY talks about.
Each `no*` witness claims such a state is unreachable: a spend dispatched,
a hold settled, released or reconciled, a receipt acked, a dispatch after a
revoke, and a cut applied from a sync page. CI runs the simulator against
each one and fails unless it finds a counterexample. To reach them, a trace
spends at most `MAX_FAULTS` environment faults (disconnects, drops, takeover,
restarts), and the step relation weights progress over background steps.

The sample count is set so that removing `fresh` from `dispatch` is caught
(it breaks `cutBound` about 12 steps in). Removing `synced` from `dispatch`,
or the epoch checks on a decision or an ack, is not caught: `cutBound`
already allows dispatch within the timeout, and a takeover or restart
refuses every operation of an older epoch before a stale reply can arrive.
Those guards are kept to match the prose.

## Bounds

Two operations, one agent lease, a cap of one, two revocation entries, five
epochs, six time units with a timeout of two, and two faults per random
trace (scenarios get eight). Sync pages hold one entry, so a relay host
behind by two entries syncs in two rounds. Bounded checks prove nothing past
these bounds or that code refines the model. Liveness (a receipt is
eventually acked, a partition eventually heals) is not checked.
