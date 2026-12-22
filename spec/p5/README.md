# P5: login custody

[p5.qnt](p5.qnt) is a Quint model of login sync (latch's `docs/SEAM.md`, C2
and decisions D1 and D2): a browser extension on each of the person's
devices exports the login jar for a site that has a recipe, seals it to the
relay host, and the relay host imports it into its Identity's browser. The
provider (latch's Hub, or Relay's built-in provider) holds membership and
the revocation log and never receives a jar. It is P5 in SEAM.md.

- **Owner:** lane S3. **Version:** 1.
- **Rule:** a pull request that changes modelled behaviour updates `p5.qnt`,
  this file and, once they exist, the drivers that replay it, together.
- **Not yet replayed.** Nothing implements P5 yet. The model is checked on
  its own and constrains the seam contract and the prose, not code. Replay
  of its traces comes with Relay's extension and host import (lane F1) and
  latch's membership and revoke (lane F2); [Driver](#driver) gives the
  mapping they implement. Until then, nothing here shows that code does what
  the model does.
- The agent passkey's one-assertion window is the second part of P5, in its
  own model (lane S3's next pull request).

## Topics

Each topic SEAM.md lists for P5, and what checks it. A property is in
`SAFETY`; a scenario is a `run` in `p5.qnt`; a mutant is in
[mutants.mjs](mutants.mjs) and must be caught.

| Topic | Properties | Scenarios | Mutants |
|---|---|---|---|
| Pairing | `grantedOnly` | `repairTest`, `logoutOtherDeviceTest` | `no-grant` |
| Membership epochs | `removalHeard` | `removalHeartbeatTest`, `unavailableTest` | `no-sync` |
| Device removal | `removalBound`, `removalHeard`, `removedWiped` | `removalTest`, `removalBoundTest`, `lateHeartbeatTest`, `lateGrantTest`; window `initRemoval` | `no-fresh`, `heartbeat-arrival`, `unrevoke`, `removed-keeps-queue` |
| Key rotation (host sealing key, device key) | `currentKey`, `grantedOnly` | `hostKeyRotationTest`, `repairTest` | `old-key`, `no-grant` |
| Stale offline copies | `importFresh`, `recipeOnly`, `noDeletedSession` | `staleCopyTest`, `dropOldTest`, `expiredTest`, `unknownRecipeTest`, `tombstoneTest`; window `initStale` | `no-expiry`, `no-recipe`, `no-epoch` |
| Replay | `noReplay` | `replayTest`, `logoutOvertakesJarTest`, `retryTest` | `no-replay` |
| Deletion tombstones | `noDeletedSession`, `deletionHolds` | `tombstoneTest`, `deleteTest`, `deleteKeepsLiveTest` | `no-epoch`, `stale-select`, `delete-keeps-session` |
| Concurrent session rotation | `validKept`, `storedChecked` | `keepValidTest`, `rotationRollbackTest`, `deadImportTest`, `busyTest`, `restartTest`; window `initImporting` | `clobber`, `concurrent-import`, `restart-keeps` |
| Logout propagation | `noLoggedOutSession` | `logoutTest`, `logoutOtherDeviceTest`, `logoutOvertakesJarTest`, `logoutDropsQueueTest`, `syncOffLogoutTest`; window `initImporting` | `logout-noclear`, `logout-keeps-queue` |
| The strict sync-off switch | `offNoLoad`, `lockHolds`, `offQueueEmpty` | `syncOffTest`, `syncOffRestoreTest`, `lockTest` | `off-jar`, `off-restore`, `unlock`, `off-keeps-queue` |
| Offline devices | `offQueueEmpty`, `removedWiped`, `importFresh` | `tombstoneTest`, `staleCopyTest`, `retryTest`; window `initStale` | `off-keeps-queue`, `removed-keeps-queue`, `no-expiry` |
| Agent passkey, one assertion per approval | Next pull request | | |

## Properties

`SAFETY` holds in every state. It is checked over 100000 random traces of
50 steps, and over every trace of up to 3 steps from each bounded window
(below).

| Property | Meaning |
|---|---|
| `grantedOnly` | The host imports only from a device key the provider granted; pairing with the host alone is not enough. |
| `removalBound` | A jar from a removed device key is imported at most TIMEOUT after the removal, however the provider channel behaves (P1's bound). |
| `removalHeard` | No import from a key once any provider frame the host accepted named a log position at or past its removal. |
| `noReplay` | Each signed frame takes effect once, and a key's frames take effect in the order it sent them. |
| `currentKey` | A jar is opened only with the sealing key current at import. |
| `importFresh` | No jar older than the offline queue limit is imported. |
| `recipeOnly` | Only a jar under a recipe version the host has is imported. |
| `noDeletedSession` | The stored jar and the browser hold no synced session made before the latest deletion. |
| `deletionHolds` | Only a select made after the latest deletion re-opens the site. |
| `noLoggedOutSession` | Once the host has a device's logout, it holds no session from that device made before it. |
| `validKept` | An import never replaces a valid browser session unless the person asked. |
| `storedChecked` | Outside an import, the stored jar is one that passed the logged-in check, or none. |
| `offNoLoad` | Nothing is imported or restored while sync is off. |
| `lockHolds` | Under the strict lock, sync is off. |
| `offQueueEmpty` | An extension that learned sync is off queues no jar. |
| `removedWiped` | An extension that learned of its removal holds no queue and no selection. |

The Hub never receiving a jar, and values never reaching the agent, hold by
construction here: no provider frame and nothing the agent reads has a
session field. F1 and F2's leak tests check the implementations.

## Checks

```sh
sh scripts/formal-tools.sh quint
eval "$(sh scripts/formal-tools.sh env)"
quint typecheck spec/p5/p5.qnt
quint test spec/p5/p5.qnt
quint run spec/p5/p5.qnt --invariant SAFETY --max-steps 50 --max-samples 100000
quint run spec/p5/p5.qnt --invariant SAFETY --observation imported --max-steps 50 --max-samples 100000
quint verify spec/p5/p5.qnt --init initRemoval --step stepDevice1 --invariant SAFETY --max-steps 3
node spec/p5/mutants.mjs
```

CI (`.github/workflows/p5.yml`) runs all of them. On a machine where
another checkout may run `quint verify` at the same time, pass
`--server-endpoint localhost:PORT` (and `QUINT_SERVER=localhost:PORT` to
`mutants.mjs`) with a port of your own: by default every run uses the
Apalache server on port 8822, whichever checkout started it.

- **Scenarios.** `quint test` runs 36 scripted runs: those listed by topic
  above, a few more (a plain sync, a restore, a late grant), and one for each
  bounded window and its shared starting state that reaches that state
  exactly from `init` with the random runs' fault budget.
- **Observations.** Each names a state SAFETY talks about; CI fails unless
  some random trace reaches it without violating SAFETY first: a committed
  import (`imported`), a rollback (`rolledBack`), a jar kept out by a valid
  session (`keptValid`), an import after a removal within the bound
  (`importAfterRemoval`), a re-paired key admitted with its old one revoked
  (`secondKey`), a
  site re-selected after a deletion (`reselected`), a session cleared by a
  logout (`logoutCleared`) and an import under a rotated host key
  (`rotatedImport`). Reaching each once does not mean the traces cover every
  way into it.
- **Mutants.** `mutants.mjs` removes one guard or rule at a time, 22 in
  all, through the shared runner in `spec/tools/mutants.mjs` (the same rules
  as P6's: only an assertion failure, a SAFETY violation or an Apalache
  counterexample counts as a catch). Every one is caught by a scenario; five
  are also caught inside their bounded window on its own. The mutants show
  that these guards are checked, not that every guard is.
- **Fault budget.** A random trace spends at most `MAX_FAULTS` (4) steps that
  end things: going offline, disconnects, drops, replays, restarts,
  removals, deletions, key rotations, switch changes and the stolen device's
  jars. The step relation weights progress over background steps.

### Bounded checks

`quint verify` (Apalache) checks SAFETY over every trace of up to 3 steps
from three window states, each next to a race. A scenario reaches each
state from `init`.

| Window | Step | Starts at | What it covers |
|---|---|---|---|
| `initRemoval` | `stepDevice1` | Time 3; device 1 removed at time 1 and the revoke dropped; heartbeats issued at times 0 and 1 still on the wire; the stolen device's jar on the wire | P1's bound for device removal, a late heartbeat |
| `initImporting` | `stepDevice1` | Device 1's second jar being checked; its logout queued on the device; the first jar replayed | Logout during an import, a restart mid-import, replay |
| `initStale` | `stepDevice2` | Device 2 back online with a jar queued before a deletion; device 1's re-select on the wire | A stale offline copy after a deletion and re-select |

A window's step is every branch of `step` with the device fixed to the
window's: the other device takes no step of its own, though its frames
already on the wire are still delivered. With both devices, one window
takes Apalache about ten minutes for 3 steps; with one, one to two minutes.
So the claim is: exhaustive within 3 steps of the three windows for the
window's device, random elsewhere. A race that needs more than 3 steps, or
both devices acting, is covered only by the random runs and the scenarios.

## Bounds

- Two devices, each paired at most twice (key generations 1 and 2).
- One site with a recipe; a jar's recipe field stands for "a version the
  host has" or not.
- Two sealing key generations, two deletions.
- Seven time units; TIMEOUT 2 stands for C5's 15 seconds of silence and
  QMAX 3 for the 24 hour offline queue limit.
- Four faults per random trace (scenarios get ten).

Bounded checks prove nothing past these bounds, and nothing about whether
the code refines the model. Liveness (a jar eventually arrives, a
partition heals) is not checked.

## Not modelled

- The revocation log's paging (one atomic `pull` here; P6 checks paging).
- Pairing's SPAKE2+ exchange (C1 and the `Pairing` fixtures); here a
  pairing either completes or never started.
- The sealing and signature cryptography; a frame's key and sealing key are
  fields the host trusts once the frame passes the key check.
- Partitioned cookies, storage types and recipe contents: the recipe
  schema and its fixtures check those.
- The person's choice when an existing session blocks an import, other than
  the `replace` flag.
- Several sites, several Identities and a third-party browser (C2's R6
  exception).
- Cross-machine clock skew: one clock, as in P6.

## Driver

A driver replays a trace by mapping each action to one call and each
variable to one observed field. F1 (Relay: extension and host import) and F2
(latch: membership and revoke) implement it; the wire names are seam/v1's
sync messages.

| Action | Call |
|---|---|
| `login(d)`, `deviceRotate(d)`, `deviceLogout(d, serverSide)` | The synthetic site: sign in, rotate, sign out (ending the session on the site or not) in device d's disposable profile |
| `exportJar(d, replace, recipe)` | The extension exports the site's jar; `recipe` false uses a recipe version the host lacks |
| `selectSite(d)`, `deleteFrom(d)` | The extension's "Sync this login" and delete |
| `send(d, m)`, `dropOld(d, m)` | The extension sends a queued frame, signed with its next sequence number; drops one older than the limit |
| `contact(d)` | The extension reads the host's signed sync state |
| `pair(d)` | SPAKE2+ pairing of a new extension key with the relay host, then the host's member request |
| `receive(m)` | The host decodes and decides one sync frame; `act.arg` is the outcome tag it must return |
| `check` | The recipe's logged-in check after an import: commit or roll back |
| `restore`, `liveSignIn`, `hostRotate`, `hostSignOut` | Host browser: load the stored jar, a person's live sign-in in the viewer, the site rotating or ending the host's session |
| `deleteSite`, `setSync(on)`, `lock`, `rotateHostKey` | Host settings: delete the site, the sync switch, a strict install's lock, a new sealing key |
| `grant(k)`, `removeDevice(d)`, `heartbeat` | Provider (latch in F2): the member grant, a `device` revoke, a heartbeat |
| `hostProvider(p)`, `pull` | The host takes one provider frame; revocation sync |
| `rogueJar(d)` | A frame signed with a removed device's key, from the test's attacker |
| `goOnline(d)`, `goOffline(d)`, `connect`, `disconnect`, `drop`, `dropProvider`, `replay`, `hostRestart`, `tick` | Fault injection in the test harness |

| Variable | Observed field |
|---|---|
| `s.host.syncOn`, `locked` | `get_status` and `doctor`'s sync setting |
| `s.host.hk`, `epoch`, `selected` | The host's sync state reply |
| `s.host.jar`, `brw` | The stored jar's provenance (source device, export ID) and the browser's session, as the recipe's check and the host's log report them; never values |
| `s.host.grants`, `revoked`, `known`, `head`, `lastHb` | The host's membership and revocation log positions |
| `s.host.lastSeq` | The host's last sequence number per device key |
| `s.dev[d].queue`, `selected`, `syncOn`, `hk`, `epoch` | The extension's queue and stored state |
| `s.provider.*` | latch's membership and revocation log (F2) |
| `act.arg` on `receive` | The reply's outcome tag |
