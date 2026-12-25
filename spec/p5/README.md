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
- **Replayed against latch** by
  [spec/connect/tests/p5.rs](../connect/tests/p5.rs): which devices may sync,
  removal, and what the relay host hears of either
  ([latch's driver](#latchs-driver)). Relay replays the extension and the
  host's import, and the [agent passkey](#agent-passkey) model, in its own
  repository.
- The agent passkey's one-assertion window is the second part of P5, in its
  own model, [passkey.qnt](passkey.qnt): see [Agent passkey](#agent-passkey).

## Topics

Each topic SEAM.md lists for P5, and what checks it. A property is in
`SAFETY`; a scenario is a `run` in `p5.qnt`; a mutant is in
[mutants.mjs](mutants.mjs) and must be caught.

| Topic | Properties | Scenarios | Mutants |
|---|---|---|---|
| Pairing | `grantedOnly`, `noLoggedOutSession` | `repairTest`, `lostGrantTest`, `pendingLogoutTest`, `logoutOtherDeviceTest` | `no-grant`, `no-pull-grants`, `pending-logout`, `pending-seq` |
| Membership epochs | `removalHeard`, `memberFrames` | `removalHeartbeatTest`, `otherKeyBehindTest`, `reconnectTest`, `oldHeartbeatTest`, `unavailableTest`, `staleSelectTest` | `no-sync`, `no-welcome`, `old-heartbeat`, `select-stale` |
| Device removal | `removalBound`, `removalHeard`, `memberFrames`, `logoutOwnKeys`, `removedWiped`, `removedGone`, `removalOwnKeys` | `removalTest`, `offlineRemovalTest`, `restartRemovalTest`, `lostDeviceCleanedTest`, `removalOtherDeviceTest`, `removalDuringImportTest`, `removalPreviousCopyTest`, `removalWhileOffTest`, `revokedKeyTest`, `removedSelectTest`, `removalBoundTest`, `lateHeartbeatTest`, `lateGrantTest`, `lostDeviceConsentTest`, `lostDeviceOldTokenTest`, `removedKeyLogoutTest`; window `initRemoval` | `no-fresh`, `heartbeat-arrival`, `unrevoke`, `revoked-lastseq`, `revoke-jar-only`, `logout-any-key`, `removed-keeps-queue`, `removal-keeps-session`, `removal-keeps-jar`, `removal-keeps-copy`, `late-removal-keeps`, `live-removal-keeps`, `removal-any-key`, `removal-clears-live` |
| Key rotation (host sealing key, device key) | `currentKey`, `grantedOnly`, `logoutOwnKeys` | `hostKeyRotationTest`, `hostKeyRotationReplyTest`, `repairTest`, `removedKeyLogoutTest` | `old-key`, `no-grant`, `logout-any-key` |
| Stale offline copies | `importFresh`, `recipeOnly`, `noDeletedSession` | `staleCopyTest`, `dropOldTest`, `expiredTest`, `unknownRecipeTest`, `tombstoneTest`, `freshExportTest`; window `initStale` | `no-expiry`, `no-recipe`, `no-epoch` |
| Replay | `noReplay`, `noLoggedOutSession`, `effectsApplied` | `replayTest`, `logoutOvertakesJarTest`, `noJarRetryTest`, `pendingJarReplayTest`, `overtakenSelectTest`, `offReplayTest`, `copyLogoutTest` | `no-replay`, `logout-no-seq`, `unknown-key-seq`, `off-no-seq`, `jar-below-logout` |
| Deletion tombstones | `noDeletedSession`, `deletionHolds`, `selectedOnly`, `memberFrames`, `deleteHeard` | `tombstoneTest`, `deleteTest`, `deleteKeepsLiveTest`, `overtakenDeleteTest`, `deleteRetryTest`, `busyDeleteRetryTest`, `lostReplyDeleteTest`, `staleDeleteReplayTest`, `reselectTest`, `removedSelectTest` | `no-epoch`, `stale-select`, `delete-keeps-session`, `delete-by-seq`, `delete-any-epoch`, `no-not-selected`, `reselect-stuck`, `no-busy-retry`, `lost-reply-undone`, `lost-logout-undone`, `revoke-jar-only` |
| Concurrent session rotation | `validKept`, `storedChecked`, `backupsCleared` | `keepValidTest`, `rotationRollbackTest`, `deadImportTest`, `sameJarRecheckTest`, `candidateInBrowserTest`, `rollbackCandidateTest`, `busyTest`, `restartTest`, `restoreKeepsLiveTest`; window `initImporting` | `clobber`, `concurrent-import`, `commit-always`, `check-same-token`, `import-keeps-browser`, `rollback-candidate`, `keep-backup`, `restart-keeps`, `restore-over-live` |
| Logout propagation | `noLoggedOutSession`, `logoutOwnKeys` | `logoutTest`, `logoutOtherDeviceTest`, `logoutOvertakesJarTest`, `overtakenLogoutTest`, `pendingLogoutTest`, `logoutEndsImportTest`, `lostReplyLogoutTest`, `staleLogoutReplayTest`, `noJarRetryTest`, `logoutDropsQueueTest`, `syncOffLogoutTest`, `removedKeyLogoutTest`, `copyLogoutTest`; window `initImporting` | `logout-noclear`, `logout-keeps-copy`, `logout-by-seq`, `logout-le`, `logout-any-key`, `pending-logout`, `logout-keeps-queue`, `lost-reply-undone`, `lost-logout-undone` |
| The strict sync-off switch | `offNoLoad`, `lockHolds`, `offQueueEmpty` | `syncOffTest`, `offReplyTest`, `syncOffRestoreTest`, `offDuringImportTest`, `lockDuringImportTest`, `offNoRetryTest`, `offDropsSelectTest`, `offSelectTest`, `lockTest` | `off-jar`, `select-off`, `off-restore`, `off-mid-import`, `lock-mid-import`, `unlock`, `off-keeps-queue`, `off-keeps-select`, `off-reply-ignored`, `retry-jar` |
| Offline devices | `offQueueEmpty`, `removedWiped`, `importFresh` | `tombstoneTest`, `staleCopyTest`, `deleteRetryTest`, `lostReplyTest`, `offlineReplyTest`, `offNoRetryTest`, `inflightSelectTest`, `overtakenSelectTest`; window `initStale` | `off-keeps-queue`, `removed-keeps-queue`, `retry-jar`, `retry-no-reply`, `inflight-select`, `no-expiry` |
| Agent passkey, one assertion per approval | `oneAssertion`, `approvedOnly`, `challengeBound`, `withinWindow`, `noAssertAfterRevoke`, `counterIncreases` (in `passkey.qnt`) | `assertOnceTest`, `secondCeremonyTest`, `racingChallengeTest`, `crashAfterAssertTest`, `noRearmAfterCrashTest`, `crashUnloadsTest`, `expiryTest`, `lateArmTest`, `lastTickTest`, `expiryInstantTest`, `armAtExpiryTest`, `armNoCeremonyTest`, `armOtherChallengeTest`, `lateEventTest`, `crashKeepsExpiryTest`, `crashSpendsArmedTest`, `identicalSignaturesTest`, `noCrashRevokeTest`, `noCrashExpiryTest`, `revokeTest`, `cancelTest`, `serialTest`; every trace of up to 8 steps from `init` | `unbound-permit`, `late-remove`, `rearm-after-crash`, `counter-not-reserved`, `arm-expired`, `tick-no-disarm`, `revoke-keeps-loaded`, `crash-keeps-loaded`, `cancel-keeps-loaded`, `two-armed`, `arm-at-expiry`, `tick-late-disarm`, `arm-no-ceremony`, `arm-other-challenge`, `event-unloads-any`, `crash-renews`, `crash-reopens` (in `passkey-mutants.mjs`) |

## Properties

`SAFETY` holds in every state. It is checked over 100000 random traces of
50 steps, and over every trace of up to 3 steps from each bounded window
(below). Most properties read ghost fields the model keeps beside the
host's own state, so a rule removed from the host does not also remove the
evidence the property checks.

| Property | Meaning |
|---|---|
| `grantedOnly` | The host imports only from a device key the provider granted; pairing with the host alone is not enough. |
| `removalBound` | A jar from a removed device key is imported at most TIMEOUT after the removal, however the provider channel behaves (P1's bound). |
| `removalHeard` | Nothing is imported while the host has been told of a revocation log position (by the welcome or any provider frame) whose removal it has not applied, whichever key it names, nothing from a key whose removal it has applied, and nothing while the host could not admit an agent operation (channel up, log synced, heartbeat fresh; recorded at each import). |
| `noReplay` | A jar or select takes effect only with a sequence number above every frame the host has decided from that key, whatever that frame's outcome (a ghost kept apart from the host's own counter), so each takes effect once and in the order sent. |
| `currentKey` | A jar is opened only with the sealing key current at import. |
| `importFresh` | No jar older than the offline queue limit is imported. |
| `recipeOnly` | Only a jar under a recipe version the host has is imported. |
| `noDeletedSession` | The stored jar, the browser and the previous copies hold no synced session made before the latest deletion. |
| `deletionHolds` | Only a select made after the latest deletion re-opens the site. |
| `selectedOnly` | Nothing is imported into a site no member has selected. |
| `memberFrames` | A select or delete takes effect only from a key the provider granted, within P1's bound of its removal, never while the host is behind a log position it has heard of, never after it applied the key's removal, and only while the host could admit an agent operation (ghost records of each one taken). |
| `deleteHeard` | A member's delete, once decided, has moved the site past its epoch, however it was ordered against that device's other frames. |
| `noLoggedOutSession` | Once the host has a logout from a device's key, no copy holds a session made before it that the device sent with that key or an earlier one, however the logout was ordered and whether or not the key's grant had arrived. It speaks of honest frames: a lost device can put back a session it holds within `removalBound` (`lostDeviceOldTokenTest`). |
| `logoutOwnKeys` | A logout deletes nothing else: not another device's session, a later one, or one a newer key of the device sent (compared before and after each logout). |
| `effectsApplied` | Each decision took effect in the state its step left, whether or not the reply arrived: the outcome the host reports (the step's label) and its state agree. A logout has deleted what it covers, a delete moved the epoch on, a select opened the site and an import is being checked with its candidate in the browser. It reads the step's label, so a change that drops a decision's effects and its ghost evidence together is still caught. |
| `removedGone` | A host that has applied a revocation log position holds no session sent by a key removed at or before it, in any copy, whether the person's extension or a copy of the key sent it. It reads the provider's log, not the host's own record of removed keys. |
| `removalOwnKeys` | Applying a removal deletes nothing else: not another device's session, nor a live sign-in (compared before and after). |
| `validKept` | An import never replaces a valid browser session unless a member's frame says the person asked. A lost device is a member until the host hears of its removal, so its consent counts only within `removalBound`. |
| `storedChecked` | Outside an import, the stored jar is one the site accepted when it was committed, with the candidate itself in the browser (a ghost set of checked imports, each with its own ID, kept apart from rollback's choice), or none. |
| `backupsCleared` | Outside an import, there is no previous jar or session. |
| `offNoLoad` | Nothing is imported, committed, restored or selected while sync is off, and no import is in progress then. |
| `lockHolds` | Under the strict lock, sync is off. |
| `offQueueEmpty` | An extension that learned sync is off queues no jar or select. |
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

CI (`.github/workflows/p5.yml`) runs all of them on pull requests that change
the models, their tools or the latch code they replay, and weekly on main. On a machine where
another checkout may run `quint verify` at the same time, pass
`--server-endpoint localhost:PORT` (and `QUINT_SERVER=localhost:PORT` to
`mutants.mjs`) with a port of your own: by default every run uses the
Apalache server on port 8822, whichever checkout started it.

- **Scenarios.** `quint test` runs 83 scripted runs: those listed by topic
  above (including each trace from the reviews of this model), a few
  more (a plain sync, a restore after the browser lost its session), and one
  for each bounded window and its shared starting state that reaches that
  state exactly from `init` with the random runs' fault budget.
- **Observations.** Each names a state SAFETY talks about; CI fails unless
  some random trace reaches it without violating SAFETY first: a committed
  import (`imported`), a rollback (`rolledBack`), a jar kept out by a valid
  session (`keptValid`), an import after a removal within the bound
  (`importAfterRemoval`, recorded at the import), a re-paired key admitted
  with its old one revoked (`secondKey`), a site re-selected after a
  deletion (`reselected`), a logout that deleted a session (`logoutCleared`,
  recorded when it did) and an import under a rotated host key
  (`rotatedImport`). Reaching each once does not mean the traces cover every
  way into it. `removalCleared`, a removal that left nothing synced on the
  host, is reached by `removalTest`, not asked of the random traces.
- **Mutants.** `mutants.mjs` removes one guard or rule at a time, 66 in
  all, through the shared runner in `spec/tools/mutants.mjs` (the same rules
  as P6's: only an assertion failure, a SAFETY violation or an Apalache
  counterexample counts as a catch). Every one is caught by a scenario; seven
  are also caught inside their bounded window on its own. The mutants show
  that these guards are checked, not that every guard is.
- **Fault budget.** A random trace spends at most `MAX_FAULTS` (4) steps that
  end things: going offline, disconnects, drops, replays, restarts,
  removals, deletions, key rotations, switch changes and the lost device's
  frames. The step relation weights progress over background steps.

### Bounded checks

`quint verify` (Apalache) checks SAFETY over every trace of up to 3 steps
from three window states, each next to a race. A scenario reaches each
state from `init`.

| Window | Step | Starts at | What it covers |
|---|---|---|---|
| `initRemoval` | `stepDevice1` | Time 3; device 1 removed at time 1 and the revoke dropped; heartbeats issued at times 0 and 1 still on the wire; the lost device's jar on the wire | P1's bound for device removal, a late heartbeat |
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
- Two sealing key generations. Deleting the site, on the host or from an
  extension, is enabled while fewer than two deletions have been made; a
  delete applies only under the epoch it names, so at most two are made.
- Seven time units; TIMEOUT 2 stands for C5's 15 seconds of silence and
  QMAX 3 for the 24 hour offline queue limit.
- Four faults per random trace (scenarios get ten).
- The lost device's frames in random runs: a removed key of either
  generation, a jar carrying any session token from 0 (a new sign-in) to
  `MAX_TOK` (6) or a logout, with a logout count from 0 to `MAX_GEN` (2).
  Scenarios use the same action with chosen values.

Bounded checks prove nothing past these bounds, and nothing about whether
the code refines the model. Liveness (a jar eventually arrives, a
partition heals) is not checked.

## Not modelled

- The revocation log's paging (one atomic `pull` here; P6 checks paging).
- Pairing's SPAKE2+ exchange (C1 and the `Pairing` fixtures). Here
  `pair` completes it in one step: the host records the new key and asks
  the provider to admit it, and the provider grants only keys a host asked
  about. Membership needs both, so the provider alone cannot add a device;
  a provider granting a key no host paired is not modelled.
- The sealing and signature cryptography; a frame's key and sealing key are
  fields the host trusts once the frame passes the key check.
- Partitioned cookies, storage types and recipe contents: the recipe
  schema and its fixtures check those.
- The person's choice when an existing session blocks an import, other than
  the `replace` flag.
- Several sites, several Identities and a third-party browser (C2's R6
  exception). The sequence number is per key, across sites: one site's
  frame can make another's older in-flight jar or select a replay. That
  costs only progress, since logouts and deletes do not depend on it.
- The host's reply as a separate message. It reaches the extension with
  the decision if the extension is online, or is lost (`decide(m, false)`,
  a fault). Its effects on the extension are the delete retry and the
  host's state it carries, applied as at `contact` (`learn`). On the wire
  each reply's state has a counter and the extension ignores one older than
  the last it applied, so a late reply cannot undo a newer state.
- Cross-machine clock skew: one clock, as in P6.
- Recovering a select lost on the wire. The extension stays selected while
  the host's last sequence number for its key is below the select's, so a
  select dropped with no later frame from that key leaves it waiting, and
  `selectSite` is disabled. That is a liveness gap, not a safety one: F1
  must let the person select again (a new frame with a new sequence
  number), which the host takes like any select.

## Driver

A driver replays a trace by mapping each action to one call and each
variable to one observed field. F1 (Relay: extension and host import) and F2
(latch: membership and revoke) implement it; the wire names are seam/v1's
sync messages. `init` is the harness's starting state: device 1 paired
and granted, the site selected, nobody signed in. Each window's init is
the state its row in [Bounded checks](#bounded-checks) describes; the
scenario that reaches it from `init` gives the harness its setup.

| Action | Call |
|---|---|
| `login(d)`, `deviceRotate(d)`, `deviceLogout(d, serverSide)` | The synthetic site: sign in, rotate, sign out (ending the session on the site or not) in device d's disposable profile |
| `exportJar(d, replace, recipe)` | The extension exports the site's jar; `replace` is the person's consent in the extension; `recipe` false uses a recipe version the host lacks |
| `selectSite(d)`, `deleteFrom(d)` | The extension's "Sync this login" and delete |
| `send(d, m)`, `dropOld(d, m)` | The extension sends a queued frame, signed with its next sequence number; drops one older than the limit |
| `contact(d)` | The extension reads the host's signed sync state |
| `pair(d)` | SPAKE2+ pairing of a new extension key with the relay host, then the host's member request |
| `receive(m)`, `decide(m, replied)` | The host decodes and decides one sync frame; `act.arg` is the outcome tag it must return; the extension applies the state in the reply; a delete refused as busy or unavailable is queued again by the extension if the reply reaches it (`replied`, and the extension online) and it still knows that epoch |
| `check` | The recipe's logged-in check after an import: commit or roll back |
| `restore`, `loseSession`, `liveSignIn`, `hostRotate`, `hostSignOut` | Host browser: load the stored jar, clear the browser's cookies for the site, a person's live sign-in in the viewer, the site rotating or ending the host's session |
| `deleteSite`, `setSync(on)`, `lock`, `rotateHostKey` | Host settings: delete the site, the sync switch, a strict install's lock, a new sealing key |
| `grant(k)`, `removeDevice(d)`, `heartbeat` | Provider (latch in F2): the member grant, a `device` revoke, a heartbeat |
| `hostProvider(p)`, `pull` | The host takes one provider frame, and deletes what a removed key sent as it applies the revoke; revocation sync, which re-requests each paired key with no grant or revoke and takes the provider's `member` answers before its `revocations` answer (SEAM.md C2, Membership) |
| `lostKey(d, g, isLogout, tok, lo, replace)`, `lostKeyJar(d)` | A frame signed with device d's removed key of generation `g`, from a copy of that key outside the person's control: a jar carrying a session it chose (`tok` 0: a new one for its own account) or a logout, with the logout count it chose |
| `goOnline(d)`, `goOffline(d)`, `connect`, `disconnect`, `drop`, `dropProvider`, `replay`, `hostRestart`, `tick` | Fault injection in the test harness; `connect` includes the welcome |

On the wire (SEAM C2, sync channel; `fixtures/*/sync-*`):

| Model | seam/v1 |
|---|---|
| A frame of kind `jar`, `logout`, `select` or `delete` | `SyncToHost.frame`: a `sync` envelope signed by the device key, whose `SyncFrame` has that `type`. `m.d` and `m.gen` name the signing device key; `m.seq`, `m.lo`, `m.hk`, `m.epoch`, `m.t` and `m.replace` are `seq`, `logouts`, `sealing_key`, `epoch`, `exported_at_ms` and `replace`; `m.recipe` false is a `recipe_version` the host lacks |
| `receive(m)` with `act.arg` `unknown_key` from a key not paired with the host | `SyncToExtension.error` with `auth.unknown_key`; no outcome |
| `act.arg` `unknown_key` from a paired key (not granted, or removed) | outcome `not_member` |
| Every other `act.arg` | the `SyncOutcome` of the same name; `decide_sync` (Rust) and `decideSync` (TypeScript) compute it from the host's state |
| `contact(d)` | a `state` read; the extension applies the reply's `SyncState` only if its `state_seq` is not older than the last it applied |
| `pair(d)`, `grant(k)` | pairing, then `HostToProvider.member_request`; `ProviderToHost.member` |
| `removeDevice(d)` | a `revoke` with target `device` |

| Variable | Observed field |
|---|---|
| `s.host.up` | The provider channel's state |
| `s.host.syncOn`, `locked` | `get_status` and `doctor`'s sync setting |
| `s.host.hk`, `epoch`, `selected` | The host's sync state reply |
| `s.host.jar`, `brw` | The stored jar's provenance (source device and key generation, logout count, export ID) and the browser's session, as the recipe's check and the host's log report them; never values |
| `s.host.checking`, `prevJar`, `prevBrw` | Whether an import is being checked, and the previous jar and session kept for its rollback |
| `s.host.paired`, `grants`, `revoked`, `known`, `head`, `lastHb` | The host's paired keys, membership and revocation log positions |
| `s.host.lastSeq`, `logouts` | The host's last sequence number and highest logout count per device key |
| `s.dev[d].gen`, `seq`, `paired`, `removed`, `contacted`, `online` | The extension's key generation, next sequence number, pairing and removal state, whether it has read the host's state, and the harness's network switch |
| `s.dev[d].queue`, `selected`, `selSeq`, `syncOn`, `hk`, `epoch`, `logouts` | The extension's queue and stored state, with the sequence number of its last select |
| `s.dev[d].tok`, `s.valid`, `s.nextTok` | The synthetic site: each profile's session and the sessions it accepts |
| `s.toHost`, `s.toHostP`, `s.wire` | The harness's transport: frames in flight to the host, provider frames in flight, every frame sent (for replay) |
| `s.provider.*` | latch's membership and revocation log (F2) |
| `act.arg` on `receive` | The reply's outcome tag |

Every other field (`seen`, `dels`, `loSeen`, `delHeard`, `selDel`,
`imports`, `admits`, `nImp`, `heard`, `reordered`, `checked`, a frame's and a
slot's `fromCopy`, a slot's `id`, and the flags) is a ghost
for the properties and is not compared.

### latch's driver

[spec/connect/tests/p5.rs](../connect/tests/p5.rs) takes the provider's side.
latch's store and provider channel are real, without the socket. A stand-in
relay host checks every frame with `latch-seam` and applies it by the model's
rules. After each step it compares `s.provider`, `s.toHostP`, and the host's
`up`, `known`, `head`, `revoked` and members (paired, granted and not
revoked). The steps that involve neither latch nor this channel do nothing.

The model puts provider frames on the wire while the host is down. Then the
stand-in holds a second channel, as one relay host may, and latch's frames
come from there. `connect` opens a new channel, on which latch must send
nothing of what it said before: the host learns that from `pull`.

```sh
eval "$(sh scripts/formal-tools.sh env)"
cargo test -p latch-connect --test p5 -- --ignored --nocapture
```

`p5_scenarios` replays every `run` in the model, `p5_removed_device` the two
of an offline host and of pairing again, `p5_pinned_traces` 300 random traces
that must have every step latch takes part in, and `p5_random_traces` 300 from
a new seed, which it prints. A trace that does not match is kept, and the
error names the file. Add its steps to `p5.qnt` as a `run`, so that it is
replayed from then on.

## Agent passkey

[passkey.qnt](passkey.qnt) models SEAM.md's agent passkey (Passkeys and
WebAuthn): a passkey Relay holds for one Identity and site, which signs only
for a ceremony a person approved, once per approval, strictly before the
approval expires and never after a revoke. It states what lane I1's mechanism must
achieve, not how. Its authenticator has two things: a permit bound to one
challenge, and a permit consumed by the assertion itself rather than by
Relay afterwards. Without the first (mutant `unbound-permit`) a page's
ceremony for another challenge gets the one signature instead of the
approved ceremony; without the second (`late-remove`) a page racing a second
ceremony for the approved challenge gets a second signature. CDP's virtual
authenticator has neither, and failed SEAM.md's feasibility gate. The
mechanism that passed is a signer in Relay, outside Chrome: it checks the
approval, durably marks it used and reserves the counter, then signs once,
with nothing between the check and the signature.

An approval authorizes one signature over its challenge, whichever live
ceremony carries it: the page holds the challenge, so a second ceremony
with the same challenge is the same request, and it gets nothing once the
first has signed (`secondCeremonyTest`). A page that cancels a ceremony
with the armed challenge spends the approval; that costs the person a new
approval, never an extra signature.

The signer is stricter. An approval also binds the browser's request ID and
the browser run, so a second ceremony with the same challenge is refused
rather than served, and leaves the approval unused. Every signature it can
make is still one the model allows.

Processes: the person approves (C4); Relay arms one approval at a time,
marking it consumed and reserving the next signature counter value durably
before it loads the credential with a permit for the approved challenge,
and disarms at expiry, on a cancelled ceremony and on a revoke; the page
starts ceremonies with any challenge, as many as it likes; the
authenticator signs a live ceremony only while loaded and only for the
permitted challenge, and drops the credential as it signs. A crash loses the
authenticator, the live ceremonies and any assertion event not yet seen;
approvals and the stored counter survive.

| Property | Holds |
|---|---|
| `oneAssertion` | At most one assertion per approval, across crashes and racing ceremonies; each assertion is numbered, so two identical signatures count twice |
| `approvedOnly` | Every assertion belongs to an approval |
| `challengeBound` | Every assertion signs its approval's challenge |
| `withinWindow` | Every assertion falls strictly before its approval expires, as approved |
| `noAssertAfterRevoke` | Nothing is signed after a revoke |
| `counterIncreases` | The signature counter strictly increases, across crashes |

Checks (CI's `passkey` job in `.github/workflows/p5.yml` runs them all):

```sh
quint typecheck spec/p5/passkey.qnt
quint test spec/p5/passkey.qnt
quint run spec/p5/passkey.qnt --invariant SAFETY --max-steps 30 --max-samples 100000
quint run spec/p5/passkey.qnt --invariant SAFETY --observation twoAsserted --max-steps 30 --max-samples 100000
quint verify spec/p5/passkey.qnt --invariant SAFETY --max-steps 8
node spec/p5/passkey-mutants.mjs
```

- **Scenarios.** 22, listed by topic above, including both sides of the
  expiry instant, a late event for an earlier approval, a crash that must
  change no approval, and direct checks of `oneAssertion` and
  `crashedAfterAssert`.
- **Observations.** Two assertions in one trace (`twoAsserted`) and a crash
  just taken with an assertion whose event Relay never saw
  (`crashedAfterAssert`).
- **Bounded check.** `quint verify` checks SAFETY over every trace of up to
  8 steps from `init`, over every approval, ceremony slot and challenge.
  Eight steps reach one full assertion and the faults around it, not two:
  two legitimate assertions need at least nine steps (two approvals,
  ceremonies, arms and assertions, and a step that frees the first arm).
  Races between two approvals are covered by the scenarios and the random
  runs only.
- **Mutants.** 17, each removing or loosening one guard or rule, through
  the shared runner; every one is caught by a scenario, and five
  (`unbound-permit`, `late-remove`, `rearm-after-crash`, `arm-at-expiry`,
  `tick-late-disarm`) also by the 8-step check on its own.
- **Bounds.** Two approvals, three ceremony slots, two challenges, an
  approval lifetime of two ticks and five ticks in all. A challenge stands
  for everything an approval binds (challenge, RP ID, origin, account,
  agent, epoch), except the request ID and browser run above.
- **Not modelled.** The private key's custody and encryption, the inbox
  item's wording, receipts, and the browser extension that carries requests to
  the signer.

Relay's CI replays this model against its real signer: its `spec/p5` holds a copy of
`passkey.qnt`, and its `src/passkey/p5.rs` is the driver.

| Action | Call |
|---|---|
| `approve(a, c)` | A person approves inbox item a for challenge c |
| `startCeremony(i, c)`, `cancel(i)` | The test page calls `navigator.credentials.get` with challenge c, or aborts it |
| `arm(a, i)` | The signer's first half: approval a fits open request i, then one durable write marks it used and reserves the counter |
| `assertion(i)` | The signer's second half: it signs request i once. No key is ever loaded into a browser |
| `observe(a)` | Relay has returned the assertion for approval a to its request |
| `tick`, `revoke`, `crash` | The harness clock, a lease revoke, killing the browser |

| Variable | Observed field |
|---|---|
| `s.ap` | Relay's approval records |
| `s.loaded`, `s.permitCh`, `s.authCtr` | Whether the signer is between its two halves, the challenge it will sign and the counter value it reserved |
| `s.armedAp`, `s.stored`, `s.pending`, `s.revoked`, `s.now` | Relay's armed approval, stored counter, unseen events, revoke state and clock |
| `s.cer` | The test page's live ceremonies |

`asserts`, `nAsserts`, `lastCtr`, `ctrReused`, `afterRevoke` and `expAt` (each approval's expiry as approved) are ghosts.

`arm` and `assertion` are one uninterrupted step for Relay. The driver calls the signer's two
halves apart, so a crash, a tick, a cancel or a revoke can fall between them as the model
allows, and no trace is skipped. It gives two ceremonies with the same challenge the same
request ID and browser run, so only the approval's one use keeps them apart. One scenario,
which sets a state by hand to test a property, has nothing to replay.
