#!/usr/bin/env node
// Mutation check for the P6 model (spec/p6/README.md, "Mutants"). The runner
// is spec/tools/mutants.mjs.
//
// Usage: node spec/p6/mutants.mjs [name ...]   (quint on PATH)
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkMutants } from '../tools/mutants.mjs'

const here = dirname(fileURLToPath(import.meta.url))

// [name, what it breaks, text in p6.qnt, replacement, bounded window (optional)]
const MUTANTS = [
  ['late-intent', 'latch reserves for an operation it already has a receipt for (review P0 1)',
    'val open = not(revoked) and s.latch.receipt.get(o) == ""',
    'val open = not(revoked)'],
  ['offline-dispatch', 'the relay host dispatches while the provider channel is down (review P0 2)',
    '      idle,\n      s.up,\n      synced,\n      fresh,',
    '      idle,\n      synced,\n      fresh,'],
  ['overlap-page', 'a page with an already-applied entry drops its latest_seq (review P0 3)',
    'else if (not(fits)) raised',
    'else if (not(fits)) r'],
  ['query-silent', 'the relay host does not answer a query for an unfinished operation (review P1 4)',
    'toLatch: s.toLatch.union(Set(answer)) },',
    'toLatch: if (FINAL.contains(st)) s.toLatch.union(Set(answer)) else s.toLatch },'],
  ['ack-after-revoke', 'latch re-acks a dispatched hold after the revoke (review P1 5)',
    'val outcome = if (grant or (open and h == "dispatched")) "reserved" else "refused"',
    'val outcome = if (grant or (s.latch.receipt.get(o) == "" and h == "dispatched")) "reserved" else "refused"'],
  ['spend-unacked', 'the relay host dispatches spend from `ready`, without an ack (review P1 5)',
    'or { st == "ready" and not(sp), st == "reserved" and sp },',
    'or { st == "ready", st == "reserved" and sp },'],
  ['settle-on-receipt', 'a `done` receipt settles a hold without adapter evidence (review P1 5)',
    '      else if (m.x == "refused") "released"\n      else "held"',
    '      else if (m.x == "refused") "released"\n      else if (m.x == "done") "settled"\n      else "held"'],
  ['unsynced-dispatch', 'the relay host dispatches with its revocation log behind (review P1 5)',
    '      s.up,\n      synced,\n      fresh,\n      s\' = { ...s,\n        relay: withStage(s.relay, o, "dispatching"),',
    '      s.up,\n      fresh,\n      s\' = { ...s,\n        relay: withStage(s.relay, o, "dispatching"),'],
  ['stale-dispatch', 'the relay host dispatches without a fresh heartbeat (P1\'s bound)',
    '      synced,\n      fresh,\n      s\' = { ...s,\n        relay: withStage(s.relay, o, "dispatching"),',
    '      synced,\n      s\' = { ...s,\n        relay: withStage(s.relay, o, "dispatching"),'],
  ['approval-first', 'an approval that overtakes its gate decision is lost (review P2)',
    '      s.relay.stage.get(o) != "described",\n',
    ''],
  ['refused-keeps-hold', 'a refused receipt leaves the hold counting (cap leak)',
    'else if (m.x == "refused") "released"',
    'else if (m.x == "refused") h'],
  ['pending-as-missing', 'a query answers missing for an unfinished operation, so a person can reconcile a hold the relay host may still dispatch (re-review P0 1, 2)',
    '      else if (st == "none") msg("missing", m.op, 0, 0, "")',
    '      else if (true) msg("missing", m.op, 0, 0, "")', 'initQuery'],
  ['heartbeat-arrival', 'the relay host counts silence from a heartbeat\'s arrival, not its issue time (re-review P1 4)',
    'else { ...r, lastHb: max(r.lastHb, m.t) }',
    'else { ...r, lastHb: s.now }', 'initLateHeartbeat'],
  ['busy-handback', 'control goes back to the agent while a command is at the driver (review 3 P0 1)',
    '    not(s.relay.cut),\n    idle,\n',
    '    not(s.relay.cut),\n'],
  ['busy-dispatch', 'a second command goes to the driver while one is outstanding (review 3 P0 1)',
    '      current(o),\n      idle,\n',
    '      current(o),\n'],
  ['gate-survives-revoke', 'a person can answer a gate the revoke covered (review 3 P0 2)',
    '          gated: if (lease) OPS.mapBy(_ => false) else s.latch.gated },',
    '          gated: s.latch.gated },'],
]

// The depth of the bounded windows; spec/p6/README.md and p6.yml use the same.
await checkMutants({ label: 'P6', path: join(here, 'p6.qnt'), mutants: MUTANTS, windowSteps: '3' })
