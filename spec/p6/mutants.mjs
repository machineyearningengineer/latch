#!/usr/bin/env node
// Mutation check for the P6 model (spec/p6/README.md, "Mutants").
//
// Each mutant removes one guard or rule from p6.qnt. The checks CI runs must
// catch every one of them: a scenario fails, or the random SAFETY run finds a
// violation. A mutant that survives means a check is missing, and this script
// exits non-zero.
//
// Usage: node spec/p6/mutants.mjs [name ...]   (quint on PATH)
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const model = readFileSync(join(here, 'p6.qnt'), 'utf8')

// [name, what it breaks, text in p6.qnt, replacement]
const MUTANTS = [
  ['late-intent', 'latch reserves for an operation it already has a receipt for (review P0 1)',
    'val open = not(revoked) and s.latch.receipt.get(o) == ""',
    'val open = not(revoked)'],
  ['offline-dispatch', 'the relay host dispatches while the provider channel is down (review P0 2)',
    '      current(o),\n      s.up,\n      synced,\n      fresh,',
    '      current(o),\n      synced,\n      fresh,'],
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
]

const only = new Set(process.argv.slice(2))
const dir = mkdtempSync(join(tmpdir(), 'p6-mutants-'))
const survived = []
try {
  for (const [name, what, from, to] of MUTANTS) {
    if (only.size && !only.has(name)) continue
    const parts = model.split(from)
    if (parts.length !== 2) throw new Error(`${name}: the text to mutate occurs ${parts.length - 1} times, expected once`)
    const file = join(dir, `${name}.qnt`)
    writeFileSync(file, parts.join(to))
    const caught = check(file)
    console.log(`${caught ? 'caught  ' : 'SURVIVED'} ${name}: ${what}${caught ? ` (${caught})` : ''}`)
    if (!caught) survived.push(name)
  }
} finally {
  rmSync(dir, { recursive: true, force: true })
}
if (survived.length) {
  console.error(`::error::P6 mutants survived: ${survived.join(', ')}`)
  process.exit(1)
}

// Returns what caught the mutant, or '' if nothing did. A mutant that no
// longer typechecks is an error in this script, not a catch.
function check(file) {
  run(['typecheck', file])
  if (!ok(['test', file])) return 'a scenario'
  const sim = ['run', file, '--invariant', 'SAFETY', '--max-steps', '50', '--max-samples', '100000', '--n-threads', '4']
  if (!ok(sim)) return 'SAFETY'
  return ''
}

function ok(args) {
  try {
    run(args)
    return true
  } catch (e) {
    if (e.status === 1) return false
    throw e
  }
}

function run(args) {
  execFileSync('quint', args, { stdio: ['ignore', 'ignore', 'pipe'] })
}
