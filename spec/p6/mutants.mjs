#!/usr/bin/env node
// Mutation check for the P6 model (spec/p6/README.md, "Mutants").
//
// Each mutant removes one guard or rule from p6.qnt. The checks CI runs must
// catch every one of them: a scenario fails, or the random SAFETY run finds a
// violation. A mutant that names a bounded window must also be caught there
// on its own: `quint verify` (Apalache) from that window's init finds a
// SAFETY violation. A mutant that survives means a check is missing, and this
// script exits non-zero.
//
// Usage: node spec/p6/mutants.mjs [name ...]   (quint on PATH)
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const model = readFileSync(join(here, 'p6.qnt'), 'utf8')

// [name, what it breaks, text in p6.qnt, replacement, bounded window (optional)]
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
  ['pending-as-missing', 'a query answers missing for an unfinished operation, so a person can reconcile a hold the relay host may still dispatch (re-review P0 1, 2)',
    '      else if (st == "none") msg("missing", m.op, 0, 0, "")',
    '      else if (true) msg("missing", m.op, 0, 0, "")', 'initQuery'],
  ['heartbeat-arrival', 'the relay host counts silence from a heartbeat\'s arrival, not its issue time (re-review P1 4)',
    'else { ...r, lastHb: max(r.lastHb, m.t) }',
    'else { ...r, lastHb: s.now }', 'initLateHeartbeat'],
]

// The depth of the bounded windows; spec/p6/README.md and p6.yml use the same.
const WINDOW_STEPS = '3'

const only = new Set(process.argv.slice(2))
const dir = mkdtempSync(join(tmpdir(), 'p6-mutants-'))
const survived = []
try {
  for (const [name, what, from, to, window] of MUTANTS) {
    if (only.size && !only.has(name)) continue
    const parts = model.split(from)
    if (parts.length !== 2) throw new Error(`${name}: the text to mutate occurs ${parts.length - 1} times, expected once`)
    const file = join(dir, `${name}.qnt`)
    writeFileSync(file, parts.join(to))
    const caught = check(file)
    console.log(`${caught ? 'caught  ' : 'SURVIVED'} ${name}: ${what}${caught ? ` (${caught})` : ''}`)
    if (!caught) survived.push(name)
    if (window) {
      const bounded = verify(file, window)
      console.log(`${bounded ? 'caught  ' : 'SURVIVED'} ${name} in window ${window}`)
      if (!bounded) survived.push(`${name} (window ${window})`)
    }
  }
} finally {
  rmSync(dir, { recursive: true, force: true })
}
if (survived.length) {
  console.error(`::error::P6 mutants survived: ${survived.join(', ')}`)
  process.exit(1)
}

// Returns what caught the mutant, or '' if nothing did. Only a scenario's
// own assertion failing, or the simulator reporting a SAFETY violation,
// counts. A mutant that no longer typechecks, a runtime error or any other
// failure is an error in this script, not a catch.
function check(file) {
  run(['typecheck', file])
  const test = quint(['test', file], 'testing')
  if (test.failed.length) return `scenario ${test.failed.join(', ')}`
  const sim = quint(['run', file, '--invariant', 'SAFETY', '--max-steps', '50', '--max-samples', '100000', '--n-threads', '4'], 'running')
  if (sim.status === 'violation') return 'SAFETY'
  if (sim.status !== 'ok') throw new Error(`quint run: unexpected status ${JSON.stringify(sim.status)}`)
  return ''
}

// True if Apalache finds a SAFETY violation within WINDOW_STEPS of `init`.
function verify(file, init) {
  const r = quint(['verify', file, '--init', init, '--invariant', 'SAFETY', '--max-steps', WINDOW_STEPS], 'verifying')
  if (r.status === 'violation') return true
  if (r.status !== 'ok') throw new Error(`quint verify: unexpected status ${JSON.stringify(r.status)}`)
  return false
}

// Runs quint with --out and returns its structured result. Exit 0 or 1 with
// a result of the expected stage and no errors is an answer; anything else
// throws.
function quint(args, stage) {
  const out = join(dir, 'out.json')
  rmSync(out, { force: true })
  let status = 0
  try {
    run([...args, '--out', out])
  } catch (e) {
    if (e.status !== 1) throw e
    status = 1
  }
  const result = JSON.parse(readFileSync(out, 'utf8'))
  if (result.stage !== stage || result.errors.length) {
    throw new Error(`quint ${args[0]}: ${result.stage} with errors ${JSON.stringify(result.errors).slice(0, 500)}`)
  }
  if (stage === 'testing' && (status === 1) !== (result.failed.length > 0)) {
    throw new Error(`quint test: exit ${status} but failed ${JSON.stringify(result.failed)}`)
  }
  if (stage !== 'testing' && (status === 1) !== (result.status === 'violation')) {
    throw new Error(`quint ${args[0]}: exit ${status} but status ${JSON.stringify(result.status)}`)
  }
  return result
}

function run(args) {
  execFileSync('quint', args, { stdio: ['ignore', 'ignore', 'pipe'] })
}
