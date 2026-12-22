#!/usr/bin/env node
// Mutation check for the P1 model (spec/p1/README.md, "Mutants"), on the
// runner spec/p6/mutants.mjs uses.
//
// Each mutant removes one guard or rule from p1.qnt. The checks CI runs must
// catch every one of them: a scenario fails, or the random SAFETY run finds a
// violation. A mutant that survives means a check is missing, and this
// script exits non-zero.
//
// Usage: node spec/p1/mutants.mjs [name ...]   (quint on PATH)
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const model = readFileSync(join(here, 'p1.qnt'), 'utf8')

// [name, what it breaks, text in p1.qnt, replacement, and 'init' if the
// bounded check alone must catch it too]
const MUTANTS = [
  ['open-after-revoke', 'admission skips the revoke check',
    '      if (revoked)\n        s\' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "refused") })',
    '      if (false)\n        s\' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "refused") })', 'init'],
  ['revoke-keeps-streams', 'the revoke leaves open streams open until the upstream sends',
    'phase: STREAMS.mapBy(r => if (s.phase.get(r) == "open") "cut" else s.phase.get(r)),',
    'phase: s.phase,', 'init'],
  ['late-chunk-written', 'the proxy writes a chunk the upstream sent after the revoke',
    '    s\' = { ...s, lateChunk: s.lateChunk.set(r, true) },',
    '    s\' = { ...s, lateChunk: s.lateChunk.set(r, true), latch: { ...s.latch, fwd: s.latch.fwd.set(r, s.latch.fwd.get(r) + 1) } },', 'init'],
  ['late-end-written', 'the proxy writes an end the upstream sent after the revoke',
    '    s\' = { ...s, lateEnd: s.lateEnd.set(r, true) },',
    '    s\' = { ...s, lateEnd: s.lateEnd.set(r, true), phase: s.phase.set(r, "ended") },', 'init'],
  ['revoke-no-close', 'the revoke cuts a stream but leaves its connection open',
    'closed: STREAMS.mapBy(r => s.latch.closed.get(r) or s.phase.get(r) == "open") },',
    'closed: s.latch.closed },', 'init'],
  ['cut-read-as-done', 'a stream cut by the revoke ends cleanly',
    's\' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "cut") }),',
    's\' = { ...withLatch(s, { ...l, stream: l.stream.set(r, "done") }),', 'init'],
  ['read-unwritten', 'the client reads a chunk latch never wrote',
    '      if (l.got.get(r) < l.fwd.get(r))',
    '      if (l.got.get(r) <= l.fwd.get(r))', 'init'],
  ['ask-after-revoke', 'the exchange skips its first revoke check',
    'if (revoked) s\' = withLatch(s, { ...l, exchange: "refused" })\n      else if (s.cached)',
    'if (false) s\' = withLatch(s, { ...l, exchange: "refused" })\n      else if (s.cached)', 'init'],
  ['answer-after-revoke', 'the exchange uses an answer that arrived after the revoke',
    'if (revoked) s\' = { ...withLatch(s, { ...l, exchange: "refused" }), raced: true }',
    'if (false) s\' = { ...withLatch(s, { ...l, exchange: "refused" }), raced: true }', 'init'],
  ['revoke-keeps-cache', 'the revoke leaves cached credentials',
    '      cached: false,\n      rev: 1,',
    '      rev: 1,', 'init'],
  ['stale-admit', 'the relay host admits with a stale heartbeat',
    'val canAdmit = s.relay.up and synced and fresh and not(s.relay.cut)',
    'val canAdmit = s.relay.up and synced and not(s.relay.cut)', 'init'],
  ['cut-admits', 'the relay host admits after it has cut the lease',
    'val canAdmit = s.relay.up and synced and fresh and not(s.relay.cut)',
    'val canAdmit = s.relay.up and synced and fresh', 'init'],
  ['unsynced-admit', 'the relay host admits with its revocation log behind',
    'val canAdmit = s.relay.up and synced and fresh and not(s.relay.cut)',
    'val canAdmit = s.relay.up and fresh and not(s.relay.cut)'],
  ['heartbeat-arrival', 'silence counts from a heartbeat\'s arrival, not its issue time',
    'else { ...r, lastHb: max(r.lastHb, hb.t) }',
    'else { ...r, lastHb: s.now }', 'init'],
  ['heartbeat-position', 'a heartbeat naming an unapplied entry refreshes the window instead',
    'else if (hb.n > r.known) { ...r, head: hb.n }',
    'else if (false) { ...r, head: hb.n }', 'init'],
  ['stale-heartbeat', 'a heartbeat older than the newest position named still refreshes the window',
    'relay: if (hb.n < r.head) r',
    'relay: if (false) r'],
  ['warm-start', 'the relay host starts with a fresh heartbeat',
    'relay: { up: true, known: 0, head: 0, lastHb: LONG_AGO, cut: false },',
    'relay: { up: true, known: 0, head: 0, lastHb: 0, cut: false },'],
  ['welcome-position', 'the welcome on reconnecting does not name latch\'s log position',
    'relay: { ...s.relay, up: true, head: max(s.relay.head, s.rev) }',
    'relay: { ...s.relay, up: true }'],
  ['revoke-no-cut', 'applying the revoke entry does not cut',
    'relay: { ...s.relay, known: 1, head: max(s.relay.head, 1), cut: true }',
    'relay: { ...s.relay, known: 1, head: max(s.relay.head, 1) }', 'init'],
]

// The depth of the bounded check; p1.yml and spec/p1/README.md use the same.
const WINDOW_STEPS = '12'
// The diagnostics that mean a scenario's own assertion failed (see assertions()).
const ASSERTIONS = new Set(['QNT508', 'QNT511', 'QNT513'])

const only = new Set(process.argv.slice(2))
const unknown = [...only].filter((name) => !MUTANTS.some(([n]) => n === name))
if (unknown.length) {
  console.error(`::error::unknown P1 mutants: ${unknown.join(', ')}`)
  process.exit(1)
}
const dir = mkdtempSync(join(tmpdir(), 'p1-mutants-'))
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
  console.error(`::error::P1 mutants survived: ${survived.join(', ')}`)
  process.exit(1)
}

// Returns what caught the mutant, or '' if nothing did. Only a scenario's
// own assertion failing, or the simulator reporting a SAFETY violation,
// counts. A mutant that no longer typechecks, a runtime error or any other
// failure is an error in this script, not a catch.
function check(file) {
  run(['typecheck', file])
  const test = quint(['test', file], 'testing')
  if (test.failed.length) {
    assertions(file, test.failed)
    return `scenario ${test.failed.join(', ')}`
  }
  const sim = quint(['run', file, '--invariant', 'SAFETY', '--max-steps', '50', '--max-samples', '100000', '--n-threads', '4'], 'running')
  if (sim.status === 'violation') return 'SAFETY'
  if (sim.status !== 'ok') throw new Error(`quint run: unexpected status ${JSON.stringify(sim.status)}`)
  return ''
}

// Quint's --out lists a scenario that hit an evaluator error (QNT507, a
// missing map key, say) as failed with no errors, so the failed scenarios
// run again and each must report only QNT508 (an expect that does not
// hold), QNT511 (the scenario returned false, as a step under `.fail()`
// that succeeds does) or QNT513 (a scripted step is no longer enabled).
// Any other diagnostic throws.
function assertions(file, failed) {
  let text = ''
  try {
    execFileSync('quint', ['test', file, '--match', `^(${failed.join('|')})$`], { stdio: ['ignore', 'pipe', 'pipe'] })
  } catch (e) {
    text = `${e.stdout}${e.stderr}`
  }
  for (const name of failed) {
    const at = text.indexOf(`) ${name}:\n`)
    if (at < 0) throw new Error(`quint test: no diagnostic for failed scenario ${name}`)
    const codes = [...text.slice(at).split(/\n\s*\d+\) /)[0].matchAll(/Error \[(QNT\d+)\]/g)].map((m) => m[1])
    if (!codes.length || codes.some((c) => !ASSERTIONS.has(c))) {
      throw new Error(`quint test: scenario ${name} failed with ${codes.join(', ') || 'no error code'}, not an assertion`)
    }
  }
}

// True if Apalache finds a SAFETY violation within WINDOW_STEPS of `init`.
function verify(file, init) {
  // QUINT_SERVER names an Apalache endpoint of this run's own, as in
  // spec/tools/mutants.mjs: verify otherwise reuses any server on the
  // default port, another checkout's included.
  const server = process.env.QUINT_SERVER ? ['--server-endpoint', process.env.QUINT_SERVER] : []
  const r = quint(['verify', file, '--init', init, '--invariant', 'SAFETY', '--max-steps', WINDOW_STEPS, ...server], 'verifying')
  // Apalache reports a deadlock (no enabled step) as a violation too; only a
  // counterexample to SAFETY is a catch, as in spec/p6/mutants.mjs.
  if (r.status === 'violation') {
    if (r.message === 'found a counterexample') return true
    throw new Error(`quint verify: violation that is not a SAFETY counterexample: ${JSON.stringify(r.message)}`)
  }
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
