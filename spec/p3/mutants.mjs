#!/usr/bin/env node
// Mutation check for the P3 model (spec/p3/README.md, "Mutants"), on the
// runner spec/p1/mutants.mjs uses.
//
// Each mutant removes one guard or rule from p3.qnt. The checks CI runs must
// catch every one of them: a scenario fails, or the random SAFETY run finds a
// violation. A mutant that survives means a check is missing, and this
// script exits non-zero.
//
// Usage: node spec/p3/mutants.mjs [name ...]   (quint on PATH)
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const model = readFileSync(join(here, 'p3.qnt'), 'utf8')

// [name, what it breaks, text in p3.qnt, replacement, and 'init' if the
// bounded check alone must catch it too]
const MUTANTS = [
  ['one-scope', 'admission checks only the worktree scope, not the sibling caps',
    'def fits(o: int, est: int): bool = OP_SCOPES.get(o).forall(',
    'def fits(o: int, est: int): bool = Set("w").forall(', 'init'],
  ['holds-ignored', 'admission counts settled spend but not holds',
    'forall(sc => committed(sc) + est <= CAP.get(sc))',
    'forall(sc => s.latch.settled.get(sc) + est <= CAP.get(sc))', 'init'],
  ['estimate-ignored', 'admission checks what is committed but not the estimate',
    'forall(sc => committed(sc) + est <= CAP.get(sc))',
    'forall(sc => committed(sc) <= CAP.get(sc))', 'init'],
  ['strict-cap', 'admission refuses an estimate that exactly fills the cap',
    'forall(sc => committed(sc) + est <= CAP.get(sc))',
    'forall(sc => committed(sc) + est < CAP.get(sc))'],
  ['refusal-holds', 'a refused admission still holds its estimate',
    'val stage = if (fits(o, est)) "held" else "refused"',
    'val stage = "held"', 'init'],
  ['release-dispatched', 'a dispatched hold is released without a charge',
    '    s.ops.get(o).stage == "held",\n    s\' = moved(s, setStage(s.ops, o, "released"), s.now),',
    '    Set("held", "dispatched").contains(s.ops.get(o).stage),\n    s\' = moved(s, setStage(s.ops, o, "released"), s.now),', 'init'],
  ['settle-cut', 'a cut, unmetered response is settled instead of kept for a person',
    'if (s.ops.get(o).est == 0 or (complete and (metered or error)))',
    'if (true)'],
  ['keep-zero', 'a zero estimate is kept for a person instead of settled',
    'if (s.ops.get(o).est == 0 or (complete and (metered or error)))',
    'if (complete and (metered or error))'],
  ['crash-releases', 'a crash releases holds',
    '{ ...s.ops.get(o), stage: "unresolved" }',
    '{ ...s.ops.get(o), stage: "released" }', 'init'],
  ['reconcile-twice', 'a charged operation can be reconciled again',
    '    s.ops.get(o).stage == "unresolved",\n    s\' = charge(s, o, actual, "reconciled"),',
    '    Set("unresolved", "settled", "reconciled").contains(s.ops.get(o).stage),\n    s\' = charge(s, o, actual, "reconciled"),', 'init'],
  ['long-window', 'a settled charge keeps counting after its window',
    'now - op.at < WINDOW',
    'now - op.at <= WINDOW'],
  ['short-window', 'a settled charge stops counting before its window ends',
    'now - op.at < WINDOW',
    'now - op.at < WINDOW - 1'],
  ['holds-age', 'time passing releases holds kept for a person',
    "s' = moved(s, s.ops, s.now + 1),",
    "s' = moved(s, OPS.mapBy(o => if (s.ops.get(o).stage == \"unresolved\") { ...s.ops.get(o), stage: \"released\" } else s.ops.get(o)), s.now + 1),", 'init'],
]

// The depth of the bounded check; p3.yml and spec/p3/README.md use the same.
const WINDOW_STEPS = '5'
// The diagnostics that mean a scenario's own assertion failed (see assertions()).
const ASSERTIONS = new Set(['QNT508', 'QNT511', 'QNT513'])

const only = new Set(process.argv.slice(2))
const unknown = [...only].filter((name) => !MUTANTS.some(([n]) => n === name))
if (unknown.length) {
  console.error(`::error::unknown P3 mutants: ${unknown.join(', ')}`)
  process.exit(1)
}
const dir = mkdtempSync(join(tmpdir(), 'p3-mutants-'))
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
  console.error(`::error::P3 mutants survived: ${survived.join(', ')}`)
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
