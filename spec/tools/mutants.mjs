// Mutation check for the Quint models under spec/ (spec/p6/README.md,
// "Mutants"). Each model's own mutants.mjs lists its mutants and calls
// checkMutants.
//
// Each mutant removes one guard or rule from the model. The checks CI runs
// must catch every one of them: a scenario fails, or the random SAFETY run
// finds a violation. A mutant that names a bounded window must also be caught
// there on its own: `quint verify` (Apalache) from that window's init finds a
// SAFETY violation. A mutant that survives means a check is missing, and the
// script exits non-zero. quint must be on PATH.
//
// A mutant's checks use little more than one core, so as many mutants run at
// once as there are cores. The bounded windows run one at a time: they share
// one Apalache server.
import { execFile } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'

// One seed for both runs of a mutant's scenarios, so the re-run that reads
// diagnostics replays exactly the run --out judged. A seed drops randomized
// tests to one sample unless --max-samples says otherwise, so it does.
const TEST_SEED = '0x5eed'
const TEST_ARGS = ['--seed', TEST_SEED, '--max-samples', '10000']
// The diagnostics that mean a scenario's own assertion failed (see assertions()).
const ASSERTIONS = new Set(['QNT508', 'QNT511', 'QNT513'])

const exec = promisify(execFile)
let dir = ''
let outs = 0
// Settles once the last bounded window asked for has run.
let windows = Promise.resolve()

// Applies each mutant to the model at `path`, checks it, and exits non-zero
// if any survived. `windowSteps` is the depth of the bounded windows, which
// the model's README and workflow use too; `windowStep` names the step
// action a window's init uses, if not `step`. Mutant names given as
// arguments limit the run to them.
export async function checkMutants({ label, path, mutants, windowSteps, windowStep = {} }) {
  const model = readFileSync(path, 'utf8')
  const only = new Set(process.argv.slice(2))
  dir = mkdtempSync(join(tmpdir(), `${label.toLowerCase()}-mutants-`))
  const survived = []
  const queue = mutants.filter(([name]) => !only.size || only.has(name))
  const work = async () => {
    for (let next = queue.shift(); next; next = queue.shift()) {
      const [name, what, from, to, window] = next
      const parts = model.split(from)
      if (parts.length !== 2) throw new Error(`${name}: the text to mutate occurs ${parts.length - 1} times, expected once`)
      const file = join(dir, `${name}.qnt`)
      writeFileSync(file, parts.join(to))
      const caught = await check(file)
      console.log(`${caught ? 'caught  ' : 'SURVIVED'} ${name}: ${what}${caught ? ` (${caught})` : ''}`)
      if (!caught) survived.push(name)
      if (window) {
        const turn = windows.then(() => verify(file, window, windowStep[window] ?? 'step', windowSteps))
        windows = turn.catch(() => {})
        const bounded = await turn
        console.log(`${bounded ? 'caught  ' : 'SURVIVED'} ${name} in window ${window}`)
        if (!bounded) survived.push(`${name} (window ${window})`)
      }
    }
  }
  try {
    await Promise.all(Array.from({ length: availableParallelism() }, work))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  if (survived.length) {
    console.error(`::error::${label} mutants survived: ${survived.join(', ')}`)
    process.exit(1)
  }
}

// Returns what caught the mutant, or '' if nothing did. Only a scenario's
// own assertion failing, or the simulator reporting a SAFETY violation,
// counts. A mutant that no longer typechecks, a runtime error or any other
// failure is an error in this script, not a catch.
async function check(file) {
  await run(['typecheck', file])
  const test = await quint(['test', file, ...TEST_ARGS], 'testing')
  if (test.failed.length) {
    await assertions(file, test.failed)
    return `scenario ${test.failed.join(', ')}`
  }
  const sim = await quint(['run', file, '--invariant', 'SAFETY', '--max-steps', '50', '--max-samples', '100000', '--n-threads', '4'], 'running')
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
async function assertions(file, failed) {
  let text = ''
  try {
    await run(['test', file, ...TEST_ARGS, '--match', `^(${failed.join('|')})$`])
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

// True if Apalache finds a SAFETY violation within `steps` steps of `init`.
async function verify(file, init, step, steps) {
  const args = ['verify', file, '--init', init, '--step', step, '--invariant', 'SAFETY', '--max-steps', steps]
  // QUINT_SERVER names an Apalache server port of its own, so a run does not
  // share the default one with another checkout's.
  if (process.env.QUINT_SERVER) args.push('--server-endpoint', process.env.QUINT_SERVER)
  const r = await quint(args, 'verifying')
  // Apalache reports a deadlock (no enabled step) as a violation too; only a
  // counterexample to SAFETY is a catch.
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
async function quint(args, stage) {
  const out = join(dir, `out-${outs++}.json`)
  let status = 0
  try {
    await run([...args, '--out', out])
  } catch (e) {
    if (e.code !== 1) throw e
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
  return exec('quint', args, { maxBuffer: Infinity })
}
