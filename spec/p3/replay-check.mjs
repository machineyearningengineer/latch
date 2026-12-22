#!/usr/bin/env node
// Checks a Quint Connect replay log of the P3 driver (spec/p3/README.md,
// "Replay"), as spec/p1/replay-check.mjs does for P1. CI runs the replay
// with QUINT_VERBOSE=1 and --nocapture, and this script requires:
//   - the replay test itself passed;
//   - exactly the expected number of traces;
//   - with --cover, some trace reached each path the replay is for.
// CI requires coverage of the pinned-seed replay, so it cannot depend on
// the draw, and reports it for the random one.
//
// Usage: node spec/p3/replay-check.mjs <log> <traces> [--cover]
import { readFileSync } from 'node:fs'

const [log, want, flag] = process.argv.slice(2)
if (!log || !want || (flag && flag !== '--cover')) {
  console.error('usage: node spec/p3/replay-check.mjs <log> <traces> [--cover]')
  process.exit(2)
}
const cover = flag === '--cover'
const text = readFileSync(log, 'utf8')
const fail = (msg) => {
  console.error(`::error::P3 replay: ${msg}`)
  process.exit(1)
}

// CI runs one test by --exact, so the one test that passed is that replay.
if (!/test result: ok\. 1 passed; 0 failed/.test(text)) fail('the replay test did not run and pass')
const traces = text.split(/\[Trace \d+\]/).slice(1)
if (traces.length !== Number(want)) fail(`replayed ${traces.length} traces, expected ${want}`)
// Each trace starts at init and replays at least one step after it.
for (const [i, trace] of traces.entries()) {
  const actions = [...trace.matchAll(/\[Step (\d+)\]\s*Action taken: (\w+)/g)]
  if (actions.length < 2 || actions[0][1] !== '0' || actions[0][2] !== 'init') {
    fail(`trace ${i + 1} does not start at init and replay a step after it`)
  }
  if (actions.slice(1).some((a) => a[2] === 'init')) fail(`trace ${i + 1} runs init again`)
}

// One step: the action, its nondet picks, and the state after it.
function steps(trace) {
  return trace.split(/\[Step \d+\]/).slice(1).map((chunk) => {
    const action = chunk.match(/Action taken: (\w+)/)?.[1]
    const picks = Object.fromEntries([...chunk.matchAll(/\+ (\w+): (\w+)\n/g)].map((m) => [m[1], m[2]]))
    const map = (name) => Object.fromEntries(
      [...(chunk.match(new RegExp(`\\+ ${name}: Map\\(([^)]*)\\)`))?.[1] ?? '').matchAll(/"?(\w+)"? -> (\w+)/g)]
        .map((m) => [m[1], m[2]]))
    return { action, picks, held: map('held'), settled: map('settled'), refused: map('refused') }
  })
}

const paths = {
  'a refused reservation': 0,
  'a settlement over its estimate': 0,
  'a finish that kept its hold for a person': 0,
  'a charge rolled out of the window': 0,
  'a release before dispatch': 0,
  'a crash, then a reconciliation': 0,
}
for (const trace of traces) {
  const est = {}
  let crashed = false
  const hit = new Set()
  let prev = null
  for (const s of steps(trace)) {
    const { action, picks } = s
    if (action === 'reserve') {
      est[picks.o] = Number(picks.e)
      if (s.refused[picks.o] === 'true') hit.add('a refused reservation')
    }
    if ((action === 'finish' || action === 'reconcile') && Number(picks.a) > est[picks.o]) {
      const settles = action === 'reconcile' || est[picks.o] === 0 ||
        (picks.complete === 'true' && (picks.metered === 'true' || picks.error === 'true'))
      if (settles) hit.add('a settlement over its estimate')
    }
    if (action === 'finish' && est[picks.o] > 0 &&
        !(picks.complete === 'true' && (picks.metered === 'true' || picks.error === 'true'))) {
      hit.add('a finish that kept its hold for a person')
    }
    if (action === 'tick' && prev && Number(s.settled.w) < Number(prev.settled.w)) {
      hit.add('a charge rolled out of the window')
    }
    if (action === 'release') hit.add('a release before dispatch')
    if (action === 'crash') crashed = true
    if (action === 'reconcile' && crashed) hit.add('a crash, then a reconciliation')
    prev = s
  }
  for (const p of hit) paths[p] += 1
}
for (const [path, n] of Object.entries(paths)) {
  if (n === 0 && cover) fail(`no trace reached ${path}`)
  console.log(`${n} traces: ${path}`)
}
console.log(`${traces.length} traces replayed`)
