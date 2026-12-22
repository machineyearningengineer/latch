#!/usr/bin/env node
// Checks a Quint Connect replay log of the P1 driver (spec/p1/README.md,
// "Replay"). `cargo test -- --ignored` passes when no test matches, and
// Quint Connect does not check how many traces it replayed, so CI runs the
// replay with QUINT_VERBOSE=1 and --nocapture and this script requires:
//   - the replay test itself passed;
//   - exactly the expected number of traces;
//   - with --cover, some trace reached each race the replay is for.
// CI requires coverage of the pinned-seed replay, so it cannot depend on
// the draw, and reports it for the random one.
//
// Usage: node spec/p1/replay-check.mjs <log> <traces> [--cover]
import { readFileSync } from 'node:fs'

const [log, want, flag] = process.argv.slice(2)
if (!log || !want || (flag && flag !== '--cover')) {
  console.error('usage: node spec/p1/replay-check.mjs <log> <traces> [--cover]')
  process.exit(2)
}
const cover = flag === '--cover'
const text = readFileSync(log, 'utf8')
const fail = (msg) => {
  console.error(`::error::P1 replay: ${msg}`)
  process.exit(1)
}

// CI runs `--exact p1_random_traces`, so the one test that passed is the replay.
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
    const [picksText = '', stateText = ''] = chunk.split('Next state:')
    const picks = Object.fromEntries([...picksText.matchAll(/\+ (\w+): (\w+)\n/g)].map((m) => [m[1], m[2]]))
    // The driver's state path is `s` (it compares `s.latch` and `s.cached`), so
    // `latch`'s fields print inside its record.
    const map = (name) => Object.fromEntries(
      [...(stateText.match(new RegExp(`[\\s{,]${name}: Map\\(([^)]*)\\)`))?.[1] ?? '').matchAll(/(\d+) -> "?(\w+)"?/g)]
        .map((m) => [m[1], m[2]]))
    // The driver logs what became of a late send after Quint Connect logs
    // the step, so it ends this step's text.
    const late = chunk.match(/p1-late: r=(\d+) (\w+)/)
    return {
      action, picks, stream: map('stream'), got: map('got'), closed: map('closed'),
      raced: /\+ raced: true/.test(stateText),
      late: late && { r: late[1], sent: late[2] },
    }
  })
}

// Each race, on one stream where it names one, within one trace.
const races = [
  'an exchange waiting at the revoke, abandoned by it',
  'a chunk sent after the revoke, latch\'s upstream connection already closed',
  'an end sent after the revoke, latch\'s upstream connection already closed, then the cut read',
  'a chunk written before the revoke, read after it, then the cut',
  'a stream open at the revoke, closed by it',
  'a request after the revoke',
]
const reached = Object.fromEntries(races.map((r) => [r, 0]))
let lateWritten = 0
for (const trace of traces) {
  const hit = new Set()
  let revoked = false
  let gotAtRevoke = {}
  const lateEnd = new Set()
  // Streams that read a chunk after the revoke, credited once they read the cut.
  const readLate = new Set()
  let prev = null
  for (const s of steps(trace)) {
    const r = s.picks.r
    if (s.action === 'revoke') {
      revoked = true
      gotAtRevoke = { ...s.got }
      if (s.raced && !prev?.raced) hit.add('an exchange waiting at the revoke, abandoned by it')
      if (Object.entries(s.closed).some(([k, v]) => v === 'true' && prev?.stream[k] === 'open')) {
        hit.add('a stream open at the revoke, closed by it')
      }
    } else if (revoked && (s.action === 'lateChunk' || s.action === 'lateFinish')) {
      if (!s.late || s.late.r !== r) fail(`${s.action}(${r}) has no p1-late line for its stream`)
      if (!['written', 'failed', 'closed', 'gone'].includes(s.late.sent)) fail(`unknown late outcome ${s.late.sent}`)
      // Credited only when the upstream saw latch's connection closed at
      // the send. A failed
      // write shows nothing about latch. A frame in flight at the revoke is
      // #73 and #77, which this driver cannot schedule; a late send latch
      // still accepted is counted below, not required.
      if (s.late.sent === 'written') lateWritten += 1
      // Only a send the upstream itself made and saw refused counts: after
      // `gone` the order never reached it.
      if (s.late.sent === 'closed') {
        if (s.action === 'lateChunk') hit.add('a chunk sent after the revoke, latch\'s upstream connection already closed')
        else lateEnd.add(r)
      }
    } else if (revoked && s.action === 'read') {
      if (Number(s.got[r]) > Number(gotAtRevoke[r])) readLate.add(r)
      if (lateEnd.has(r) && s.stream[r] === 'cut' && prev?.stream[r] === 'open') {
        hit.add('an end sent after the revoke, latch\'s upstream connection already closed, then the cut read')
      }
    } else if (revoked && s.action === 'open') {
      hit.add('a request after the revoke')
    }
    for (const k of readLate) {
      if (s.stream[k] === 'cut') hit.add('a chunk written before the revoke, read after it, then the cut')
    }
    prev = s
  }
  for (const race of hit) reached[race] += 1
}
for (const [race, n] of Object.entries(reached)) {
  if (n === 0 && cover) fail(`no trace reached ${race}`)
  console.log(`${n} traces: ${race}`)
}
console.log(`${lateWritten} late sends latch's upstream connection still accepted`)
// What became of the upstream's sends after the revoke (see the driver's `late`).
const late = {}
for (const m of text.matchAll(/p1-late: r=\d+ (\w+)/g)) late[m[1]] = (late[m[1]] ?? 0) + 1
for (const [what, n] of Object.entries(late)) console.log(`${n} late sends: ${what}`)
console.log(`${traces.length} traces replayed`)
