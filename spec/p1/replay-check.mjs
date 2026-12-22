#!/usr/bin/env node
// Checks a Quint Connect replay log of the P1 driver (spec/p1/README.md,
// "Replay"). `cargo test -- --ignored` passes when no test matches, and
// Quint Connect does not check how many traces it replayed, so CI runs the
// replay with QUINT_VERBOSE=1 and --nocapture and this script requires:
//   - the replay test itself passed;
//   - exactly the expected number of traces;
//   - some trace reached each race the replay is for.
//
// Usage: node spec/p1/replay-check.mjs <log> <traces>
import { readFileSync } from 'node:fs'

const [log, want] = process.argv.slice(2)
if (!log || !want) {
  console.error('usage: node spec/p1/replay-check.mjs <log> <traces>')
  process.exit(2)
}
const text = readFileSync(log, 'utf8')
const fail = (msg) => {
  console.error(`::error::P1 replay: ${msg}`)
  process.exit(1)
}

// CI runs `--exact p1_random_traces`, so the one test that passed is the replay.
if (!/test result: ok\. 1 passed; 0 failed/.test(text)) fail('the replay test did not run and pass')
const traces = text.split(/\[Trace \d+\]/).slice(1)
if (traces.length !== Number(want)) fail(`replayed ${traces.length} traces, expected ${want}`)

// One step: the action, its nondet picks, and the state after it.
function steps(trace) {
  return trace.split(/\[Step \d+\]/).slice(1).map((chunk) => {
    const action = chunk.match(/Action taken: (\w+)/)?.[1]
    const [picksText = '', stateText = ''] = chunk.split('Next state:')
    const picks = Object.fromEntries([...picksText.matchAll(/\+ (\w+): (\w+)\n/g)].map((m) => [m[1], m[2]]))
    const map = (name) => Object.fromEntries(
      [...(stateText.match(new RegExp(`\\+ ${name}: Map\\(([^)]*)\\)`))?.[1] ?? '').matchAll(/(\d+) -> "?(\w+)"?/g)]
        .map((m) => [m[1], m[2]]))
    return { action, picks, stream: map('stream'), got: map('got'), closed: map('closed') }
  })
}

// Each race, on one stream where it names one, within one trace.
const races = [
  'an exchange answered after the revoke',
  'a chunk sent after the revoke',
  'an end sent after the revoke, then the cut read',
  'a chunk written before the revoke, read after it, then the cut',
  'a stream open at the revoke, closed by it',
  'a request after the revoke',
]
const reached = Object.fromEntries(races.map((r) => [r, 0]))
for (const trace of traces) {
  const hit = new Set()
  let revoked = false
  let asked = 0
  let answered = 0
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
      if (Object.entries(s.closed).some(([k, v]) => v === 'true' && prev?.stream[k] === 'open')) {
        hit.add('a stream open at the revoke, closed by it')
      }
    } else if (s.action === 'ask') {
      if (!revoked) asked += 1
    } else if (s.action === 'answer') {
      if (revoked && asked > answered) hit.add('an exchange answered after the revoke')
      answered += 1
    } else if (revoked && s.action === 'lateChunk') {
      hit.add('a chunk sent after the revoke')
    } else if (revoked && s.action === 'lateFinish') {
      lateEnd.add(r)
    } else if (revoked && s.action === 'read') {
      if (Number(s.got[r]) > Number(gotAtRevoke[r])) readLate.add(r)
      if (lateEnd.has(r) && s.stream[r] === 'cut' && prev?.stream[r] === 'open') {
        hit.add('an end sent after the revoke, then the cut read')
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
  if (n === 0) fail(`no trace reached ${race}`)
  console.log(`${n} traces: ${race}`)
}
// What became of the upstream's sends after the revoke (see the driver's `late`).
const late = {}
for (const m of text.matchAll(/p1-late: (.+)/g)) late[m[1]] = (late[m[1]] ?? 0) + 1
for (const [what, n] of Object.entries(late)) console.log(`${n} late sends: ${what}`)
console.log(`${traces.length} traces replayed`)
