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

// Each race: actions before and after the revoke within one trace.
const races = {
  'an exchange answered after the revoke': (pre, post) =>
    post.includes('answer') && pre.filter((a) => a === 'ask').length > pre.filter((a) => a === 'answer').length,
  'a chunk sent after the revoke': (_, post) => post.includes('lateChunk'),
  'an end sent after the revoke': (_, post) => post.includes('lateFinish'),
  'a chunk written before the revoke, read after it': (pre, post) =>
    pre.includes('chunk') && post.includes('read'),
  'a request after the revoke': (_, post) => post.includes('open'),
}
const reached = Object.fromEntries(Object.keys(races).map((r) => [r, 0]))
for (const trace of traces) {
  const acts = [...trace.matchAll(/Action taken: (\w+)/g)].map((m) => m[1])
  const at = acts.indexOf('revoke')
  if (at < 0) continue
  for (const [race, hit] of Object.entries(races)) {
    if (hit(acts.slice(0, at), acts.slice(at + 1))) reached[race] += 1
  }
}
for (const [race, n] of Object.entries(reached)) {
  if (n === 0) fail(`no trace reached ${race}`)
  console.log(`${n} traces: ${race}`)
}
console.log(`${traces.length} traces replayed`)
