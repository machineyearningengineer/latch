#!/usr/bin/env node
// Checks a Quint Connect replay log of the P2 driver (spec/p2/README.md,
// "Replay"), as spec/p3/replay-check.mjs does for P3. CI runs the replay
// with QUINT_VERBOSE=1 and --nocapture, and this script requires:
//   - the replay test itself passed;
//   - exactly the expected number of traces;
//   - with --cover, some trace reached each path the replay is for.
// CI requires coverage of the pinned-seed replay, so it cannot depend on
// the draw, and reports it for the random one.
//
// Usage: node spec/p2/replay-check.mjs <log> <traces> [--cover]
import { readFileSync } from 'node:fs'

const [log, want, flag] = process.argv.slice(2)
if (!log || !want || (flag && flag !== '--cover')) {
  console.error('usage: node spec/p2/replay-check.mjs <log> <traces> [--cover]')
  process.exit(2)
}
const cover = flag === '--cover'
const text = readFileSync(log, 'utf8')
const fail = (msg) => {
  console.error(`::error::P2 replay: ${msg}`)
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
    const holds = chunk.match(/\+ holds: Map\("dst" -> (\d+), "src" -> (\d+)\)/)
    if (!holds) fail('a step shows no tokens')
    return {
      action: chunk.match(/Action taken: (\w+)/)?.[1],
      host: chunk.match(/\+ h: "(\w+)"/)?.[1],
      dst: Number(holds[1]),
      src: Number(holds[2]),
      newest: Number(chunk.match(/\+ newest: (\d+)/)?.[1]),
      refused: /\+ refused: true/.test(chunk),
    }
  })
}

const paths = {
  'a confirmed move': 0,
  'a refresh by the destination after a confirmed move': 0,
  'a lost request': 0,
  'a refused refresh': 0,
  'a lost reply, with both sides holding a token (known bug)': 0,
  'a move that deleted a newer token than it sent (known bug)': 0,
  'a refresh that ended after its token was deleted (known bug)': 0,
  "a repeated move over the destination's newer token (known bug)": 0,
}
for (const trace of traces) {
  const hit = new Set()
  let prev = null
  let moved = false
  for (const s of steps(trace)) {
    if (s.action === 'ack') {
      hit.add('a confirmed move')
      moved = true
      if (prev.src > prev.dst) hit.add('a move that deleted a newer token than it sent (known bug)')
    }
    if (s.action === 'store' && s.host === 'dst' && moved && s.dst > prev.dst) {
      hit.add('a refresh by the destination after a confirmed move')
    }
    if (s.action === 'drop') hit.add('a lost request')
    if (s.refused) hit.add('a refused refresh')
    if (s.action === 'lose' && s.src && s.dst) hit.add('a lost reply, with both sides holding a token (known bug)')
    if (s.action === 'store' && s.host === 'src' && s.src === 0) {
      hit.add('a refresh that ended after its token was deleted (known bug)')
    }
    if (s.action === 'activate' && prev.dst > s.dst) {
      hit.add("a repeated move over the destination's newer token (known bug)")
    }
    prev = s
  }
  for (const p of hit) paths[p] += 1
}
for (const [path, n] of Object.entries(paths)) {
  if (n === 0 && cover) fail(`no trace reached ${path}`)
  console.log(`${n} traces: ${path}`)
}
console.log(`${traces.length} traces replayed`)
