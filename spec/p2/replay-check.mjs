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
    const tokens = (field) => {
      const map = chunk.match(new RegExp(`\\+ ${field}: Map\\("a" -> (\\d+), "b" -> (\\d+)\\)`))
      if (!map) fail('a step shows no tokens')
      return { a: Number(map[1]), b: Number(map[2]) }
    }
    if (/\+ refused: true/.test(chunk)) fail('a trace sends a retired token')
    return {
      action: chunk.match(/Action taken: (\S+)/)?.[1],
      hub: /\+ hub: true/.test(chunk),
      host: chunk.match(/\+ h: "(\w+)"/)?.[1],
      holds: tokens('holds'),
      fenced: tokens('fenced'),
    }
  })
}

const paths = {}
for (const way of ['hub', 'peer']) {
  for (const path of [
    'a confirmed move',
    'a refresh by the destination before the source has its answer',
    'a repeated move that takes nothing from a newer token',
    'an offer that arrives late, and is taken',
  ]) paths[`${way}: ${path}`] = 0
}
paths['hub: a move called off, with the token back in use'] = 0
paths['hub: a push that arrives after it was called off'] = 0
paths['hub: a call-off that came too late'] = 0
paths['peer: a token that came back'] = 0

for (const trace of traces) {
  const hit = new Set()
  const all = steps(trace)
  const way = all[0].hub ? 'hub' : 'peer'
  let prev = all[0]
  for (const s of all.slice(1)) {
    const at = (path) => hit.add(`${way}: ${path}`)
    if (s.action === '<anonymous>') fail('a step has no name')
    if (s.action === 'reply' && prev.fenced.a && !s.fenced.a && s.holds.b) {
      at('a confirmed move')
      if (s.holds.b > prev.fenced.a) at('a repeated move that takes nothing from a newer token')
    }
    if (s.action === 'store' && s.host === 'b' && s.fenced.a) {
      at('a refresh by the destination before the source has its answer')
    }
    if (s.action === 'arrive' && !prev.holds.b && s.holds.b) at('an offer that arrives late, and is taken')
    if (s.action === 'arrive' && prev.holds.a && s.holds.a) at('a push that arrives after it was called off')
    if (s.action === 'calledOff' && s.holds.a) at('a move called off, with the token back in use')
    if (s.action === 'calledOff' && s.holds.b) at('a call-off that came too late')
    if (s.action === 'reply' && prev.fenced.b && s.holds.a) at('a token that came back')
    prev = s
  }
  for (const p of hit) if (p in paths) paths[p] += 1
}
for (const [path, n] of Object.entries(paths)) {
  if (n === 0 && cover) fail(`no trace reached ${path}`)
  console.log(`${n} traces: ${path}`)
}
console.log(`${traces.length} traces replayed`)
