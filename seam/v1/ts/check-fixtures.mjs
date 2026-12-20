// Runs every fixture in ../fixtures through decode.mjs and checks the result
// against its `expect`. The Rust runner (../rust/tests/fixtures.rs) runs the
// same files with the same rules. Usage: node check-fixtures.mjs [fixtures-dir]

import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as seam from './decode.mjs'

const dir = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures')
const keysJson = JSON.parse(readFileSync(join(dir, 'keys.json'), 'utf8'))
const keys = Object.fromEntries(Object.entries(keysJson.keys).map(([label, k]) => [label, seam.b64urlDecode(k.public_key)]))

/** What the receiver is left with after a reject, by message. */
export const stateAfterReject = (message) =>
  message === 'Handshake' ? 'connection_closed_no_operation' : message === 'Envelope' ? 'operation_refused' : 'message_refused'

function inputBytes(f) {
  if (typeof f.input === 'string') return Buffer.from(f.input, 'utf8')
  if (typeof f.input_b64 === 'string') return seam.b64urlDecode(f.input_b64)
  const bytes = Buffer.alloc(f.input_oversize, 'a')
  bytes[0] = 0x22
  bytes[bytes.length - 1] = 0x22
  return bytes
}

function run(f) {
  const value = seam.decodeBytes(f.message, inputBytes(f))
  const ctx = f.context
  if (!ctx) return
  const trusted = ctx.keys.map((label) => keys[label])
  if (f.message === 'Handshake' && value.type === 'auth') {
    const hello = ctx.hello
    seam.verifyAuth(
      {
        providerKeys: trusted,
        nonce: seam.b64urlDecode(hello.nonce),
        binding: hello.binding,
        bindingValue: seam.b64urlDecode(hello.binding_value),
        nowMs: ctx.now_ms,
      },
      value,
    )
    seam.negotiate(hello.generation, hello.capabilities, value.generation, value.capabilities)
  } else if (f.message === 'Envelope') {
    const clock = { nowMs: ctx.now_ms, consumed: ctx.consumed }
    if (ctx.payload_type === 'decision') {
      seam.checkDecision(seam.openAs(value, trusted, 'decision', 'Decision'), ctx.held, clock)
    } else if (ctx.payload_type === 'approval') {
      seam.checkApproval(seam.openAs(value, trusted, 'approval', 'Approval'), ctx.held, clock)
    } else {
      seam.openAs(value, trusted, 'session_lease', 'SessionLease')
    }
  }
}

const failures = []
let count = 0
for (const sub of ['accept', 'reject']) {
  for (const name of readdirSync(join(dir, sub)).filter((n) => n.endsWith('.json')).sort()) {
    count++
    const f = JSON.parse(readFileSync(join(dir, sub, name), 'utf8'))
    let got = 'accept'
    try {
      run(f)
    } catch (e) {
      if (!(e instanceof seam.SeamError)) throw e
      got = e.tag
    }
    const want = f.expect.accept
      ? 'accept'
      : f.expect.error
    const ok = f.expect.accept
      ? got === 'accept'
      : got === f.expect.error && seam.stageOf(got) === f.expect.stage && stateAfterReject(f.message) === f.expect.state
    if (!ok) failures.push(`${sub}/${name}: got ${got}, expected ${want}`)
  }
}
if (failures.length > 0) {
  console.error(failures.join('\n'))
  process.exit(1)
}
if (count === 0) {
  console.error('no fixtures found')
  process.exit(1)
}
console.log(`seam fixtures: ${count} passed`)
