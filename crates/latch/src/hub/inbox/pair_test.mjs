// Holds pair.mjs to seam/v1/fixtures/pairing.json: node pair_test.mjs
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import {
  checkHello, context, decodePoint, derive, hex, proverFinish, proverReply, proverShare, unb64url, unhex,
} from './pair.mjs'

const root = new URL('../../../../../seam/v1/fixtures/', import.meta.url)
const f = JSON.parse(readFileSync(new URL('pairing.json', root), 'utf8'))
const keys = JSON.parse(readFileSync(new URL('keys.json', root), 'utf8')).keys
const key = (label) => unb64url(keys[label].public_key)

const secrets = await derive(f.code, f.pairing_id)
assert.equal(hex(secrets.w0), f.w0)
assert.equal(hex(secrets.w1), f.w1)
const x = unhex(f.x)
const shareP = proverShare(x, secrets.w0)
assert.equal(hex(shareP), f.share_p)
const [hello, share] = f.messages
const ctx = context(f.messages[0].generation, f.pairing_id, hello.capabilities, share.capabilities)
assert.equal(hex(ctx), f.context)
const out = await proverFinish(x, secrets, {
  context: ctx, proverKey: key(f.prover_key), verifierKey: key(f.verifier_key), shareP, shareV: unhex(f.share_v),
})
assert.equal(hex(out.kMain), f.k_main)
assert.equal(hex(out.kConfirmP), f.k_confirm_p)
assert.equal(hex(out.kConfirmV), f.k_confirm_v)
assert.equal(hex(out.confirmP), f.confirm_p)
assert.equal(hex(out.confirmV), f.confirm_v)
assert.throws(() => decodePoint(new Uint8Array(65)), /auth.bad_share/)
assert.throws(() => unb64url('AB='), /schema.invalid/)

// The prover's checks of the Hub's frames, held to SEAM's accept and reject fixtures.
const fixture = (path) => JSON.parse(readFileSync(new URL(path, root), 'utf8'))
const accepted = fixture('accept/pair-reply.json')
const prover = (c) => ({
  hello: c.hello, sent: c.sent, x: unb64url(c.prover.x),
  secrets: { w0: unb64url(c.prover.w0), w1: unb64url(c.prover.w1) },
})
const tagOf = async (c, reply) => {
  try {
    await proverReply(prover(c), reply)
    return 'accept'
  } catch (e) {
    return e.message
  }
}
const good = JSON.parse(accepted.input)
assert.equal(await tagOf(accepted.context, good), 'accept')
checkHello(accepted.context.hello)
const rejects = ['off-curve', 'other-pairing', 'wrong-code', 'other-verifier-key']
for (const name of rejects) {
  const r = fixture(`reject/pairing-reply-${name}.json`)
  assert.equal(await tagOf(r.context, JSON.parse(r.input)), r.expect.error, name)
}
// A frame that is no pairing message, an extra field, a short share, a null reply.
const provider = fixture('reject/pairing-provider-message.json')
assert.equal(await tagOf(accepted.context, JSON.parse(provider.input)), provider.expect.error)
assert.equal(await tagOf(accepted.context, { ...good, extra: 1 }), 'schema.invalid')
assert.equal(await tagOf(accepted.context, { ...good, share: good.share.slice(0, 44) }), 'schema.invalid')
assert.equal(await tagOf(accepted.context, null), 'schema.invalid')
const helloTag = (h) => {
  try {
    checkHello(h)
    return 'accept'
  } catch (e) {
    return e.message
  }
}
const hello0 = accepted.context.hello
assert.equal(helloTag({ ...hello0, extra: 1 }), 'schema.invalid')
assert.equal(helloTag(null), 'schema.invalid')
assert.equal(helloTag({ ...hello0, generation: 'seam/v2' }), 'meaning.version_mismatch')
assert.equal(helloTag({ ...hello0, capabilities: ['seam.provider'] }), 'meaning.no_common_capability')
console.log('pair.mjs matches seam/v1/fixtures/pairing.json and the prover reply fixtures')
