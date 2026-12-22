// Holds pair.mjs to seam/v1/fixtures/pairing.json: node pair_test.mjs
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { context, decodePoint, derive, hex, proverFinish, proverShare, unb64url, unhex } from './pair.mjs'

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
console.log('pair.mjs matches seam/v1/fixtures/pairing.json')
