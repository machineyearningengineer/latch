// The prover half of SEAM's SPAKE2+ pairing (RFC 9383,
// P256-SHA256-HKDF-SHA256-HMAC-SHA256) for the inbox page, in browser
// JavaScript with only WebCrypto. pair_test.mjs holds it to
// seam/v1/fixtures/pairing.json byte for byte.
//
// The curve arithmetic uses BigInt and is not constant time. Its secrets come
// from a one-time code that the Hub burns on the first failed try and that
// expires in ten minutes, and timing is observable only inside this browser.

const subtle = globalThis.crypto.subtle
const enc = new TextEncoder()

export const GENERATION = 'seam/v1'
export const CAPABILITY = 'seam.pairing'
export const PAIRING_CONTEXT = enc.encode('latch-seam/v1/pairing\0')
const SCRYPT_N = 1 << 15
const SCRYPT_R = 8

const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn
const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
const b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn
const G = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
}

const mod = (a, m = p) => ((a % m) + m) % m
function pow(base, exp, m = p) {
  let out = 1n
  base = mod(base, m)
  while (exp > 0n) {
    if (exp & 1n) out = (out * base) % m
    base = (base * base) % m
    exp >>= 1n
  }
  return out
}
const inv = (a) => pow(a, p - 2n)
const onCurve = ({ x, y }) => mod(y * y - (x * x * x - 3n * x + b)) === 0n

// Affine points; null is the identity.
function add(P, Q) {
  if (P === null) return Q
  if (Q === null) return P
  if (P.x === Q.x) {
    if (mod(P.y + Q.y) === 0n) return null
    const l = mod((3n * P.x * P.x - 3n) * inv(2n * P.y))
    const x = mod(l * l - 2n * P.x)
    return { x, y: mod(l * (P.x - x) - P.y) }
  }
  const l = mod((Q.y - P.y) * inv(Q.x - P.x))
  const x = mod(l * l - P.x - Q.x)
  return { x, y: mod(l * (P.x - x) - P.y) }
}
const neg = (P) => (P === null ? null : { x: P.x, y: mod(-P.y) })
function mul(P, k) {
  let out = null
  for (let bit = BigInt(k.toString(2).length) - 1n; bit >= 0n; bit--) {
    out = add(out, out)
    if ((k >> bit) & 1n) out = add(out, P)
  }
  return out
}

export const hex = (bytes) => Array.from(bytes, (v) => v.toString(16).padStart(2, '0')).join('')
export function unhex(text) {
  const out = new Uint8Array(text.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16)
  return out
}
const big = (bytes) => (bytes.length === 0 ? 0n : BigInt(`0x${hex(bytes)}`))
const be32 = (v) => unhex(v.toString(16).padStart(64, '0'))
const scalar = (bytes) => mod(big(bytes), n)

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((s, x) => s + x.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

export function b64url(bytes) {
  let text = ''
  for (const v of bytes) text += String.fromCharCode(v)
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** Decodes canonical unpadded base64url, or throws. */
export function unb64url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('schema.invalid')
  const raw = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4))
  const out = Uint8Array.from(raw, (c) => c.charCodeAt(0))
  if (b64url(out) !== text) throw new Error('schema.invalid')
  return out
}

/** SEC1 uncompressed encoding. */
export const encode = (P) => concat(Uint8Array.of(4), be32(P.x), be32(P.y))

function decompress(text) {
  const bytes = unhex(text)
  const x = big(bytes.subarray(1))
  let y = pow(x * x * x - 3n * x + b, (p + 1n) / 4n)
  if (Number(y & 1n) !== (bytes[0] & 1)) y = p - y
  return { x, y }
}

const M = decompress('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f')
const N = decompress('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49')

/** Decodes a 65-byte SEC1 point on the curve, or throws auth.bad_share. */
export function decodePoint(bytes) {
  if (bytes.length !== 65 || bytes[0] !== 4) throw new Error('auth.bad_share')
  const P = { x: big(bytes.subarray(1, 33)), y: big(bytes.subarray(33)) }
  if (P.x >= p || P.y >= p || !onCurve(P)) throw new Error('auth.bad_share')
  return P
}

const u64le = (v) => {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(v), true)
  return out
}
const field4 = (bytes) => {
  const len = new Uint8Array(4)
  new DataView(len.buffer).setUint32(0, bytes.length, false)
  return concat(len, bytes)
}

async function pbkdf2(password, salt, length) {
  const key = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits'])
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 1 }, key, length * 8)
  return new Uint8Array(bits)
}

function salsa208(B) {
  const x = B.slice()
  const R = (a, s) => (a << s) | (a >>> (32 - s))
  for (let i = 0; i < 8; i += 2) {
    x[4] ^= R(x[0] + x[12], 7); x[8] ^= R(x[4] + x[0], 9)
    x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18)
    x[9] ^= R(x[5] + x[1], 7); x[13] ^= R(x[9] + x[5], 9)
    x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18)
    x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9)
    x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18)
    x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9)
    x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18)
    x[1] ^= R(x[0] + x[3], 7); x[2] ^= R(x[1] + x[0], 9)
    x[3] ^= R(x[2] + x[1], 13); x[0] ^= R(x[3] + x[2], 18)
    x[6] ^= R(x[5] + x[4], 7); x[7] ^= R(x[6] + x[5], 9)
    x[4] ^= R(x[7] + x[6], 13); x[5] ^= R(x[4] + x[7], 18)
    x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9)
    x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18)
    x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9)
    x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18)
  }
  for (let i = 0; i < 16; i++) B[i] = (B[i] + x[i]) | 0
}

// scrypt BlockMix with r = 8 over 32 words per pair of 64-byte blocks.
function blockMix(B, Y) {
  const words = 32 * SCRYPT_R
  const X = B.slice(words - 16, words)
  for (let i = 0; i < 2 * SCRYPT_R; i++) {
    for (let k = 0; k < 16; k++) X[k] ^= B[i * 16 + k]
    salsa208(X)
    const at = (i % 2 === 0 ? i / 2 : SCRYPT_R + (i - 1) / 2) * 16
    Y.set(X, at)
  }
}

/** scrypt(N = 2^15, r = 8, p = 1), as RFC 7914 defines it. */
export async function scrypt(password, salt, length) {
  const words = 32 * SCRYPT_R
  const B = await pbkdf2(password, salt, 4 * words)
  const view = new DataView(B.buffer)
  let X = new Uint32Array(words)
  for (let i = 0; i < words; i++) X[i] = view.getUint32(4 * i, true)
  const V = new Uint32Array(words * SCRYPT_N)
  let Y = new Uint32Array(words)
  for (let i = 0; i < SCRYPT_N; i++) {
    V.set(X, i * words)
    blockMix(X, Y)
    ;[X, Y] = [Y, X]
  }
  for (let i = 0; i < SCRYPT_N; i++) {
    const j = X[words - 16] & (SCRYPT_N - 1)
    for (let k = 0; k < words; k++) X[k] ^= V[j * words + k]
    blockMix(X, Y)
    ;[X, Y] = [Y, X]
  }
  for (let i = 0; i < words; i++) view.setUint32(4 * i, X[i], true)
  return pbkdf2(password, B, length)
}

/** `w0` and `w1` from the code (RFC 9383 section 3.2, both identities empty). */
export async function derive(code, pairingId) {
  const codeBytes = enc.encode(code)
  const password = concat(u64le(codeBytes.length), codeBytes, u64le(0), u64le(0))
  const out = await scrypt(password, concat(PAIRING_CONTEXT, enc.encode(pairingId)), 80)
  return { w0: be32(scalar(out.subarray(0, 40))), w1: be32(scalar(out.subarray(40))) }
}

/** The pairing context: generation, pairing ID, hello and share capabilities. */
export const context = (generation, pairingId, hello, share) => {
  const list = (caps) => concat(...caps.map((c) => field4(enc.encode(c))))
  return concat(PAIRING_CONTEXT, ...[enc.encode(generation), enc.encode(pairingId), list(hello), list(share)].map(field4))
}

/** shareP = x·P + w0·M. */
export const proverShare = (x, w0) => encode(add(mul(G, scalar(x)), mul(M, scalar(w0))))

async function hmac(key, message) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await subtle.sign('HMAC', k, message))
}

/** The prover's keys and both confirmations. `parties` holds context,
 * proverKey, verifierKey (raw Ed25519 keys), shareP and shareV. */
export async function proverFinish(x, { w0, w1 }, parties) {
  const base = add(decodePoint(parties.shareV), neg(mul(N, scalar(w0))))
  const Z = mul(base, scalar(x))
  const V = mul(base, scalar(w1))
  if (Z === null || V === null) throw new Error('auth.bad_share')
  const fields = [parties.context, parties.proverKey, parties.verifierKey, encode(M), encode(N),
    parties.shareP, parties.shareV, encode(Z), encode(V), w0]
  const transcript = concat(...fields.flatMap((f) => [u64le(f.length), f]))
  const kMain = new Uint8Array(await subtle.digest('SHA-256', transcript))
  const hk = await subtle.importKey('raw', kMain, 'HKDF', false, ['deriveBits'])
  const confirm = new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: enc.encode('ConfirmationKeys') }, hk, 512))
  const kConfirmP = confirm.slice(0, 32)
  const kConfirmV = confirm.slice(32)
  return {
    kMain, kConfirmP, kConfirmV,
    confirmP: await hmac(kConfirmP, parties.shareV),
    confirmV: await hmac(kConfirmV, parties.shareP),
  }
}

/** Whether two byte strings are equal, comparing every byte. */
export function same(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

/** A fresh scalar in [1, n). */
export function randomScalar() {
  for (;;) {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const v = big(bytes)
    if (v > 0n && v < n) return bytes
  }
}

// SEAM's shapes for the two frames the verifier sends (seam.schema.json, Pairing).
const ID = /^[A-Za-z0-9_-]{1,64}$/
const KEY = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/
const POINT = /^B[A-P][A-Za-z0-9_-]{84}[AEIMQUYcgkosw048]$/
const GEN = /^seam\/v[1-9][0-9]{0,3}$/
const text = (v, re) => typeof v === 'string' && re.test(v)
const exactly = (v, keys) =>
  v !== null && typeof v === 'object' && !Array.isArray(v) &&
  Object.keys(v).sort().join() === [...keys].sort().join()

/** Checks pair_hello, or throws SEAM's tag: schema, then version, then capability. */
export function checkHello(h) {
  const ok = exactly(h, ['type', 'generation', 'tool', 'capabilities', 'pairing_id']) &&
    h.type === 'pair_hello' && text(h.generation, GEN) && text(h.pairing_id, ID) &&
    exactly(h.tool, ['name', 'version']) && typeof h.tool.name === 'string' &&
    typeof h.tool.version === 'string' && Array.isArray(h.capabilities) && h.capabilities.length <= 64 &&
    h.capabilities.every((c) => typeof c === 'string') && new Set(h.capabilities).size === h.capabilities.length
  if (!ok) throw new Error('schema.invalid')
  if (h.generation !== GENERATION) throw new Error('meaning.version_mismatch')
  if (!h.capabilities.includes(CAPABILITY)) throw new Error('meaning.no_common_capability')
}

/**
 * The prover's handling of pair_reply after sending `sent` (its pair_share) in answer to
 * `hello`. Rejects in SEAM's order (schema, meaning, auth) by throwing the tag; otherwise
 * returns the verifier's key and confirmP.
 */
export async function proverReply({ hello, sent, x, secrets }, reply) {
  const ok = exactly(reply, ['type', 'pairing_id', 'key', 'share', 'confirm']) &&
    reply.type === 'pair_reply' && text(reply.pairing_id, ID) && text(reply.key, KEY) &&
    text(reply.share, POINT) && text(reply.confirm, KEY)
  if (!ok) throw new Error('schema.invalid')
  if (reply.pairing_id !== sent.pairing_id) throw new Error('meaning.wrong_operation')
  let hubKey, shareV, confirmV
  try {
    hubKey = unb64url(reply.key)
    shareV = unb64url(reply.share)
    confirmV = unb64url(reply.confirm)
  } catch {
    throw new Error('schema.invalid')
  }
  let out
  try {
    decodePoint(shareV)
    out = await proverFinish(x, secrets, {
      context: context(hello.generation, hello.pairing_id, hello.capabilities, sent.capabilities),
      proverKey: unb64url(sent.key), verifierKey: hubKey, shareP: unb64url(sent.share), shareV,
    })
  } catch {
    throw new Error('auth.bad_share')
  }
  if (!same(confirmV, out.confirmV)) throw new Error('auth.bad_confirmation')
  return { hubKey, confirmP: out.confirmP }
}
