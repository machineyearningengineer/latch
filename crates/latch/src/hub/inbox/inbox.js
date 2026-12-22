// The inbox page. It holds one non-extractable Ed25519 key in IndexedDB,
// pinned by the Hub at pairing, and signs every request with it. Loading the
// page approves nothing: an approval needs a tap and the passkey ceremony.
import {
  CAPABILITY, GENERATION, b64url, concat, context, decodePoint, derive, proverFinish,
  proverShare, randomScalar, same, unb64url,
} from './pair.mjs'

const enc = new TextEncoder()
const el = (id) => document.getElementById(id)
const CONTEXT = enc.encode('latch-inbox/v1/request\0')
let device = null
let busy = false
let loaded = false

function status(text, error = false) {
  el('status').textContent = text
  el('status').classList.toggle('error', error)
}

function db() {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('latch-inbox', 1)
    open.onupgradeneeded = () => open.result.createObjectStore('device')
    open.onsuccess = () => resolve(open.result)
    open.onerror = () => reject(open.error)
  })
}

async function stored(value) {
  const conn = await db()
  return new Promise((resolve, reject) => {
    const tx = conn.transaction('device', value === undefined ? 'readonly' : 'readwrite')
    const store = tx.objectStore('device')
    const req = value === undefined ? store.get('self') : value === null ? store.delete('self') : store.put(value, 'self')
    tx.oncomplete = () => resolve(req.result)
    tx.onerror = () => reject(tx.error)
  })
}

async function post(path, body, headers = {}) {
  const reply = await fetch(path, {
    method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
    headers: { 'Content-Type': 'application/json', ...headers }, body,
  })
  let data = {}
  try { data = await reply.json() } catch { /* empty */ }
  return { ok: reply.ok, status: reply.status, data }
}

// The Hub says this device's key was unpaired.
class Unpaired extends Error {}

// Forgets this tab's key only if it is still the stored one: another tab may have paired
// again since. The read and the delete share one transaction.
async function forget(kid) {
  const conn = await db()
  return new Promise((resolve, reject) => {
    const tx = conn.transaction('device', 'readwrite')
    const store = tx.objectStore('device')
    const req = store.get('self')
    req.onsuccess = () => { if (req.result && req.result.kid === kid) store.delete('self') }
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error)
  })
}

async function api(op) {
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)))
  const body = JSON.stringify({ kid: device.kid, at: Date.now(), nonce, op })
  const message = concat(CONTEXT, enc.encode(location.origin), Uint8Array.of(0), enc.encode(body))
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', device.key, message))
  const reply = await post('/v1/inbox/api', body, { 'X-Latch-Signature': b64url(signature) })
  if (reply.status === 410 && reply.data.unpaired === true) throw new Unpaired()
  if (reply.status === 401) {
    // Unpaired, or this device's clock is off by minutes.
    throw new Error('This device is not paired with the Hub, or its clock is wrong.')
  }
  if (!reply.ok) throw new Error(reply.data.error || 'The Hub refused this request.')
  return reply.data
}

async function pair(code) {
  const pairStep = async (frame) => {
    const reply = await post('/v1/inbox/pair', JSON.stringify(frame))
    if (!reply.ok || reply.data.type === 'error') throw new Error(reply.data.tag || 'refused')
    return reply.data
  }
  const hello = await pairStep({ start: true })
  if (hello.type !== 'pair_hello' || hello.generation !== GENERATION || !hello.capabilities.includes(CAPABILITY)) {
    throw new Error('meaning.version_mismatch')
  }
  const keys = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey))
  const secrets = await derive(code, hello.pairing_id)
  const x = randomScalar()
  const shareP = proverShare(x, secrets.w0)
  const capabilities = [CAPABILITY]
  const reply = await pairStep({
    type: 'pair_share', generation: GENERATION, tool: { name: 'latch-inbox', version: '1' },
    capabilities, pairing_id: hello.pairing_id, key: b64url(publicKey), share: b64url(shareP),
  })
  // Any reject aborts the pairing: tell the Hub with SEAM's error frame, which burns the code.
  const abort = async (tag) => {
    await post('/v1/inbox/pair', JSON.stringify({ type: 'error', tag }))
    throw new Error(tag)
  }
  if (reply.type !== 'pair_reply') await abort('meaning.wrong_operation')
  if (reply.pairing_id !== hello.pairing_id) await abort('meaning.wrong_operation')
  let hubKey, shareV, confirmV
  try {
    hubKey = unb64url(reply.key)
    shareV = unb64url(reply.share)
    confirmV = unb64url(reply.confirm)
    if (hubKey.length !== 32 || confirmV.length !== 32) throw new Error('length')
  } catch {
    await abort('schema.invalid')
  }
  try {
    decodePoint(shareV)
  } catch {
    await abort('auth.bad_share')
  }
  const out = await proverFinish(x, secrets, {
    context: context(GENERATION, hello.pairing_id, hello.capabilities, capabilities),
    proverKey: publicKey, verifierKey: hubKey, shareP, shareV,
  })
  if (!same(confirmV, out.confirmV)) await abort('auth.bad_confirmation')
  const done = await pairStep({ type: 'pair_confirm', pairing_id: hello.pairing_id, confirm: b64url(out.confirmP) })
  device = { key: keys.privateKey, kid: done.paired, hub: hubKey }
  await stored(device)
}

const binary = (text) => unb64url(text.replace(/=+$/, ''))

function publicKeyOptions(options) {
  const out = structuredClone(options)
  out.challenge = binary(out.challenge)
  if (out.user) out.user.id = binary(out.user.id)
  for (const c of out.allowCredentials || []) c.id = binary(c.id)
  for (const c of out.excludeCredentials || []) c.id = binary(c.id)
  return out
}

function credentialJson(credential) {
  const response = { id: b64url(new Uint8Array(credential.rawId)) }
  for (const key of ['clientDataJSON', 'attestationObject', 'authenticatorData', 'signature', 'userHandle']) {
    if (credential.response[key]) response[key] = b64url(new Uint8Array(credential.response[key]))
  }
  return response
}

function node(tag, props = {}, ...children) {
  const out = document.createElement(tag)
  Object.assign(out, props)
  out.append(...children.filter((c) => c !== null && c !== undefined))
  return out
}

const minutes = (ms) => Math.max(0, Math.round(ms / 60000))

// Details the person opened, kept open across refreshes.
const opened = new Set()
let scrolled = false

async function act(button, work) {
  if (busy) return
  busy = true
  button.disabled = true
  try {
    await work()
  } catch (error) {
    status(error.name === 'NotAllowedError' ? 'Cancelled.' : error.message, error.name !== 'NotAllowedError')
  } finally {
    busy = false
    button.disabled = false
    await refresh()
  }
}

function permission(item, now) {
  const card = node('article', { className: item.destructive ? 'item waiting destructive' : 'item waiting', id: `item-${item.id}` })
  card.append(node('h3', { textContent: item.headline }))
  for (const [label, value] of item.fields || []) card.append(node('div', { className: 'meta', textContent: `${label.padEnd(9)} ${value}` }))
  card.append(node('div', { className: 'meta', textContent: `Expires in ${minutes(item.expires_at_ms - now)} min` }))
  const details = node('details', { open: opened.has(item.id) }, node('summary', { textContent: 'Details' }), node('pre', { textContent: item.details }))
  details.ontoggle = () => { if (details.open) opened.add(item.id); else opened.delete(item.id) }
  card.append(details)
  const approve = node('button', { className: 'primary', textContent: `${item.verb || 'Allow'} with passkey` })
  const deny = node('button', { className: 'deny', textContent: 'Deny' })
  approve.onclick = () => act(approve, async () => {
    const start = await api({ type: 'approve_start', gate: item.id })
    const credential = await navigator.credentials.get({ publicKey: publicKeyOptions(start.get) })
    await api({ type: 'approve_finish', ticket: start.ticket, response: credentialJson(credential) })
    status('Approved. It can be used once.')
  })
  deny.onclick = () => act(deny, async () => {
    await api({ type: 'deny', gate: item.id })
    status('Denied.')
  })
  card.append(node('div', { className: 'row' }, approve, deny))
  return card
}

function pairedDevice(d) {
  const unpair = node('button', { className: 'deny', textContent: d.this ? 'Unpair this device' : 'Unpair' })
  let armed = false
  unpair.onclick = () => {
    if (!armed) {
      armed = true
      unpair.textContent = 'Tap again to unpair'
      return
    }
    act(unpair, async () => {
      await api({ type: 'unpair', kid: d.kid })
      if (d.this) {
        await forget(d.kid)
        device = null
      }
      status('Unpaired.')
    })
  }
  return node('div', { className: 'item' }, node('h3', { textContent: d.label }),
    node('div', { className: 'meta', textContent: d.this ? 'This device' : `Paired ${new Date(d.paired_at_ms).toLocaleDateString()}` }),
    node('div', { className: 'row' }, unpair))
}

function list(target, nodes, empty) {
  el(target).replaceChildren(...(nodes.length ? nodes : [node('p', { className: 'empty', textContent: empty })]))
}

// Every page of every list, so nothing is cut off.
async function everything() {
  const data = await api({ type: 'list' })
  for (const of of ['items', 'devices']) {
    let next = data.next[of]
    while (next) {
      const page = await api({ type: 'more', of, after: next })
      data[of].push(...page.entries)
      // A cursor always moves forward; stop rather than loop if it ever does not.
      next = page.next !== next ? page.next : null
    }
  }
  return data
}

// One refresh at a time: a request for another while one runs is served by one more run
// after it, so a slow refresh is never thrown away by the next poll.
let running = null
let again = false
function refresh() {
  if (running) {
    again = true
    return running
  }
  running = (async () => {
    try {
      do {
        again = false
        await refreshOnce()
      } while (again)
    } finally {
      running = null
    }
  })()
  return running
}

async function refreshOnce() {
  if (!device) {
    showPairing()
    if (!loaded) status('')
    loaded = true
    return
  }
  // A refresh for a key this tab no longer holds changes nothing.
  const asked = device
  let data
  try {
    data = await everything()
  } catch (error) {
    if (device !== asked) return
    if (error instanceof Unpaired) {
      await forget(asked.kid)
      device = (await stored()) || null
      if (device) {
        again = true
        return
      }
      showPairing()
      status('This device was unpaired. Run latch hub inbox pair and enter the new code to pair it again.', true)
      return
    }
    status(error.message, true)
    return
  }
  if (device !== asked) return
  el('pairing').hidden = true
  el('inbox').hidden = false
  el('enroll').hidden = data.passkey
  if (!loaded) {
    loaded = true
    status('')
  }
  const now = data.now_ms
  list('items', data.items.map((i) => permission(i, now)), 'Nothing is waiting.')
  list('devices', data.devices.map(pairedDevice), 'No paired devices.')
  const wanted = !scrolled && location.hash.startsWith('#item=') && el(`item-${location.hash.slice(6)}`)
  if (wanted) {
    scrolled = true
    wanted.scrollIntoView()
  }
}

function showPairing() {
  el('inbox').hidden = true
  el('pairing').hidden = false
  const ios = /iP(hone|ad|od)/.test(navigator.userAgent)
  el('homescreen').hidden = !(ios && !navigator.standalone)
}

el('host').textContent = location.host
el('pair').onclick = () => {
  const code = el('code').value.replace(/[^0-9]/g, '')
  if (code.length !== 6) return status('The code has six digits.', true)
  act(el('pair'), async () => {
    status('Pairing… this takes a few seconds.')
    try {
      await pair(code)
    } catch (error) {
      throw new Error(error.message === 'meaning.unknown_operation'
        ? 'No pairing is open. Run latch hub inbox pair again.'
        : 'Pairing failed. The code is used up; run latch hub inbox pair again.')
    }
    status('Paired.')
  })
}
el('enroll-button').onclick = () => act(el('enroll-button'), async () => {
  const start = await api({ type: 'enroll_start' })
  const credential = await navigator.credentials.create({ publicKey: publicKeyOptions(start.create) })
  await api({ type: 'enroll_finish', ticket: start.ticket, response: credentialJson(credential) })
  status('Passkey created.')
})
document.addEventListener('visibilitychange', () => { if (!document.hidden && !busy) refresh() })
setInterval(() => { if (!document.hidden && !busy) refresh() }, 15000)

if (!window.PublicKeyCredential || !crypto.subtle || !window.indexedDB) {
  status('This browser cannot hold a passkey or a device key. Open the inbox in Safari, Chrome or Firefox.', true)
} else {
  stored().then((saved) => { device = saved || null; return refresh() })
    .catch(() => status('This browser blocked local storage, which the inbox needs.', true))
}
