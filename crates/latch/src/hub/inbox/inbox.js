// The inbox page. It holds one non-extractable Ed25519 key in IndexedDB,
// pinned by the Hub at pairing, and signs every request with it. Loading the
// page approves nothing: an approval needs a tap and the passkey ceremony.
import {
  CAPABILITY, GENERATION, b64url, checkHello, concat, derive, proverReply, proverShare,
  randomScalar, unb64url,
} from './pair.mjs'

const enc = new TextEncoder()
const el = (id) => document.getElementById(id)
const CONTEXT = enc.encode('latch-inbox/v1/request\0')
// How the person manages this inbox where it runs: a Hub, or their own machine.
const COMMAND = el('command').textContent
let device = null
let busy = false
let loaded = false
let lastVapid = null
let viewer = null

// What just happened goes by itself. An error stays until the next thing happens.
const SHOWN_FOR = 5000
let fading = null
// Whether the error shown is only that the list could not be read, so the next list clears it.
let unread = false
// When the page last moved. A tap aimed at what was there before must not answer a request.
// Not by the time of day, which can be set back.
const SETTLE = 500
let moved = -SETTLE
const moving = () => { moved = performance.now() }
function status(text, error = false) {
  clearTimeout(fading)
  unread = false
  if (error !== el('status').classList.contains('error')) moving()
  el('status').textContent = text
  el('status').classList.toggle('error', error)
  el('status').classList.toggle('loading', false)
  if (text && !error && !text.endsWith('…')) fading = setTimeout(() => { el('status').textContent = '' }, SHOWN_FOR)
}

function db() {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('latch-inbox', 1)
    open.onupgradeneeded = () => open.result.createObjectStore('device')
    open.onsuccess = () => resolve(open.result)
    open.onerror = () => reject(open.error)
  })
}

async function stored(value, name = 'self') {
  const conn = await db()
  return new Promise((resolve, reject) => {
    const tx = conn.transaction('device', value === undefined ? 'readonly' : 'readwrite')
    const store = tx.objectStore('device')
    const req = value === undefined ? store.get(name) : value === null ? store.delete(name) : store.put(value, name)
    tx.oncomplete = () => resolve(req.result)
    tx.onerror = () => reject(tx.error)
  })
}

async function post(path, body, headers = {}) {
  // A Hub that never answers must not hold up the page for ever.
  const signal = AbortSignal.timeout(30000)
  try {
    const reply = await fetch(path, {
      method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', ...headers }, body, signal,
    })
    let data = {}
    try {
      data = await reply.json()
    } catch (error) {
      if (signal.aborted) throw error
    }
    return { ok: reply.ok, status: reply.status, data }
  } catch (error) {
    throw signal.aborted ? new Error('Latch did not answer. Check the connection, then try again.') : error
  }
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
    throw new Error('This device is not paired, or its clock is wrong.')
  }
  if (!reply.ok) throw new Error(reply.data.error || 'Latch refused this request.')
  return reply.data
}

async function pair(code) {
  const pairStep = async (frame) => {
    const reply = await post('/v1/inbox/pair', JSON.stringify(frame))
    if (!reply.ok || (reply.data && reply.data.type === 'error')) {
      throw Object.assign(new Error((reply.data && reply.data.tag) || 'refused'), { hub: true })
    }
    return reply.data
  }
  let found
  try {
    const hello = await pairStep({ start: true })
    checkHello(hello)
    const keys = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
    const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey))
    const secrets = await derive(code, hello.pairing_id)
    const x = randomScalar()
    const sent = {
      type: 'pair_share', generation: GENERATION, tool: { name: 'latch-inbox', version: '1' },
      capabilities: [CAPABILITY], pairing_id: hello.pairing_id, key: b64url(publicKey),
      share: b64url(proverShare(x, secrets.w0)),
    }
    const reply = await pairStep(sent)
    const { hubKey, confirmP } = await proverReply({ hello, sent, x, secrets }, reply)
    const done = await pairStep({ type: 'pair_confirm', pairing_id: hello.pairing_id, confirm: b64url(confirmP) })
    found = { key: keys.privateKey, kid: done.paired, hub: hubKey }
    if (done.viewer && done.viewer.startsWith('https://')) {
      el('viewer-link').href = done.viewer
      el('viewer').hidden = false
    }
  } catch (e) {
    // Any reject aborts the pairing: tell the Hub with SEAM's error frame, which burns the code.
    if (!e.hub) {
      const tag = ERROR_TAGS.has(e.message) ? e.message : 'schema.invalid'
      await post('/v1/inbox/pair', JSON.stringify({ type: 'error', tag })).catch(() => {})
    }
    throw e
  }
  device = found
  arrange()
  await stored(device)
}

// Pairs this device with the recovery code, which unpairs every other. The code works once, so
// the key is kept first: if the answer is lost, the same code and key may ask again for a day.
const RECOVERY_REPEAT = 24 * 3600000
async function recover(code) {
  const last = await stored(undefined, 'recovering')
  const keys = last && Date.now() - last.at < RECOVERY_REPEAT
    ? last.keys
    : await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
  await stored({ keys, at: Date.now() }, 'recovering')
  const key = b64url(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)))
  const reply = await post('/v1/inbox/recover', JSON.stringify({ code, key }))
  if (!reply.ok) throw new Error(reply.data.error || 'Latch refused this request.')
  showRecovery(reply.data.recovery)
  device = { key: keys.privateKey, kid: reply.data.paired, hub: unb64url(reply.data.key) }
  arrange()
  await stored(device)
  await stored(null, 'recovering')
}

// The host keeps only a hash, so this is the one time the code can be read.
function showRecovery(code) {
  if (!code) return
  el('recovery-code').textContent = code
  el('recovery').hidden = false
  arrange()
}

const ERROR_TAGS = new Set([
  'schema.invalid', 'meaning.version_mismatch', 'meaning.no_common_capability',
  'meaning.wrong_operation', 'auth.bad_share', 'auth.bad_confirmation',
])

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

const left = (ms) => (ms < 60000 ? 'in under a minute' : `in ${Math.round(ms / 60000)} min`)

// Details the person opened, kept open across refreshes.
const opened = new Set()
// Requests whose "remember" the person unticked, kept across refreshes.
const once = new Set()
let scrolled = false
let inBrowser = false
// What was on the page before, so that only what is new moves.
let shown = new Set()

// What was tapped did not work. The error is at the top of the page, which may be out of sight.
function failed(error) {
  status(error.message, true)
  el('status').scrollIntoView({ block: 'nearest' })
  moving()
}

async function act(button, work) {
  if (busy) return
  busy = true
  button.disabled = true
  try {
    await work()
  } catch (error) {
    if (error.name === 'NotAllowedError') status('Cancelled.')
    else failed(error)
  } finally {
    busy = false
    button.disabled = false
    await refresh()
  }
}

// An amount in the currency's minor units, as SEAM's adapters report it.
function money({ minor, currency }) {
  const places = new Intl.NumberFormat('en', { style: 'currency', currency }).resolvedOptions().maximumFractionDigits
  const digits = minor.padStart(places + 1, '0')
  return `${digits.slice(0, digits.length - places)}${places ? `.${digits.slice(-places)}` : ''} ${currency}`
}

const settled = (work) => () => { if (performance.now() - moved >= SETTLE) work() }
const fresh = (id) => (shown.has(id) ? '' : ' new')

function waiting(item, now) {
  const card = node('article', { className: `item waiting${item.destructive ? ' destructive' : ''}${fresh(item.id)}`, id: `item-${item.id}` })
  card.append(node('h3', { textContent: item.headline }))
  const fields = [...(item.fields || []), ...(item.amount ? [['Amount', money(item.amount)]] : [])]
  fields.push(['Expires', left(item.expires_at_ms - now)])
  card.append(node('dl', { className: 'fields' }, ...fields.flatMap(([label, value]) => [
    node('dt', { textContent: label }), node('dd', { textContent: value }),
  ])))
  const details = node('details', { open: opened.has(item.id) }, node('summary', { textContent: 'Details' }), node('pre', { textContent: item.details }))
  details.ontoggle = () => { if (details.open) opened.add(item.id); else opened.delete(item.id) }
  card.append(details)
  const browser = item.kind === 'browser'
  if (item.kind === 'human_step') {
    const dismiss = node('button', { className: 'deny', textContent: 'Dismiss' })
    dismiss.onclick = settled(() => act(dismiss, async () => {
      await api({ type: 'browser_deny', request: item.id })
      status('Dismissed.')
    }))
    // The viewer shows the step this names, or just opens if it no longer waits (SEAM C4).
    const open = viewer
      ? node('a', { className: 'button primary', href: `${viewer.split('#')[0]}#step=${item.id}`, target: '_blank', rel: 'noopener noreferrer', textContent: 'Open the browser' })
      : null
    if (!open) card.append(node('p', { textContent: 'Do this step in the relay viewer.' }))
    card.append(node('div', { className: 'choices' }, dismiss, open))
    return card
  }
  let remember = null
  if (item.remember) {
    remember = node('input', { type: 'checkbox', checked: !once.has(item.id) })
    remember.onchange = () => { if (remember.checked) once.delete(item.id); else once.add(item.id) }
    card.append(node('label', { className: 'remember' }, remember, 'Allow this agent to do this here for 30 days'))
  }
  const approve = node('button', { className: 'primary', textContent: item.verb || 'Allow' })
  const deny = node('button', { className: 'deny', textContent: 'Deny' })
  approve.onclick = settled(() => act(approve, async () => {
    const kept = Boolean(remember && remember.checked)
    const start = await api(browser
      ? { type: 'browser_approve_start', request: item.id, remember: kept }
      : { type: 'approve_start', gate: item.id })
    const credential = await navigator.credentials.get({ publicKey: publicKeyOptions(start.get) })
    await api({ type: 'approve_finish', ticket: start.ticket, response: credentialJson(credential) })
    status(kept ? 'Approved, and allowed for 30 days.' : 'Approved. It can be used once.')
  }))
  deny.onclick = settled(() => act(deny, async () => {
    await api(browser ? { type: 'browser_deny', request: item.id } : { type: 'deny', gate: item.id })
    status('Denied.')
  }))
  card.append(node('div', { className: 'choices' }, deny, approve))
  return card
}

// A login that ended: what happened, and the command that signs in again. Nothing to approve.
const endedLogin = (l) => node('article', { className: `item note${fresh(l.id)}`, id: `item-${l.id}` },
  node('h3', { textContent: l.text }), node('pre', { textContent: l.command }))

function standingGrant(g) {
  const revoke = node('button', { className: 'small', textContent: 'Revoke' })
  revoke.onclick = () => act(revoke, async () => {
    await api({ type: 'revoke_grant', grant: g.id })
    status('Revoked. The agent has to ask again.')
  })
  return node('div', { className: 'entry' }, node('div', {}, node('h3', { textContent: `${g.agent} may ${g.class} on ${g.origin}` }),
    node('p', { textContent: `As ${g.identity}\nUntil ${new Date(g.expires_at_ms).toLocaleDateString()}` })), revoke)
}

// The device whose first unpair tap waits for the second, kept across refreshes for 20 s.
let armed = { kid: null, until: 0 }
const ARMED_FOR = 20000

function pairedDevice(d) {
  const unpair = node('button', { className: 'small' })
  const isArmed = () => armed.kid === d.kid && Date.now() < armed.until
  const label = () => {
    unpair.textContent = isArmed() ? 'Tap again to unpair' : 'Unpair'
    unpair.className = isArmed() ? 'small deny' : 'small'
  }
  label()
  unpair.onclick = () => {
    if (!isArmed()) {
      armed = { kid: d.kid, until: Date.now() + ARMED_FOR }
      label()
      setTimeout(() => { if (!busy) refresh() }, ARMED_FOR)
      return
    }
    armed = { kid: null, until: 0 }
    act(unpair, async () => {
      await api({ type: 'unpair', kid: d.kid })
      if (d.this) {
        await forget(d.kid)
        device = null
      }
      status('Unpaired.')
    })
  }
  return node('div', { className: 'entry' }, node('div', {}, node('h3', { textContent: d.label }),
    node('p', { textContent: d.this ? 'This device' : `Paired ${new Date(d.paired_at_ms).toLocaleDateString()}` })), unpair)
}

const nothing = () => node('div', { className: 'rest' }, node('img', { src: 'icon.svg', alt: '' }),
  node('h3', { textContent: 'Nothing is waiting.' }),
  node('p', { textContent: 'When an agent needs your approval, you see it here.' }))

// One thing to do fills the page, and is one line while a request waits: that can be read and
// denied without a passkey, and comes before notifications. Nothing is known before the first list.
let passkey = null
let waits = []
let later = false
let drawn = ''
function arrange() {
  const idle = waits.length === 0
  const known = passkey !== null
  const creating = known && !passkey && idle
  const asking = passkey && !el('notify').hidden && !later && idle
  if (device) el('pairing').hidden = el('install').hidden = true
  el('inbox').hidden = !el('recovery').hidden || !device
  el('enroll').hidden = !known || passkey
  el('enroll').className = creating ? 'step' : 'strip'
  el('notify').className = asking ? 'step' : 'strip'
  el('home').hidden = !known || creating || asking
  el('settings').hidden = !known
  const now = [...waits, el('inbox').hidden, el('enroll').hidden, el('viewer').hidden, el('notify').hidden, asking].join()
  if (now !== drawn) moving()
  drawn = now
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
      // It was paired here, so it can be again.
      inBrowser = true
      showPairing()
      status(`This device was unpaired. Run ${COMMAND} pair and enter the new code to pair it again.`, true)
      return
    }
    status(error.message, true)
    unread = true
    return
  }
  if (device !== asked) return
  if (unread) status('')
  passkey = data.passkey
  el('renew').hidden = !data.new_recovery
  lastVapid = data.vapid
  syncPush(data)
  if (!loaded) {
    loaded = true
    status('')
  }
  const now = data.now_ms
  viewer = data.viewer
  const items = [...data.items, ...data.browser].sort((a, b) => a.expires_at_ms - b.expires_at_ms)
  const logins = data.logins || []
  waits = [...items, ...logins].map((i) => i.id)
  el('items').replaceChildren(...(waits.length ? [...items.map((i) => waiting(i, now)), ...logins.map(endedLogin)] : [nothing()]))
  shown = new Set(waits)
  el('access').hidden = data.grants.length === 0
  el('grants').replaceChildren(...data.grants.map(standingGrant))
  el('devices').replaceChildren(...data.devices.map(pairedDevice))
  arrange()
  const wanted = !scrolled && !el('inbox').hidden && location.hash.startsWith('#item=') && el(`item-${location.hash.slice(6)}`)
  if (wanted) {
    scrolled = true
    wanted.scrollIntoView()
    moving()
  }
}

// Web Push needs a service worker and, on iPhone, a Home Screen install.
const pushable = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window

async function subscription(vapid, create) {
  const reg = await navigator.serviceWorker.register('sw.js', { scope: './' })
  await navigator.serviceWorker.ready
  let sub = await reg.pushManager.getSubscription()
  // A subscription made for another Hub key can never deliver; drop it.
  const key = sub && sub.options && sub.options.applicationServerKey
  if (key && b64url(new Uint8Array(key)) !== vapid) {
    await sub.unsubscribe()
    sub = null
  }
  if (!sub && create) {
    sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64url(vapid) })
  }
  return sub
}

async function sendSubscription(sub) {
  const json = sub.toJSON()
  await api({ type: 'subscribe', endpoint: json.endpoint, p256dh: json.keys.p256dh, auth: json.keys.auth })
}

// The browser's push calls can wait for ever, for example on a network that blocks its push
// service. Nothing else on the page waits for them, and each attempt gives up after this. A
// subscription that arrives later is not used; the next tap or page load finds it.
const PUSH_LIMIT = 20000
function limited(work) {
  let timer
  const limit = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('The browser\'s notification service did not answer. Check the network, then try again.')), PUSH_LIMIT)
  })
  return Promise.race([work, limit]).finally(() => clearTimeout(timer))
}

// Whether this browser holds a live subscription for the key last checked. Only the newest
// attempt may say so.
let pushChecked = null
let pushLocal = false
let pushAttempt = 0
async function syncPush(data) {
  const can = Boolean(data.vapid) && pushable()
  const granted = can && Notification.permission === 'granted'
  // Once per page load and key: browsers rotate subscriptions, and the Hub
  // may have forgotten this one, so check it locally and send it again.
  if (granted && pushChecked !== data.vapid) {
    const asked = device
    const attempt = ++pushAttempt
    pushChecked = data.vapid
    let found = false
    try {
      const sub = await limited(subscription(data.vapid, false))
      if (device !== asked || attempt !== pushAttempt) return
      if (sub) await sendSubscription(sub)
      found = Boolean(sub)
    } catch { /* the button stays available */ }
    if (device !== asked || attempt !== pushAttempt) return
    pushLocal = found
  }
  // The button stays until both the Hub and this browser have a subscription.
  el('notify').hidden = !passkey || !can || (granted && data.push && pushLocal)
  arrange()
}

// Not an `act`: requests can be approved, denied and refreshed while this waits.
async function turnOnNotifications() {
  const button = el('notify-button')
  if (button.disabled) return
  button.disabled = true
  const asked = device
  try {
    if (!pushable()) throw new Error('This browser cannot show notifications. On an iPhone, open the inbox from the Home Screen.')
    const vapid = lastVapid
    if (await Notification.requestPermission() !== 'granted') {
      throw new Error('Notifications are blocked. Allow them in the browser settings, then try again.')
    }
    if (device !== asked) return
    pushAttempt += 1
    pushChecked = vapid
    pushLocal = false
    const sub = await limited(subscription(vapid, true))
    // Unpaired, or paired again, while the browser was asked.
    if (device !== asked) return
    await sendSubscription(sub)
    if (device !== asked) return
    pushLocal = true
    el('notify').hidden = true
    arrange()
    status('Notifications are on.')
  } catch (error) {
    if (device === asked) failed(error)
  } finally {
    button.disabled = false
    if (!busy) refresh()
  }
}

function showPairing() {
  passkey = null
  el('inbox').hidden = true
  // An iPhone keeps the Home Screen's pairing apart from Safari's, and notifies only from there.
  const install = /iP(hone|ad|od)/.test(navigator.userAgent) && !navigator.standalone && !inBrowser
  el('install').hidden = !install
  el('pairing').hidden = install
}

// On a tailnet, the machine's own inbox goes by the machine's name. The whole address is below.
el('host').textContent = location.host.replace(/^([^.]+)\..+\.ts\.net:4732$/, '$1')
el('address').textContent = `This inbox is at ${location.host}`
el('install-skip').onclick = () => { inBrowser = true; showPairing() }
el('code').oninput = () => {
  const code = el('code')
  const digits = code.value.replace(/[^0-9]/g, '').slice(0, 6)
  if (code.selectionEnd === code.value.length) code.value = digits.length > 3 ? `${digits.slice(0, 3)}-${digits.slice(3)}` : digits
  el('pair').disabled = digits.length !== 6
}
el('code').onkeydown = (event) => { if (event.key === 'Enter' && !el('pair').disabled) el('pair').onclick() }
el('pair').onclick = () => {
  const code = el('code').value.replace(/[^0-9]/g, '')
  if (code.length !== 6) return status('The code has six digits.', true)
  act(el('pair'), async () => {
    status('Pairing… this takes a few seconds.')
    try {
      await pair(code)
    } catch (error) {
      throw new Error(error.message === 'meaning.unknown_operation'
        ? `No pairing is open. Run ${COMMAND} pair again.`
        : `Pairing failed. The code is used up; run ${COMMAND} pair again.`)
    }
    status('Paired.')
  })
}
el('recover').onclick = () => act(el('recover'), async () => {
  await recover(el('recovery-input').value)
  el('recovery-input').value = ''
  status('Paired. Every other device was unpaired.')
})
el('recovery-saved').onclick = () => {
  el('recovery').hidden = true
  el('recovery-code').textContent = ''
  arrange()
  refresh()
}
el('recovery-copy').onclick = () => navigator.clipboard.writeText(el('recovery-code').textContent)
  .then(() => status('Copied.'), () => status('Copying did not work. Write it down.', true))
el('notify-later').onclick = () => {
  later = true
  arrange()
  stored(true, 'later').catch(() => {})
}
// The link works once, so it goes once it is used.
el('viewer-link').onclick = () => { setTimeout(() => { el('viewer').hidden = true }, 0) }
el('renew-button').onclick = () => act(el('renew-button'), async () => {
  const start = await api({ type: 'recovery_start' })
  const credential = await navigator.credentials.get({ publicKey: publicKeyOptions(start.get) })
  const done = await api({ type: 'recovery_finish', ticket: start.ticket, response: credentialJson(credential) })
  showRecovery(done.recovery)
  status('The last recovery code no longer works.')
})
el('enroll-button').onclick = () => act(el('enroll-button'), async () => {
  const start = await api({ type: 'enroll_start' })
  const credential = await navigator.credentials.create({ publicKey: publicKeyOptions(start.create) })
  const done = await api({ type: 'enroll_finish', ticket: start.ticket, response: credentialJson(credential) })
  if (done.recovery) showRecovery(done.recovery)
  status('Passkey created.')
})
el('notify-button').onclick = turnOnNotifications
document.addEventListener('visibilitychange', () => { if (!document.hidden && !busy) refresh() })
setInterval(() => { if (!document.hidden && !busy) refresh() }, 15000)

if (!window.PublicKeyCredential || !crypto.subtle || !window.indexedDB) {
  status('This browser cannot hold a passkey or a device key. Open the inbox in Safari, Chrome or Firefox.', true)
} else {
  Promise.all([stored(), stored(undefined, 'later')])
    .then(([saved, asked]) => { device = saved || null; later = Boolean(asked); return refresh() })
    .catch(() => status('This browser blocked local storage, which the inbox needs.', true))
}
