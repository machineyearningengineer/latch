// Runs inbox.js against a stand-in page, browser and Hub, with a clock the test moves:
// node inbox_test.mjs. Browser push calls that never settle must not hold up the inbox, and
// a refresh must not undo the first of the two taps that unpair a device.
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const realTimeout = setTimeout
const never = () => new Promise(() => {})
const set = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true })

// Waits in real time for the page's promises; the page's own timers only move with `tick`.
async function until(what, check) {
  for (let i = 0; i < 1000; i += 1) {
    if (check()) return
    await new Promise((done) => { realTimeout(done, 2) })
  }
  assert.fail(`never happened: ${what}`)
}
const settle = () => new Promise((done) => { realTimeout(done, 50) })

let clock = 0
let timers = []
function tick(ms) {
  clock += ms
  for (const t of timers.filter((x) => x.at <= clock)) {
    if (t.every) t.at = clock + t.every
    else timers = timers.filter((x) => x !== t)
    t.run()
  }
}
set('setTimeout', (run, ms) => { const t = { run, at: clock + ms }; timers.push(t); return t })
set('performance', { now: () => clock })
// The time of day, which a correction can move.
let corrected = 0
Date.now = () => clock + corrected
set('clearTimeout', (t) => { timers = timers.filter((x) => x !== t) })
set('setInterval', (run, ms) => { const t = { run, at: clock + ms, every: ms }; timers.push(t); return t })

function element() {
  const classes = new Set()
  return {
    textContent: '', hidden: false, disabled: false, children: [],
    classList: { toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)), contains: (name) => classes.has(name) },
    append(...nodes) { this.children.push(...nodes) },
    replaceChildren(...nodes) { this.children = nodes },
    scrollIntoView() { this.scrolledTo = true },
  }
}
const all = (node) => [node, ...(node.children || []).flatMap(all)]

const html = readFileSync(new URL('inbox.html', import.meta.url), 'utf8')
const key = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])
let loads = 0

/** Loads a fresh page, paired, over a push manager and a Hub the test controls. */
async function open({ permission, push, ready = Promise.resolve(), paired = true }) {
  clock = corrected = 0
  timers = []
  const ids = {}
  for (const [tag, id] of html.matchAll(/<[^>]* id="([^"]+)"[^>]*>/g)) ids[id] = Object.assign(element(), { hidden: / hidden/.test(tag) })
  const hub = { keys: [], items: [], devices: [], push: false, ops: [], vapid: 'AQID', browser: [], viewer: null, passkey: true }
  set('window', globalThis)
  set('document', { getElementById: (id) => ids[id], createElement: element, addEventListener() {}, hidden: false })
  set('location', { origin: 'https://hub.test', host: 'hub.test', hostname: 'hub.test', hash: '' })
  set('PublicKeyCredential', class {})
  set('PushManager', class {})
  set('Notification', { permission, async requestPermission() { this.permission = 'granted'; return 'granted' } })
  set('navigator', { userAgent: '', serviceWorker: { register: async () => ({ pushManager: push }), ready } })
  const kept = { self: paired ? { kid: 'k', key: key.privateKey } : undefined }
  set('indexedDB', { open() {
    const request = {}
    queueMicrotask(() => {
      request.result = { transaction() {
        const tx = { objectStore: () => ({ get: (name) => ({ result: kept[name] }), put: (value, name) => { kept[name] = value; return {} }, delete: (name) => { delete kept[name]; return {} } }) }
        queueMicrotask(() => tx.oncomplete())
        return tx
      } }
      request.onsuccess()
    })
    return request
  } })
  set('fetch', async (path, { body }) => {
    if (path === '/v1/inbox/recover') {
      hub.recover = JSON.parse(body)
      hub.keys.push(hub.recover.key)
      if (hub.lose) throw new Error('the connection was lost')
      const right = hub.recover.code === 'RIGHT'
      const data = right ? { paired: 'new', key: 'AQID', recovery: 'NEXT-CODE' } : { error: 'this recovery code does not work' }
      return { ok: right, status: right ? 200 : 403, json: async () => data }
    }
    if (hub.lose) throw new Error('the connection was lost')
    const { op } = JSON.parse(body)
    if (hub.refuse && op.type !== 'list') return { ok: false, status: 409, json: async () => ({ error: hub.refuse }) }
    hub.ops.push(op)
    let data = {}
    if (op.type === 'list') {
      data = { items: hub.items, browser: hub.browser, grants: [], devices: hub.devices, next: {}, passkey: hub.passkey, push: hub.push, vapid: hub.vapid, viewer: hub.viewer, now_ms: 0 }
    }
    if (hub.logins && data.items) data.logins = hub.logins
    if (op.type === 'deny') hub.items = hub.items.filter((i) => i.id !== op.gate)
    if (op.type === 'subscribe') hub.push = true
    return { ok: true, status: 200, json: async () => data }
  })
  loads += 1
  await import(`./inbox.js?${loads}`)
  await until('the first list', () => (paired ? ids.items.children.length > 0 : !ids.pairing.hidden))
  const page = {
    ids, hub, kept,
    shows: (text) => all(ids.items).some((n) => n.textContent === text),
    button: (text) => all(ids.items).find((n) => n.textContent === text),
    sent: (type) => hub.ops.filter((o) => o.type === type).length,
  }
  return page
}
const request = { kind: 'permission', id: 'gate-1', headline: 'Place order', verb: 'Allow', fields: [], details: '', expires_at_ms: 600000 }

/** A request that arrives now is shown by the 15 s poll and can be denied. */
async function arrivesAndIsDenied(page) {
  page.hub.items = [request]
  tick(15000)
  await until('the request is shown', () => page.shows('Place order'))
  page.button('Deny').onclick()
  await settle()
  assert.equal(page.sent('deny'), 0, 'a tap meant for what was there before answers nothing')
  tick(500)
  page.button('Deny').onclick()
  await until('the request is denied', () => page.sent('deny') === 1 && page.shows('Nothing is waiting.'))
}

// Turning notifications on while subscribe() never settles.
{
  let answer
  const sub = { options: {}, toJSON: () => ({ endpoint: 'https://push.test/1', keys: { p256dh: 'p', auth: 'a' } }) }
  const push = { getSubscription: async () => null, subscribe: () => new Promise((done) => { answer = done }) }
  const page = await open({ permission: 'default', push })
  const button = page.ids['notify-button']
  await until('the button is offered', () => !page.ids.notify.hidden)
  button.onclick()
  await until('the browser is asked', () => answer)
  assert.equal(button.disabled, true)

  await arrivesAndIsDenied(page)
  assert.equal(button.disabled, true, 'still waiting for the browser')

  tick(5000)
  await until('the button works again', () => !button.disabled)
  assert.match(page.ids.status.textContent, /did not answer/)
  assert.equal(page.ids.status.classList.contains('error'), true)

  // The late answer changes nothing.
  answer(sub)
  await settle()
  assert.equal(page.sent('subscribe'), 0)
  assert.equal(page.ids.notify.hidden, false)

  // The next tap finds the subscription and finishes.
  push.getSubscription = async () => sub
  button.onclick()
  await until('notifications are on', () => page.ids.status.textContent === 'Notifications are on.')
  await settle()
  assert.equal(page.sent('subscribe'), 1)
  assert.equal(page.ids.notify.hidden, true)
}

// The check on page load, while the service worker or getSubscription() never settles.
for (const stuck of [
  { push: {}, ready: never() },
  { push: { getSubscription: never } },
]) {
  const page = await open({ permission: 'granted', ...stuck })
  await arrivesAndIsDenied(page)
  tick(5000)
  await until('the button is offered', () => !page.ids.notify.hidden)
  assert.equal(page.ids['notify-button'].disabled, false)
}

// Unpairing takes two taps within 20 s, however often the list is drawn again.
{
  const page = await open({ permission: 'default', push: {} })
  const { hub, ids } = page
  const poll = async () => {
    const before = page.sent('list')
    const drawn = ids.devices.children[0]
    tick(15000)
    await until('the list is drawn again', () => page.sent('list') > before && ids.devices.children[0] !== drawn)
  }
  const buttons = () => all(ids.devices).filter((n) => n.onclick)
  hub.devices = [{ kid: 'a', label: 'Phone', paired_at_ms: 0 }, { kid: 'b', label: 'Laptop', paired_at_ms: 0 }]
  await poll()

  buttons()[0].onclick()
  await poll()
  assert.deepEqual(buttons().map((b) => b.textContent), ['Tap again to unpair', 'Unpair'])
  await poll()
  assert.deepEqual(buttons().map((b) => b.textContent), ['Unpair', 'Unpair'], 'the first tap expired')
  buttons()[0].onclick()
  await settle()
  assert.equal(page.sent('unpair'), 0, 'a tap after the expiry only arms it again')

  await poll()
  buttons()[0].onclick()
  await until('the device is unpaired', () => page.sent('unpair') === 1)
  assert.equal(hub.ops.find((o) => o.type === 'unpair').kid, 'a')
}

// A step only the person can do links to that step in the viewer, whatever the set address ends in.
for (const viewer of ['https://relay.test/view', 'https://relay.test/view#old']) {
  const page = await open({ permission: 'default', push: {} })
  const step = { ...request, kind: 'human_step', id: 'step-1', headline: 'Sign in' }
  Object.assign(page.hub, { browser: [step], viewer })
  tick(15000)
  await until('the step is shown', () => page.shows('Sign in'))
  assert.equal(page.button('Open the browser').href, 'https://relay.test/view#step=step-1')

  page.hub.viewer = null
  tick(15000)
  await until('there is no link', () => page.shows('Do this step in the relay viewer.'))
  assert.equal(page.button('Open the browser'), undefined)
}

// A login that ended is told with its command and no button, beside what waits for an answer.
{
  const page = await open({ permission: 'default', push: {} })
  const command = 'latch login mail'
  Object.assign(page.hub, { items: [request], logins: [{ id: 'a'.repeat(32), text: 'The login for mail was not renewed.', command }] })
  tick(15000)
  await until('the login is shown', () => page.shows('The login for mail was not renewed.') && page.shows(command) && page.shows('Place order'))
  assert.equal(page.ids.items.children.map((i) => all(i).some((n) => n.onclick)).join(), 'true,false', 'what can be answered comes first')
  page.hub.items = []
  page.hub.logins = []
  tick(15000)
  await until('it is gone', () => page.shows('Nothing is waiting.'))
}

// A recovery code pairs a device that has none, and the next code is shown until it is saved.
{
  const page = await open({ permission: 'default', push: {}, paired: false })
  const { ids, hub, kept } = page
  ids['recovery-input'].value = 'WRONG'
  ids.recover.onclick()
  await until('the wrong code is refused', () => /does not work/.test(ids.status.textContent))
  assert.equal(kept.self, undefined)
  assert.equal(ids.recovery.hidden, true)

  // The answer is lost after latch took the code: the next try is the same device.
  hub.lose = true
  ids['recovery-input'].value = 'RIGHT'
  ids.recover.onclick()
  await until('the lost answer is reported', () => /was lost/.test(ids.status.textContent))
  assert.equal(kept.self, undefined)
  hub.lose = false
  ids.recover.onclick()
  await until('the next code is shown, and nothing else', () => !ids.recovery.hidden && ids.inbox.hidden && ids.pairing.hidden)
  assert.equal(kept.self.kid, 'new')
  assert.equal(new Set(hub.keys.slice(-2)).size, 1, 'both tries used one key')
  await until('the spare key is dropped', () => !kept.recovering)
  assert.equal(Buffer.from(hub.recover.key, 'base64url').length, 32)
  assert.equal(ids['recovery-input'].value, '')
  tick(15000)
  await settle()
  assert.equal(ids.recovery.hidden, false, 'a refresh keeps the code on the page')
  assert.equal(ids['recovery-code'].textContent, 'NEXT-CODE')
  ids['recovery-saved'].onclick()
  assert.equal(ids.recovery.hidden, true)
  assert.equal(ids['recovery-code'].textContent, '')
  assert.equal(ids.inbox.hidden, false)
}

// One thing to do fills the page. While a request waits it is one line, so that the request can
// be read, and denied, without it. Notifications stay one line after "Not now".
{
  const page = await open({ permission: 'default', push: {} })
  const { ids, hub } = page
  const poll = async () => {
    const before = page.sent('list')
    tick(15000)
    await until('the page is drawn again', () => page.sent('list') > before)
    await settle()
  }
  const showing = () => ['recovery', 'inbox', 'enroll', 'home', 'settings'].filter((id) => !ids[id].hidden).join()
  await until('notifications are asked', () => !ids.notify.hidden)
  assert.deepEqual([showing(), ids.notify.className], ['inbox,settings', 'step'])
  hub.items = [request]
  await poll()
  assert.deepEqual([showing(), ids.notify.className], ['inbox,home,settings', 'strip'])
  hub.items = []
  await poll()
  assert.equal(showing(), 'inbox,settings')
  ids['notify-later'].onclick()
  assert.deepEqual([showing(), ids.notify.className], ['inbox,home,settings', 'strip'])
  await until('the answer is kept', () => page.kept.later === true)
  hub.passkey = false
  await poll()
  assert.deepEqual([showing(), ids.enroll.className, ids.notify.hidden], ['inbox,enroll,settings', 'step', true])
  hub.items = [request]
  await poll()
  assert.deepEqual([showing(), ids.enroll.className], ['inbox,enroll,home,settings', 'strip'])
  tick(500)
  page.button('Deny').onclick()
  await until('it is denied without a passkey', () => page.sent('deny') === 1)
}

// A notification brings its request into view. A tap aimed at what was there before is ignored,
// and a correction of the clock does not hold up the next one.
{
  const page = await open({ permission: 'default', push: {} })
  const { ids, hub } = page
  hub.items = [request]
  tick(15000)
  await until('the request is shown', () => page.shows('Place order'))
  const card = ids[`item-${request.id}`] = element()
  location.hash = `#item=${request.id}`
  tick(15000)
  await until('it is brought into view', () => card.scrolledTo)
  page.button('Deny').onclick()
  await settle()
  assert.equal(page.sent('deny'), 0)
  corrected = -300000
  tick(500)
  page.button('Deny').onclick()
  await until('the request is denied', () => page.sent('deny') === 1)
}

// An error about the list goes with the next list, and one about something else stays.
{
  const page = await open({ permission: 'default', push: {} })
  const { ids, hub } = page
  hub.lose = true
  tick(15000)
  await until('the lost connection is told', () => /was lost/.test(ids.status.textContent))
  hub.lose = false
  tick(15000)
  await until('it is told no more', () => ids.status.textContent === '')
  hub.refuse = 'already decided or expired'
  hub.items = [request]
  tick(15000)
  await until('the request is shown', () => page.shows('Place order'))
  tick(500)
  page.button('Deny').onclick()
  await until('the refusal is told', () => ids.status.textContent === hub.refuse)
  assert.equal(ids.status.scrolledTo, true, 'the refusal is in view')
  tick(15000)
  await settle()
  assert.equal(ids.status.textContent, hub.refuse)
}

console.log('the inbox page asks one thing at a time, keeps working while a push service hangs, unpairs on two taps, links each step, and recovers with a code')
