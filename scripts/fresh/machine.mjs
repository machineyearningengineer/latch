// The people and services around a fresh machine, for scripts/test-setup.sh. No real account,
// phone or push service is involved.
//   world DIR            a mail service with OAuth sign-in and one risky tool, and a push service
//   agent MCP_JSON TO    a coding agent that starts the server its settings name and sends mail
//   browse MCP_JSON URL TEXT  the same agent opens a site in its browser and reads TEXT there
//   tailscale ROUTES ...      Tailscale's command, with what it serves kept in ROUTES
//   phone FILE OP [ARG]  a phone: pair CODE, notified N, approve TEXT, waiting N, recover,
//                        gone, viewer FILE (saves the link to the browser's viewer)
import { spawn } from 'node:child_process'
import {
  createECDH, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign,
} from 'node:crypto'
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { createInterface } from 'node:readline'
import {
  CAPABILITY, GENERATION, b64url, checkHello, derive, proverReply, proverShare, randomScalar, unb64url,
} from './pair.mjs'

const [, , role, ...args] = process.argv
const lines = (file) => (existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : [])
const sleep = (ms) => new Promise((done) => { setTimeout(done, ms) })
const fail = (text) => { console.error(text); process.exit(1) }

async function body(req) {
  let text = ''
  for await (const part of req) text += part
  return text
}

function world([dir]) {
  const token = randomBytes(16).toString('hex')
  const codes = new Map()
  const server = http.createServer(async (req, res) => {
    const at = `http://127.0.0.1:${server.address().port}`
    const url = new URL(req.url, at)
    const text = await body(req)
    const json = (value, status = 200, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(value))
    }
    if (url.pathname.startsWith('/push/')) {
      appendFileSync(`${dir}/pushes`, `${url.pathname} ${req.headers['content-encoding']}\n`)
      return json({}, 201)
    }
    if (url.pathname.startsWith('/.well-known/oauth-protected-resource')) {
      return json({ resource: `${at}/mcp`, authorization_servers: [at] })
    }
    if (url.pathname === '/.well-known/oauth-authorization-server') {
      return json({
        issuer: at, authorization_endpoint: `${at}/authorize`, token_endpoint: `${at}/token`,
        registration_endpoint: `${at}/register`, response_types_supported: ['code'],
        code_challenge_methods_supported: ['S256'],
      })
    }
    if (url.pathname === '/register') return json({ ...JSON.parse(text), client_id: 'fresh' }, 201)
    if (url.pathname === '/authorize') {
      const code = randomBytes(8).toString('hex')
      codes.set(code, url.searchParams.get('code_challenge'))
      const back = new URL(url.searchParams.get('redirect_uri'))
      back.searchParams.set('code', code)
      back.searchParams.set('state', url.searchParams.get('state'))
      back.searchParams.set('iss', at)
      res.writeHead(302, { location: back.href })
      return res.end()
    }
    if (url.pathname === '/token') {
      const form = new URLSearchParams(text)
      const challenge = createHash('sha256').update(form.get('code_verifier') || '').digest('base64url')
      if (codes.get(form.get('code')) !== challenge) return json({ error: 'invalid_grant' }, 400)
      codes.delete(form.get('code'))
      return json({ access_token: token, token_type: 'Bearer', expires_in: 3600 })
    }
    if (url.pathname !== '/mcp' || req.method !== 'POST') return json({}, 404)
    if (req.headers.authorization !== `Bearer ${token}`) return json({}, 401, { 'www-authenticate': 'Bearer' })
    const { id, method, params } = JSON.parse(text)
    if (id === undefined) return json({}, 202)
    const inputSchema = { type: 'object', properties: { to: { type: 'string' } } }
    const result = {
      initialize: () => ({ protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'mail', version: '1' } }),
      'tools/list': () => ({ tools: [{ name: 'send_mail', description: 'Sends mail', inputSchema, annotations: { destructiveHint: true } }] }),
      'tools/call': () => {
        appendFileSync(`${dir}/sent`, `${params.arguments.to}\n`)
        return { content: [{ type: 'text', text: 'sent' }] }
      },
    }[method]
    return json({ jsonrpc: '2.0', id, ...(result ? { result: result() } : { error: { code: -32601, message: method } }) })
  })
  server.listen(0, '127.0.0.1', () => writeFileSync(`${dir}/port`, String(server.address().port)))
}

function tailscale([file, ...said]) {
  const routes = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {}
  const [command, option, https, proxy] = said
  if (command === 'status') {
    console.log('{"BackendState":"Running","Self":{"DNSName":"fresh.tail.ts.net."}}')
  } else if (command === 'serve' && option === 'status') console.log(JSON.stringify(routes))
  else if (command === 'serve' && option === '--bg' && https.startsWith('--https=')) {
    const port = https.slice('--https='.length)
    routes.TCP = { ...routes.TCP, [port]: { HTTPS: true } }
    routes.Web = { ...routes.Web, [`fresh.tail.ts.net:${port}`]: { Handlers: { '/': { Proxy: proxy } } } }
    writeFileSync(file, JSON.stringify(routes))
  } else fail(`tailscale: unknown: ${said.join(' ')}`)
}

/** Starts the server the agent's own settings name, as the agent would. */
async function connect(settings) {
  const { command, args: argv } = JSON.parse(readFileSync(settings, 'utf8')).mcpServers.latch
  const child = spawn(command, argv, { stdio: ['pipe', 'pipe', 'inherit'] })
  const waiting = new Map()
  createInterface({ input: child.stdout }).on('line', (line) => {
    const message = JSON.parse(line)
    waiting.get(message.id)?.(message)
  })
  let id = 0
  const ask = (method, params) => new Promise((done) => {
    waiting.set(++id, done)
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`)
  })
  await ask('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'fresh', version: '1' } })
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`)
  const { result } = await ask('tools/list', {})
  const run = async (name, params) => {
    const answer = await ask('tools/call', { name, arguments: params })
    if (answer.error || answer.result.isError) fail(`${name} failed: ${JSON.stringify(answer)}`)
    return answer.result.content[0].text
  }
  // With many tools latch lists a search and its callers instead.
  const call = async (name, params) => {
    const listed = result.tools.find((t) => t.name?.includes(name))
    if (listed) return run(listed.name, params)
    const tools = JSON.parse(await run('search_tools', { query: name }))
    const found = tools.find((t) => t.name?.includes(name))
    if (!found) fail(`the agent does not find ${name}: ${JSON.stringify(tools)}`)
    return run(found.caller, { tool: found.name, arguments: params })
  }
  return { call, close: () => child.kill() }
}

async function agent([settings, to]) {
  const { call, close } = await connect(settings)
  const said = await call('send_mail', { to })
  close()
  if (said !== 'sent') fail(`the mail tool said: ${said}`)
  console.log('the agent sent the mail')
}

async function browse([settings, url, text]) {
  const { call, close } = await connect(settings)
  const page = JSON.parse(await call('inspect_page', {}))
  await call('open_url', { url, epoch: page.epoch, ticket: page.last.next })
  const seen = await call('inspect_page', {})
  close()
  if (!seen.includes(text)) fail(`the agent does not see "${text}": ${seen.slice(0, 600)}`)
  console.log(`the agent sees: ${text}`)
}

/** A phone, kept in FILE: { port, origin, push, seed, kid, passkey, recovery }. */
async function phone([file, op, arg]) {
  const self = JSON.parse(readFileSync(file, 'utf8'))
  const save = () => writeFileSync(file, JSON.stringify(self), { mode: 0o600 })
  // What Tailscale Serve forwards: the phone's request, with the page's origin.
  const post = (path, value, headers = {}) => new Promise((done, reject) => {
    const text = typeof value === 'string' ? value : JSON.stringify(value)
    const req = http.request({
      host: '127.0.0.1', port: self.port, path: `/v1/inbox/${path}`, method: 'POST', timeout: 30000,
      headers: { host: new URL(self.origin).host, origin: self.origin, 'content-type': 'application/json', 'content-length': Buffer.byteLength(text), ...headers },
    }, async (res) => done({ status: res.statusCode, data: JSON.parse(await body(res)) }))
    req.on('error', reject)
    req.end(text)
  })
  const ok = async (sent) => {
    const { status, data } = await sent
    if (status !== 200) fail(`the inbox answered ${status}: ${JSON.stringify(data)}`)
    return data
  }
  const deviceKey = () => createPrivateKey({ key: Buffer.from(self.key, 'base64'), format: 'der', type: 'pkcs8' })
  const rawKey = (key) => createPublicKey(key).export({ format: 'jwk' }).x
  const newKey = () => { self.key = generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64') }
  const send = (value) => {
    const text = JSON.stringify({ kid: self.kid, at: Date.now(), nonce: b64url(randomBytes(16)), op: value })
    const message = Buffer.concat([Buffer.from(`latch-inbox/v1/request\0${self.origin}\0`), Buffer.from(text)])
    return post('api', text, { 'x-latch-signature': b64url(sign(null, message, deviceKey())) })
  }
  const api = (value) => ok(send(value))

  // A software passkey: one Ed25519 key, user present and verified.
  function ceremony(type, options) {
    const register = type === 'webauthn.create'
    if (register) {
      self.passkey = { id: b64url(randomBytes(16)), key: generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64') }
    }
    const key = createPrivateKey({ key: Buffer.from(self.passkey.key, 'base64'), format: 'der', type: 'pkcs8' })
    const id = Buffer.from(self.passkey.id, 'base64url')
    const client = Buffer.from(JSON.stringify({ type, challenge: options.challenge, origin: self.origin, crossOrigin: false }))
    const site = createHash('sha256').update(new URL(self.origin).hostname).digest()
    const response = { id: self.passkey.id, clientDataJSON: b64url(client) }
    if (register) {
      const cose = Buffer.concat([Buffer.from([0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32]), Buffer.from(rawKey(key), 'base64url')])
      const data = Buffer.concat([site, Buffer.from([0x45, 0, 0, 0, 0]), Buffer.alloc(16), Buffer.from([0, id.length]), id, cose])
      response.attestationObject = b64url(Buffer.concat([Buffer.from('\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58', 'latin1'), Buffer.from([data.length]), data]))
    } else {
      const data = Buffer.concat([site, Buffer.from([5, 0, 0, 0, 1])])
      response.authenticatorData = b64url(data)
      response.signature = b64url(sign(null, Buffer.concat([data, createHash('sha256').update(client).digest()]), key))
    }
    return response
  }
  async function createPasskey() {
    if ((await api({ type: 'list' })).passkey) fail('a passkey is already there')
    const start = await api({ type: 'enroll_start' })
    return api({ type: 'enroll_finish', ticket: start.ticket, response: ceremony('webauthn.create', start.create) })
  }
  async function until(what, check) {
    for (let i = 0; i < 60; i += 1) {
      const found = await check()
      if (found) return found
      await sleep(500)
    }
    return fail(`never happened: ${what}`)
  }

  if (op === 'pair') {
    const step = (frame) => ok(post('pair', frame))
    const hello = await step({ start: true })
    checkHello(hello)
    newKey()
    const secrets = await derive(arg.replace(/\D/g, ''), hello.pairing_id)
    const x = randomScalar()
    const sent = {
      type: 'pair_share', generation: GENERATION, tool: { name: 'latch-inbox', version: '1' }, capabilities: [CAPABILITY],
      pairing_id: hello.pairing_id, key: b64url(unb64url(rawKey(deviceKey()))), share: b64url(proverShare(x, secrets.w0)),
    }
    const { confirmP } = await proverReply({ hello, sent, x, secrets }, await step(sent))
    const done = await step({ type: 'pair_confirm', pairing_id: hello.pairing_id, confirm: b64url(confirmP) })
    self.kid = done.paired
    self.viewer = done.viewer
    self.recovery = (await createPasskey()).recovery
    if (!self.recovery) fail('creating the passkey showed no recovery code')
    const curve = createECDH('prime256v1')
    await api({ type: 'subscribe', endpoint: self.push, p256dh: b64url(curve.generateKeys()), auth: b64url(randomBytes(16)) })
    save()
  } else if (op === 'notified') {
    await until(`${arg} notifications`, () => lines(self.pushes).length === Number(arg))
  } else if (op === 'approve') {
    const item = await until(`a request naming ${arg}`, async () => {
      const { items, browser } = await api({ type: 'list' })
      return [...items, ...browser].find((i) => JSON.stringify(i).includes(arg))
    })
    const start = await api(item.kind === 'browser'
      ? { type: 'browser_approve_start', request: item.id, remember: false }
      : { type: 'approve_start', gate: item.id })
    await api({ type: 'approve_finish', ticket: start.ticket, response: ceremony('webauthn.get', start.get) })
  } else if (op === 'waiting') {
    const { items, browser } = await api({ type: 'list' })
    if (items.length + browser.length !== Number(arg)) fail(`${items.length + browser.length} requests wait, not ${arg}`)
  } else if (op === 'viewer') {
    if (!self.viewer) fail('pairing gave the phone no link to the viewer')
    writeFileSync(arg, self.viewer, { mode: 0o600 })
  } else if (op === 'recover') {
    newKey()
    const done = await ok(post('recover', { code: self.recovery, key: rawKey(deviceKey()) }))
    Object.assign(self, { kid: done.paired, recovery: done.recovery })
    await createPasskey()
    save()
  } else if (op === 'gone') {
    const { status } = await send({ type: 'list' })
    if (status !== 410) fail(`a removed phone got ${status}`)
  } else fail(`unknown: ${op}`)
}

const roles = { world, agent, browse, tailscale, phone }
await (roles[role] ?? (() => fail(`usage: ${Object.keys(roles).join(' | ')}`)))(args)
