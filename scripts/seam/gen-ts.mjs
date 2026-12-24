// Generates seam/v1/ts/types.ts and seam/v1/ts/validate.mjs from
// seam/v1/seam.schema.json with the generators pinned in package-lock.json.
// Usage: node scripts/seam/gen-ts.mjs <schema.json> <out-dir>
//
// The validators are Ajv standalone code: they run with no Ajv and no
// node_modules, so Relay can vendor them as plain files.

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import Ajv2020 from 'ajv/dist/2020.js'
import standalone from 'ajv/dist/standalone/index.js'
import { compile } from 'json-schema-to-typescript'

const [schemaPath, outDir] = process.argv.slice(2)
if (!schemaPath || !outDir) {
  console.error('usage: gen-ts.mjs <schema.json> <out-dir>')
  process.exit(2)
}
const schema = JSON.parse(readFileSync(schemaPath, 'utf8'))
const banner = '// Generated from seam/v1/seam.schema.json by scripts/seam/gen-ts.mjs. Do not edit.\n'

// Validators, one export per message.
const ajv = new Ajv2020({
  code: { source: true, esm: true, lines: true },
  strict: true,
  allErrors: false,
  // One function per definition instead of inlining each at every use.
  inlineRefs: false,
  // Decoding needs only valid or not; the tag is always schema.invalid.
  messages: false,
  // uint64 documents the Rust type; the integer bounds already limit it.
  formats: { uint64: true },
})
// Descriptions are for people; leaving them out keeps the code small.
const strip = (v) =>
  Array.isArray(v) ? v.map(strip)
  : v && typeof v === 'object'
    ? Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'description').map(([k, x]) => [k, strip(x)]))
    : v
ajv.addSchema(strip(schema))
const messages = [
  'Handshake',
  'Envelope',
  'SessionLease',
  'Decision',
  'Approval',
  'Descriptor',
  'Receipt',
  'ProviderHandshake',
  'HostToProvider',
  'ProviderToHost',
  'DispatchAck',
  'Revoke',
  'Heartbeat',
  'Pairing',
  'LeaseRequest',
  'LeaseReply',
  'SyncToHost',
  'SyncToExtension',
  'SyncFrame',
  'SyncReply',
  'Member',
  'PasskeyApproval',
  'SiteRecipe',
  'JarContents',
]
// Inline Ajv's runtime helpers so the file needs no dependency. ucs2length
// counts code points, as the schema's maxLength means; equal compares JSON
// values for uniqueItems.
const helpers = {
  ucs2length: '(s) => { let n = 0; for (const _c of s) n++; return n; }',
  equal: `function eq(a, b) {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) return a.length === b.length && a.every((x, i) => eq(x, b[i]));
  const ka = Object.keys(a);
  return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && eq(a[k], b[k]));
}`,
}
const inline = (code) => {
  code = code.replace(/const (func\d+) = require\("ajv\/dist\/runtime\/(\w+)"\)\.default;?/g, (line, name, mod) => {
    if (!helpers[mod]) throw new Error(`gen-ts: no inline helper for ajv/dist/runtime/${mod}`)
    return `const ${name} = ${helpers[mod]};`
  })
  // Nothing reads what an error says, only whether there is one, and the
  // details are half the code. Each error object is on a line of its own.
  code = code.replace(/^((?:const err\d+ = |validate\d+\.errors = \[))\{instancePath\b.*,schemaPath:.*\}(\]?;)$/gm, '$1{}$2')
  if (code.includes('schemaPath:')) throw new Error('gen-ts: an error object kept its details')
  if (code.includes('require(')) throw new Error('gen-ts: generated validators still require a runtime module')
  return code
}
// One module per message keeps each file small enough to review.
mkdirSync(join(outDir, 'validate'), { recursive: true })
for (const m of messages) {
  const code = inline(standalone.default(ajv, ajv.getSchema(`${schema.$id}#/$defs/${m}`)))
  writeFileSync(join(outDir, 'validate', `${m}.mjs`), banner + code + '\n')
}
const index = messages.map((m) => `export { default as ${m} } from './validate/${m}.mjs'\n`).join('')
writeFileSync(join(outDir, 'validate.mjs'), banner + index)

// Types, one per definition.
const root = { ...schema, title: 'Seam', type: 'object', additionalProperties: false, properties: {} }
const types = await compile(root, 'Seam', {
  bannerComment: banner.trimEnd(),
  unreachableDefinitions: true,
  additionalProperties: false,
  strictIndexSignatures: true,
  maxItems: -1,
  format: true,
})
writeFileSync(join(outDir, 'types.ts'), types)
