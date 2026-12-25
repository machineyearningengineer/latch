// Runs env_values.json through the intake page's .env reader, as add.rs does through the command
// line's: node web_intake_test.mjs
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const read = (name) => readFileSync(new URL(name, import.meta.url), 'utf8')
const script = read('web_intake.html').match(/<script>\n([^]*?)<\/script>/)[1]
  .replace('__LATCH_BOOT_JSON__', '{"preview_only":true}')

const element = () => ({
  style: {}, classList: { add() {}, remove() {} }, appendChild() {}, setAttribute() {}, removeAttribute() {}, addEventListener() {},
})
function open() {
  const ids = {}
  const document = {
    getElementById: (id) => (ids[id] ??= element()), createElement: element, querySelectorAll: () => [], addEventListener() {},
  }
  const page = new Function('document', `${script}\nreturn { ingestEnvBlock, keys: () => rows.map((r) => r.secret.trim()).filter(Boolean) }`)(document)
  return { ...page, note: () => ids.skipNote?.textContent ?? '' }
}

for (const { raw, value, whole } of JSON.parse(read('env_values.json'))) {
  const page = open()
  page.ingestEnvBlock(`OPENAI_API_KEY=${raw}\nOTHER=1\n`)
  assert.deepEqual(page.keys(), value === null ? [] : [value], raw)
  assert.equal(page.note().includes('OPENAI_API_KEY'), value !== null && !whole, raw)
  assert.ok(page.note().includes('Skipped app vars: OTHER'), raw)
}

// The last value wins, so only its line is worth a warning.
const repeated = open()
repeated.ingestEnvBlock('OPENAI_API_KEY=pass #word\nOPENAI_API_KEY=new-one\n')
assert.deepEqual(repeated.keys(), ['new-one'])
assert.equal(repeated.note(), '')
