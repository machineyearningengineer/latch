import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// Run the actual offline artifact in an isolated Node test process. Exercise the
// event handlers with the IDs from the page, without any network or DOM library.
test('standalone playground updates, clears stale decisions and resets', async () => {
  const html = readFileSync(new URL('../../../site/playground.html', import.meta.url), 'utf8');
  const source = html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
  const { name, version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
  assert.ok(!source.includes(name));
  assert.doesNotMatch(source, /WASM_BASE64/);
  const archive = name.slice(1).replace('/', '-') + '-' + version + '.tgz';
  assert.ok(html.includes('/' + archive + '" download'));
  class Element extends EventTarget {
    style = {};
    dataset = {};
    setAttribute(k, v) { this[k] = v; }
    emit(name) { this.dispatchEvent(new Event(name)); }
  }
  const fields = Object.fromEntries([...html.matchAll(/ id="(.*?)"/g)].map(m => [m[1], new Element()]));
  const panel = new Element();
  globalThis.document = {
    getElementById: id => fields[id],
    querySelector: selector => selector === '.result' ? panel : null,
  };
  try {
    await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
    assert.equal(panel.dataset.state, 'gate');
    assert.equal(fields.bar.style.width, '40%');
    for (const [example,state] of [
      ['read_issue','allow'], ['change_billing','deny'], ['export_keys','hide'], ['over','deny'],
    ]) {
      fields.example.value = example;
      fields.example.emit('change');
      assert.equal(panel.dataset.state, state);
    }
    fields.cost.value = '0.05';
    fields.cost.emit('input');
    assert.equal(panel.dataset.state, 'allow');
    const policy = JSON.parse(fields.policy.value);
    policy.layers[0].needs = ['review'];
    fields.policy.value = JSON.stringify(policy);
    fields.policy.emit('input');
    assert.equal(panel.dataset.state, 'deny');
    fields.needs.value = 'review, audit';
    fields.needs.emit('input');
    assert.equal(panel.dataset.state, 'allow');
    fields.policy.value = '{';
    fields.policy.emit('input');
    assert.equal(panel.dataset.state, 'invalid');
    assert.equal(fields.estimate.textContent, '');
    fields.reset.emit('click');
    assert.equal(panel.dataset.state, 'gate');
  } finally {
    delete globalThis.document;
  }
});
