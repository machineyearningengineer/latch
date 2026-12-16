import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { Worker } from 'node:worker_threads';
import { once } from 'node:events';
import { init, createLatch, verifySnapshot } from '@machineyearningengineer/latch-kernel';

const fixture = name => JSON.parse(readFileSync(new URL(
  '../../../crates/latch-wasm/tests/' + name + '.json', import.meta.url)));
const module = new WebAssembly.Module(readFileSync(new URL(import.meta.resolve('@machineyearningengineer/latch-kernel/kernel.wasm'))));
init(module);

test('module imports only binding glue', () => {
  for (const entry of WebAssembly.Module.imports(module)) {
    assert.equal(entry.module, './latch_wasm_bg.js');
    assert.match(entry.name, /^(__wbg___wbindgen_throw_[0-9a-f]+|__wbindgen_init_externref_table|__wbindgen_generic_[0-9a-f]+)$/);
  }
});

test('shared native policy vectors', () => {
  const {policy, cases} = fixture('vectors');
  const latch = createLatch(policy);
  for (const [request, verdict, reason, estimatedMicros] of cases) {
    assert.deepEqual(latch.evaluate(request), {verdict, reason, estimatedMicros, budgetMicros: '50000'});
  }
  latch.close();
  latch.close();
  assert.throws(() => latch.evaluate(cases[0][0]), /closed/);
});

test('snapshot signature, pinned issuer, expiry at load and during use', t => {
  const {publicKey, ...snapshot} = fixture('snapshot-v1');
  t.mock.method(Date, 'now', () => 4102444799999);
  const latch = verifySnapshot(snapshot, publicKey);
  assert.equal(latch.evaluate({route:'github',tool:'inspect'}).verdict, 'allow');
  assert.throws(() => verifySnapshot({...snapshot, payload:snapshot.payload+' '}, publicKey), /signature/);
  assert.throws(() => verifySnapshot(snapshot, 'A'.repeat(43)));
  Date.now.mock.mockImplementation(() => 4102444800000);
  assert.throws(() => verifySnapshot(snapshot, publicKey), /expired/);
  assert.throws(() => latch.evaluate({route:'github',tool:'inspect'}), /expired/);
  latch.close();
});

test('invalid policies and requests never return a preview', () => {
  const rules = [{route:'github',tool:'*',verdict:'allow'}];
  for (const layer of [{rules, budget:null}, {rules, budegt:'2'}, {rules, budget:0.1},
    {rules, budget:'1 EUR'}, {rules, budget:'0.0000001'}, {rules, blockedTools:['github.read']}]) {
    assert.throws(() => createLatch({layers:[layer]}));
  }
  assert.throws(() => createLatch({layers:[]}));
  const latch = createLatch({layers:[{rules,budget:'9007199254.740993'}]});
  const req = {route:'github', tool:'inspect', estimatedCost:'9007199254.740993'};
  assert.equal(latch.evaluate(req).estimatedMicros, '9007199254740993');
  for (const bad of [{tool:'../inspect'}, {estimatedCost:0}, {estimatedCost:'-1'}, {route:'*'},
    {estimatedCost:'1 EUR'}, {tool:'a'.repeat(65537)}, {approval:true}]) {
    assert.throws(() => latch.evaluate({...req, ...bad}));
  }
  latch.close();
});

test('a worker can reuse a precompiled module without network access', async () => {
  const {policy, cases} = fixture('vectors');
  const worker = new Worker(new URL('./worker.js', import.meta.url), {workerData:{module,policy}});
  try {
    for (const [request, verdict] of cases) {
      const next = once(worker, 'message');
      worker.postMessage(request);
      const [result] = await next;
      assert.equal(result.verdict, verdict);
    }
  } finally {
    await worker.terminate();
  }
});
