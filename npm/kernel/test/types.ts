import { init, createLatch, verifySnapshot, type Verdict } from '@machineyearningengineer/latch-kernel';
init(new Uint8Array());
const policy = createLatch({ layers: [{rules: [{route:'github',tool:'read',verdict:'allow'}]}] });
const verdict: Verdict = policy.evaluate({route:'github',tool:'read', estimatedCost:'0.01'}).verdict;
// @ts-expect-error Cost must be an exact decimal string.
policy.evaluate({route:'github',tool:'read',estimatedCost:0.01});
policy.close();
verifySnapshot({payload:'', signature:''}, '').close();
