import { parentPort, workerData } from 'node:worker_threads';
import { createLatch, init } from '@machineyearningengineer/latch-kernel';

globalThis.fetch = () => { throw new Error('Network unavailable'); };
init(workerData.module);
const latch = createLatch(workerData.policy);
parentPort.on('message', request => parentPort.postMessage(latch.evaluate(request)));
parentPort.on('close', () => latch.close());
