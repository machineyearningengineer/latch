import { initSync, compile, verify } from './dist/latch_wasm.js';

let ready = false;

/** Supply trusted bytes or a compiled module once per JS isolate. No implicit fetch. */
export function init(module) {
  if (ready) throw new Error('Latch is already initialized');
  initSync({ module });
  ready = true;
}

function json(value) {
  const text = JSON.stringify(value, (_, v) => {
    if (v === undefined || typeof v === 'function' || typeof v === 'symbol' ||
        (typeof v === 'number' && !Number.isFinite(v))) {
      throw new TypeError('Expected JSON values');
    }
    return v;
  });
  if (text.length > 65536) throw new RangeError('Input exceeds 64 KiB');
  return text;
}

function invoke(call) {
  if (!ready) throw new Error('Call init(module) first');
  try {
    return call();
  } catch (error) {
    throw error instanceof Error ? error : new Error(String(error));
  }
}

function wrap(engine) {
  return Object.freeze({
    evaluate(request) {
      if (!engine) throw new Error('Policy is closed');
      const result = invoke(() => engine.evaluate(json(request), BigInt(Date.now())));
      return JSON.parse(result);
    },
    close() {
      engine?.free();
      engine = undefined;
    },
  });
}

export function createLatch(policy) {
  return wrap(invoke(() => compile(json(policy))));
}

export function verifySnapshot({ payload, signature }, publicKey) {
  for (const value of [payload, signature, publicKey]) {
    if (typeof value !== 'string' || value.length > 65536) {
      throw new TypeError('Invalid snapshot input');
    }
  }
  return wrap(invoke(() => verify(payload, signature, publicKey, BigInt(Date.now()))));
}
