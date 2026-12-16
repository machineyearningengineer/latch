# @machineyearningengineer/latch-kernel

Preview an MCP tool call in a browser, Node.js or a worker with the same Rust policy evaluator as Latch. The package has no runtime npm dependencies. The host supplies the Wasm module. No credentials, tool sessions or sandbox are needed.

**A preview grants no authority.** A caller controls the request, clock, tool hints and satisfied needs. The trusted Latch host still checks the lease and policy, obtains approvals and reserves spend before dispatch. A preview compares one estimate with the lowest configured cap. It has no access to balances or other requests.

## Build and try it

Open the [policy playground](https://machineyearningengineer.github.io/latch/) or install the SDK preview from npm.

```sh
npm install @machineyearningengineer/latch-kernel@preview
```

You can also [download the preview tarball](https://machineyearningengineer.github.io/latch/machineyearningengineer-latch-kernel-0.2.1-preview.1.tgz) and install it locally.

From a Latch checkout with stable Rust, rustup and Node.js 22 or later, run

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
scripts/wasm/build.sh
cargo test --locked -p latch-wasm
cd npm/kernel
npm test
npm pack
```

Open `site/playground.html` from the repository root in a modern browser. Everything runs within the file, including edits to the example policy. The HTML and Wasm bindings are generated files. For static hosting, copy the HTML as a single file.

To use your own build, install the generated tarball in a consuming project with `npm install /path/to/machineyearningengineer-latch-kernel-0.2.0-preview.1.tgz`.

## Evaluate a request

```js
import { readFile } from 'node:fs/promises';
import { init, createLatch } from '@machineyearningengineer/latch-kernel';

init(await readFile(new URL(import.meta.resolve('@machineyearningengineer/latch-kernel/kernel.wasm'))));

const latch = createLatch({
  layers: [{
    budget: '0.05',
    rules: [{route: 'github', tool: 'delete_repository', verdict: 'gate'}],
  }],
});
try {
  console.log(latch.evaluate({
    route: 'github', tool: 'delete_repository', estimatedCost: '0.02',
  }));
  // { verdict: 'gate', reason: 'ruleMatch', budgetMicros: '50000', estimatedMicros: '20000' }
} finally {
  latch.close();
}
```

Call `init` once per JS module instance. In a worker, pass the precompiled `WebAssembly.Module` from the deployment. In a browser, supply trusted bytes from your build. The module imports only wasm-bindgen glue for strings, error handling and JS references. Reuse the compiled policy and call `close()` when done.

A policy contains 1 to 16 layers. Every layer has a `rules` array. An exact route or tool name matches itself and `*` matches any name. A rule can also use `requireReadOnly`, `requireDestructive` and `rejectDestructive`. Requests can supply `readOnlyHint` and `destructiveHint`. Unmatched calls default to deny. The strictest verdict across all matching rules and layers wins, in order of increasing restriction from `allow` through `gate` and `deny` to `hide`. A layer can hide tools with `blockedTools: ['github__export_keys']` or require named facts in `needs` that the caller supplies as `satisfiedNeeds`.

Use decimal USD strings with up to six fractional digits. Missing estimates under a cap and estimates over the cap deny otherwise allowed or gated calls. Result amounts are exact integer micro-units encoded as strings, or `null` when absent. Invalid input, unknown fields and inputs over 64 KiB throw. Treat errors as a failed check.

## Verify a signed snapshot

```js
import { verifySnapshot } from '@machineyearningengineer/latch-kernel';

const latch = verifySnapshot({payload, signature}, pinnedPublicKey);
try {
  console.log(latch.evaluate(request));
} finally {
  latch.close();
}
```

Pin the issuer's public key independently of the snapshot. The v1 payload is an exact UTF-8 JSON string containing `expiresAtMs` (Unix milliseconds) and `policy` (the same object passed to `createLatch`). An offline issuer signs the bytes of `latch.policy.v1`, a single zero byte and the original UTF-8 payload, in that order, using Ed25519. The 32-byte public key and 64-byte signature use unpadded base64url. Preserve whitespace and field order. The SDK verifies the signature before parsing and checks expiration on load and each evaluation. Snapshots contain public rules and have no revocation channel. Use short lifetimes and keep the signing key outside the SDK.
