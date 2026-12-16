#!/bin/sh
# Requires rustup target add wasm32-unknown-unknown and Node.js.
set -eu
cd "$(dirname "$0")/../.."
RUSTC="$(rustup which rustc)"
export RUSTC
target=wasm32-unknown-unknown
out="target/$target/release"
cargo build --locked --release --target-dir target --target "$target" -p latch-kernel --example wasm_policy
node - "$out/examples/wasm_policy.wasm" <<'JS'
const bytes = require('node:fs').readFileSync(process.argv[2]);
const mod = new WebAssembly.Module(bytes);
if (WebAssembly.Module.imports(mod).length) throw Error('unexpected host imports');
const instance = new WebAssembly.Instance(mod);
if (instance.exports.main(0, 0) !== 0) throw Error('policy smoke test failed');
console.log("policy checks passed, zero imports, " + bytes.length + " bytes");
JS
