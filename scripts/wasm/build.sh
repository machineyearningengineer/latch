#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
if [ "$(wasm-bindgen --version)" != "wasm-bindgen 0.2.130" ]; then
  echo "Install wasm-bindgen-cli 0.2.130 with cargo install --locked wasm-bindgen-cli --version 0.2.130" >&2
  exit 1
fi
RUSTC="$(rustup which rustc)"
export RUSTC
target=wasm32-unknown-unknown
CARGO_PROFILE_RELEASE_STRIP=false cargo build --release --locked --target-dir target --target "$target" -p latch-wasm
wasm-bindgen "target/$target/release/latch_wasm.wasm" --out-dir npm/kernel/dist --target web
cp LICENSE-APACHE npm/kernel/dist/LICENSE
node scripts/wasm/playground.mjs
