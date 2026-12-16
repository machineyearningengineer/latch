#!/bin/sh
# Exercise the real Nanocode v1.0.0 config parser and stdio client without inference.
set -eu
cd "$(dirname "$0")/../.."
root=$(pwd)
cargo build --locked --target-dir target -p latch-cli
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 --branch v1.0.0 https://github.com/nanocodexyz/nanocode "$tmp/nano"
test "$(git -C "$tmp/nano" rev-parse HEAD)" = 861875010af41e2a7c92ffddaa5c763fac154547
examples="$tmp/nano/crates/integrations/mcp-tools/examples"
mkdir -p "$examples" "$tmp/state"
cp scripts/nanocode/latch_smoke.rs "$examples/"
cat > "$tmp/state/config.toml" <<CONFIG
[routes.alpha]
kind="stdio"
command="python3"
args=["$root/crates/latch/tests/fixtures/mcp.py","alpha","$tmp/trace"]
lifecycle="keep-alive"
CONFIG
export PATH="$root/target/debug:$PATH"
export LATCH_HOME="$tmp/state" LATCH_MASTER_KEY_FILE="$tmp/state/test.key"
cd "$tmp/nano"
latch mcp nanocode --servers alpha > "$LATCH_HOME/mcp.json"
cargo run --locked -p nanocode-mcp-tools --example latch_smoke
