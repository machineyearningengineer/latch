#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <X.Y.Z>" >&2
  exit 1
fi

VERSION="${1#v}"
if ! grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$' <<< "$VERSION"; then
  echo "invalid semver: $VERSION" >&2
  exit 1
fi

python3 - "$VERSION" <<'PY'
import pathlib, re, sys

version = sys.argv[1]

def replace_once(path, pattern, repl):
    p = pathlib.Path(path)
    text = p.read_text()
    new_text, count = re.subn(pattern, repl, text, count=1, flags=re.M)
    if count != 1:
        raise SystemExit(f"expected 1 match in {path}, got {count}")
    p.write_text(new_text)

replace_once("Cargo.toml", r'^version = "[^"]+"$', f'version = "{version}"')
for consumer, crate in (("latch", "latch-disclaim"), ("latch", "latch-kernel"), ("latch-wasm", "latch-kernel")):
    replace_once(
        f"crates/{consumer}/Cargo.toml",
        rf'^{crate} = \{{ version = "[^"]+", path = "\.\./{crate}" \}}$',
        f'{crate} = {{ version = "{version}", path = "../{crate}" }}',
    )
for crate, crate_dir in (("latch-cli", "latch"), ("latch-kernel", "latch-kernel")):
    replace_once(
        "spec/connect/Cargo.toml",
        rf'^{crate} = \{{ version = "[^"]+", path = "\.\./\.\./crates/{crate_dir}" \}}$',
        f'{crate} = {{ version = "{version}", path = "../../crates/{crate_dir}" }}',
    )
replace_once(
    "spec/kani/Cargo.toml",
    r'^latch-kernel = \{ version = "[^"]+", path = "\.\./\.\./crates/latch-kernel" \}$',
    f'latch-kernel = {{ version = "{version}", path = "../../crates/latch-kernel" }}',
)
replace_once(
    "npm/latch/package.json",
    r'^  "version": "[^"]+",$',
    f'  "version": "{version}",',
)
preview = version + "-preview.1"
replace_once("npm/kernel/package.json", r'^  "version": "[^"]+",$', f'  "version": "{preview}",')
replace_once("npm/kernel/README.md", r'latch-kernel-[0-9][^/)]*\.tgz', f'latch-kernel-{preview}.tgz')
PY

cargo check --workspace --quiet

echo "Bumped workspace + npm wrapper to ${VERSION}."
echo "Next:"
echo "  1. Update CHANGELOG.md for [${VERSION}]"
echo "  2. git add -A && git commit -m \"chore(release): v${VERSION}\""
echo "  3. git tag -a \"v${VERSION}\" -m \"latch v${VERSION}\" && git push origin main --follow-tags"
