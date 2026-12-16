#!/usr/bin/env bash
# Verify every published package before a tag can start distributing artifacts.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - "${1:-}" "${2:-}" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"]
))
packages = {p["name"]: p for p in metadata["packages"]}
cli = packages["latch-cli"]
version = cli["version"]
tag = sys.argv[1]
if tag and tag != "v" + version:
    raise SystemExit(f"tag {tag} does not match latch-cli {version}")
for consumer, name in (("latch-cli", "latch-disclaim"), ("latch-cli", "latch-kernel"), ("latch-wasm", "latch-kernel")):
    dep = next(d for d in packages[consumer]["dependencies"] if d["name"] == name)
    if packages[name]["version"] != version or dep["req"] != "^" + version:
        raise SystemExit(f"{name} and its {consumer} dependency must match {version}")
if json.loads(Path("npm/latch/package.json").read_text())["version"] != version:
    raise SystemExit(f"npm wrapper must match {version}")
preview = version + "-preview.1"
if json.loads(Path("npm/kernel/package.json").read_text())["version"] != preview:
    raise SystemExit(f"npm SDK must match {preview}")
if f"latch-kernel-{preview}.tgz" not in Path("npm/kernel/README.md").read_text():
    raise SystemExit("update the preview download link")
if tag and f"## [{version}] - " not in Path("CHANGELOG.md").read_text():
    raise SystemExit(f"missing release notes for {version}")
if sys.argv[2]:
    binary = Path(sys.argv[2]).resolve()
    try:
        build = json.loads(subprocess.check_output([binary, "--version", "--json"], timeout=10))
    except (ValueError, subprocess.SubprocessError) as err:
        raise SystemExit("could not read release binary metadata") from err
    if not isinstance(build, dict) or build.get("version") != version or any(
        type(build.get(k)) is not int or build[k] < 1 for k in ("schema", "ipc")
    ):
        raise SystemExit("release binary has incompatible version metadata")
print(f"Verified release versions for latch {version}")
PY
