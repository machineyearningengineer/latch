#!/bin/sh
set -eu

REPO="machineyearningengineer/latch"
INSTALL_DIR="${LATCH_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${LATCH_VERSION:-latest}"

OS=$(uname -s)
ARCH=$(uname -m)

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64)        TARGET="x86_64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64)        TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (install with cargo install --git https://github.com/$REPO latch-cli)" >&2
    exit 1
    ;;
esac

fail() { echo "$*" >&2; exit 1; }
fetch() { curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 120 --retry 2 "$@"; }
digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    sum=$(sha256sum < "$1") || return 1
  elif command -v shasum >/dev/null 2>&1; then
    sum=$(shasum -a 256 < "$1") || return 1
  else
    fail "Neither sha256sum nor shasum found"
  fi
  printf '%s\n' "${sum%% *}"
}

case "${1:-}" in
  ""|--update|--check) MODE=${1:-install} ;;
  *) fail "Usage: install.sh [--check | --update]" ;;
esac
BIN="$INSTALL_DIR/latch"
RECEIPT="$INSTALL_DIR/.latch-release"
[ ! -L "$BIN" ] || fail "Use the package manager that owns $BIN"
if [ "$MODE" = --update ]; then
  # A scheduled job may only manage our own, unpinned, unchanged install.
  [ "$VERSION" = latest ] || exit 0
  [ -f "$BIN" ] && [ -f "$RECEIPT" ] || fail "Run the native installer manually first"
  read -r channel hash < "$RECEIPT"
  [ "$channel" = latest ] || exit 0
  [ "$(digest "$BIN")" = "$hash" ] || fail "Installed binary changed outside this installer"
fi

if [ "$VERSION" = latest ]; then
  latest=$(fetch -I -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")
  case "$latest" in
    "https://github.com/$REPO/releases/tag/v"*) release=${latest##*/v} ;;
    *) fail "Could not resolve the latest Latch release" ;;
  esac
else
  release=${VERSION#v}
fi
valid() { printf '%s\n' "$1" | awk 'NR != 1 || !/^[0-9]+\.[0-9]+\.[0-9]+$/ {exit 1}'; }
valid "$release" || fail "Expected a stable MAJOR.MINOR.PATCH release"
current=none
if [ -f "$BIN" ]; then
  info=$("$BIN" --version)
  current=${info#latch }
  valid "$current" && [ "$info" = "latch $current" ] || fail "Unrecognized installed binary"
  if ! awk -v a="$release" -v b="$current" 'BEGIN {
    split(a,x,"[.]"); split(b,y,"[.]")
    for (i=1; i<=3; i++) if (x[i]+0 != y[i]+0) exit (x[i]+0 < y[i]+0)
  }'; then
    [ "$MODE" != --update ] || exit 0
    fail "Refusing to downgrade Latch from $current to $release"
  fi
  if [ "$MODE" = --update ] && [ "$release" = "$current" ]; then exit 0; fi
fi
if [ "$MODE" = --check ]; then
  printf 'Installed %s, available %s\n' "$current" "$release"
  exit 0
fi

BASE_URL="https://github.com/$REPO/releases/download/v$release"
ARCHIVE="latch-${TARGET}.tar.gz"
mkdir -p "$INSTALL_DIR"
# Stage on the destination filesystem so rename is atomic even with a live daemon.
TMP_DIR=$(mktemp -d "$INSTALL_DIR/.latch-stage.XXXXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT
fetch "$BASE_URL/$ARCHIVE" -o "$TMP_DIR/$ARCHIVE"
fetch "$BASE_URL/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"
EXPECTED=$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*"f { print $1 }' "$TMP_DIR/SHA256SUMS.txt")
[ "$(digest "$TMP_DIR/$ARCHIVE")" = "$EXPECTED" ] || fail "Checksum mismatch for $ARCHIVE"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" latch
stage="$TMP_DIR/latch"
[ -f "$stage" ] && [ ! -L "$stage" ] || fail "Expected a regular Latch executable"
chmod 755 "$stage"
[ "$("$stage" --version)" = "latch $release" ] || fail "Release version mismatch"
if [ "$MODE" = --update ]; then
  before=$("$BIN" --version --json)
  after=$("$stage" --version --json)
  python3 - "$before" "$after" "$current" "$release" <<'PY'
import json, sys
try:
    old, new = map(json.loads, sys.argv[1:3])
except ValueError:
    raise SystemExit("Missing update metadata. Upgrade manually first.")
for build, version in zip((old, new), sys.argv[3:]):
    if not isinstance(build, dict) or build.get("version") != version or any(
        type(build.get(k)) is not int or build[k] < 1 for k in ("schema", "ipc")
    ):
        raise SystemExit("Invalid release metadata")
if old["ipc"] != new["ipc"] or old["schema"] > new["schema"]:
    raise SystemExit("Incompatible release. Review the migration instructions.")
PY
fi
hash_new=$(digest "$stage")
printf '%s %s\n' "$VERSION" "$hash_new" > "$TMP_DIR/receipt"
# Serialize promotion and recheck after the download. Never clobber a newer
# installation or a pin created while a scheduled update was in flight.
lock="$INSTALL_DIR/.latch-promoting"
mkdir "$lock" || fail "Another installation is in progress"
trap 'rmdir "$lock"; rm -rf "$TMP_DIR"' EXIT
[ ! -L "$BIN" ] || fail "Installation changed"
if [ "$current" = none ]; then
  [ ! -e "$BIN" ] || fail "Installation changed"
else
  [ "$("$BIN" --version)" = "latch $current" ] || fail "Installation changed"
fi
if [ "$MODE" = --update ]; then
  [ "$(cat "$RECEIPT")" = "latest $hash" ] && [ "$(digest "$BIN")" = "$hash" ] || fail "Installation changed"
fi
mv -f "$stage" "$BIN"
mv -f "$TMP_DIR/receipt" "$RECEIPT"
echo "Installed latch $release to $BIN"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add $INSTALL_DIR to your PATH, then run: latch doctor" ;;
esac
