#!/usr/bin/env bash
# Live check for the approval inbox (lane N) with a real phone. Run by hand;
# CI never runs this. It runs its own Hub in $INBOX_LIVE_HOME (default
# ~/.latch-inbox-live), apart from your everyday latch home.
#
# The phone must reach the Hub over HTTPS with a certificate it trusts. On a
# tailnet, for example:
#   tailscale cert --cert-file cert.pem --key-file key.pem <mac>.<tailnet>.ts.net
#
#   1. serve   <https-url-with-port> <cert.pem> <key.pem>   run the Hub (Ctrl-C stops it)
#   2. pair    [label]      print the inbox address and a pairing code
#   3. request              add a sample waiting request ("Place a test order")
#   4. status               waiting requests and paired devices
#   5. cleanup              stop nothing, delete the live home
#
# `serve` listens on every interface at that port (INBOX_LIVE_BIND, default
# 0.0.0.0), so run it on a network you trust. Run `serve` in one terminal and the rest in another. What to check on an
# iPhone:
#   a. After `pair`, open the address in Safari, tap Share, then Add to Home
#      Screen, and open the new icon. Enter the code; the page says Paired.
#   b. Tap Create passkey (first time only) and save it to iCloud Keychain.
#   c. Tap Turn on notifications and allow them when iOS asks.
#   d. Lock the phone and run `request`. Within a few seconds a notification
#      says "Something is waiting for you." and nothing else. Tap it: the
#      inbox opens on the request. Nothing is approved until you tap Place
#      with passkey and pass Face ID.
#   e. Run `status`: the request no longer waits. Run `request` again and
#      tap Deny instead; no passkey is asked for.
# Builds latch from this checkout; needs cargo and python3.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
# shellcheck source=scripts/live/common.sh
. "$(dirname "$0")/common.sh"

everyday_home="${LATCH_HOME:-$HOME/.latch}"
LIVE="${INBOX_LIVE_HOME:-$HOME/.latch-inbox-live}"
for everyday in "$HOME/.latch" "$everyday_home"; do
  ! overlaps "$LIVE" "$everyday" \
    || die "$LIVE overlaps your everyday latch home $everyday; use another INBOX_LIVE_HOME"
done
export LATCH_HUB_DIR="$LIVE"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
LATCH="$repo/target/debug/latch"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; exit 2; }
build() { (cd "$repo" && nice cargo build -q -p latch-cli --bin latch --example inbox_sample_request); }

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
  serve)
    [ $# -eq 3 ] || usage
    url="$1"
    port="$(python3 -c 'import sys, urllib.parse as u; p = u.urlsplit(sys.argv[1]); print(p.port or "") if p.scheme == "https" and not p.path.strip("/") else None' "$url")"
    [ -n "$port" ] || die "give the Hub's address as https://<host>:<port>, for example https://mac.tailnet.ts.net:8443"
    for file in "$2" "$3"; do
      [ -r "$file" ] || die "cannot read $file"
    done
    mkdir -p "$LIVE"
    chmod 700 "$LIVE"
    cat > "$LIVE/hub.toml" <<TOML
[hub]
bind = "${INBOX_LIVE_BIND:-0.0.0.0}:$port"
public_url = "${url%/}"
tls_cert = "$(real "$2")"
tls_key = "$(real "$3")"
TOML
    build
    exec "$LATCH" hub serve --state-dir "$LIVE" --config "$LIVE/hub.toml" --master-key-file "$LIVE/master.key"
    ;;
  pair)
    [ $# -le 1 ] || usage
    "$LATCH" hub inbox pair --label "${1:-live check phone}" --state-dir "$LIVE"
    ;;
  request)
    [ $# -eq 0 ] || usage
    build
    gate="$("$repo/target/debug/examples/inbox_sample_request" "$LIVE/state.db")"
    echo "waiting: $gate"
    ;;
  status)
    [ $# -eq 0 ] || usage
    "$LATCH" hub gate --state-dir "$LIVE"
    "$LATCH" hub inbox devices --state-dir "$LIVE"
    ;;
  cleanup)
    [ $# -eq 0 ] || usage
    [ ! -S "$LIVE/hub-ctl.sock" ] || ! "$LATCH" hub inbox devices --state-dir "$LIVE" >/dev/null 2>&1 \
      || die "the live Hub is still running; stop serve first"
    rm -rf -- "$LIVE"
    echo "removed $LIVE"
    ;;
  *) usage ;;
esac
