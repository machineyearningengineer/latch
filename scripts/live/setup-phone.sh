#!/usr/bin/env bash
# Live check of `latch up --setup` with a real phone and your real tailnet. It
# uses its own latch home (~/.latch-setup-live, or SETUP_LIVE_HOME), so your
# everyday latch, its service and your agents' settings stay as they are. It
# publishes https://<this machine>:4732 with Tailscale Serve until `cleanup`.
# If your everyday latch already has an inbox there, setup says so and stops.
#
#   1. setup      start latch, publish the inbox, show a pairing code
#   2. request    add a sample waiting request ("Place a test order")
#   3. status     what `latch doctor` finds, and the paired devices
#   4. cleanup    take the route back, stop latch, delete the live home
#
# setup ends with 1 and says the service is not installed: that is this check's
# own home, not a fault. What to check, with Tailscale on in the phone:
#   a. Open the address. On an iPhone add it to the Home Screen and open it from
#      there. Enter the code.
#   b. Tap Create passkey. Write down the recovery code it shows and tap I saved
#      it. Then tap Turn on notifications.
#   c. Lock the phone and run `request`. A notification says "Something is
#      waiting for you." Tap it and approve with the passkey.
#   d. Lost phone: delete the Home Screen app (or the site's data), open the
#      address again, tap Lost your paired device? and enter the code. `status`
#      shows one device, and `request` can be approved with a new passkey.
#   e. After `cleanup`, `tailscale serve status` no longer lists port 4732.
# Builds latch from this checkout; needs cargo and python3.
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
# shellcheck source=scripts/live/common.sh
. "$(dirname "$0")/common.sh"

command -v python3 >/dev/null || die "python3 is needed"
LIVE="${SETUP_LIVE_HOME:-$HOME/.latch-setup-live}"
for everyday in "$HOME/.latch" "${LATCH_HOME:-$HOME/.latch}"; do
  # Fail closed: only a clean "no" from the check lets the live home through.
  rc=0
  overlaps "$LIVE" "$everyday" || rc=$?
  [ "$rc" -eq 1 ] || die "$LIVE overlaps your everyday latch home $everyday; use another SETUP_LIVE_HOME"
done
# Written by `setup` when it makes the live home. Nothing else is ever deleted.
MARKER="$LIVE/.setup-live-check"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
LATCH="$repo/target/debug/latch"
export LATCH_HOME="$LIVE" LATCH_MASTER_KEY_FILE="$LIVE/master.key" LATCH_HTTP_PORT=0

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; exit 2; }
build() { (cd "$repo" && nice cargo build -q -p latch-cli --bin latch --example inbox_sample_request); }
made() { [ -f "$MARKER" ] || die "run setup first"; }

[ $# -eq 1 ] || usage
case "$1" in
  setup)
    if [ -e "$LIVE" ] && [ ! -f "$MARKER" ]; then
      [ -d "$LIVE" ] && [ -z "$(ls -A "$LIVE")" ] || die "$LIVE exists and was not made by this script; use another SETUP_LIVE_HOME"
    fi
    build
    mkdir -p "$LIVE"
    chmod 700 "$LIVE"
    touch "$MARKER"
    "$LATCH" up --setup
    ;;
  request)
    made
    build
    echo "waiting: $("$repo/target/debug/examples/inbox_sample_request" "$LIVE/state.db")"
    ;;
  status)
    made
    "$LATCH" doctor || true
    "$LATCH" inbox devices
    ;;
  cleanup)
    [ -e "$LIVE" ] || { echo "nothing to remove at $LIVE"; exit 0; }
    [ -f "$MARKER" ] || die "$LIVE was not made by this script; not removing it"
    [ ! -x "$LATCH" ] || { "$LATCH" inbox off; "$LATCH" up --stop || true; }
    rm -rf -- "$LIVE"
    echo "removed $LIVE"
    ;;
  *) usage ;;
esac
