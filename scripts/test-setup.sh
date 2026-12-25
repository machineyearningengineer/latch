#!/usr/bin/env bash
# Fresh-machine test of latch alone, or of latch and Browser Relay together when
# given a built Relay checkout with its archive in out/. Creates a Linux user with a systemd user
# session and nothing of latch's, then does only what a person has to:
#
#   1. paste one line (the one in docs/INSTALL.md, word for word)
#   2. pair a phone, which with Relay includes one tap on the link to its viewer
#   3. sign in once: to a mail service, or with Relay to a site in its browser
#   4. approve the first risky step: a mail, or a site the agent wants to open
#
# Every command gets an empty standard input, so a new question fails here, and
# every act of the person goes through `person`, which allows those four only.
# Then: setup again changes nothing, doctor finds nothing missing, and a lost
# phone is replaced with its recovery code. The release download, Tailscale,
# the mail service, the push service, the phone and its passkey are stand-ins.
# Relay's browser is a real Chromium, which the test may copy.
# Run it as root on a disposable Linux VM only: it creates and deletes a user.
#
#   sudo scripts/test-setup.sh target/debug/latch
#   sudo BROWSER_RELAY_FULL=/path/to/chrome scripts/test-setup.sh target/debug/latch relay
set -euo pipefail
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || { echo "Run this as root on a disposable Linux VM" >&2; exit 1; }
binary=$(realpath "${1:?Expected the latch binary}")
relay=${2:+$(realpath "$2")}
root=$(cd "$(dirname "$0")/.." && pwd -P)
node=$(command -v node) || { echo "node is needed" >&2; exit 1; }
user="latch-fresh"
fail() { echo "FAILED: $*" >&2; exit 1; }
id "$user" >/dev/null 2>&1 && { echo "User $user already exists" >&2; exit 1; }

work=$(mktemp -d /opt/latch-setup.XXXXXX)
world='' site=''
cleanup() {
  for pid in $world $site; do kill "$pid" 2>/dev/null || true; done
  loginctl disable-linger "$user" 2>/dev/null || true
  loginctl terminate-user "$user" 2>/dev/null || true
  userdel -r "$user" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# The release this machine downloads: this build, under the published names.
mkdir -p "$work/release" "$work/bin" "$work/state"
cp "$node" "$work/node"
cp "$root/scripts/install.sh" "$work/release/install.sh"
cp "$root/scripts/fresh/machine.mjs" "$root/crates/latch/src/hub/inbox/pair.mjs" "$work/"
case "$(uname -m)" in x86_64) target=x86_64-unknown-linux-gnu ;; *) target=aarch64-unknown-linux-gnu ;; esac
cp "$binary" "$work/release/latch"
tar -czf "$work/release/latch-$target.tar.gz" -C "$work/release" latch
(cd "$work/release" && sha256sum "latch-$target.tar.gz" > SHA256SUMS.txt)
version=$("$work/release/latch" --version)
test_env=()
if [ -n "$relay" ]; then
  chrome=$(realpath "${BROWSER_RELAY_FULL:?Set BROWSER_RELAY_FULL}")
  mkdir "$work/relay"
  cp "$relay"/out/* "$relay/scripts/install.sh" "$work/relay/"
  cp "$relay/scripts/fresh-device.mjs" "$work/"
  cp -a "$(dirname "$chrome")" "$work/chrome"
  chrome=$work/chrome/$(basename "$chrome")
  # The right to make user namespaces is per path.
  "$relay/scripts/allow-chromium-userns.sh" "$chrome"
  relay_version=$("$node" -p 'require(process.argv[1]).version' "$relay/package.json")
  test_env=("BROWSER_RELAY_FULL=$chrome" BROWSER_RELAY_MOCK_KEYCHAIN=1)
fi
cat > "$work/bin/curl" <<SH
#!/bin/sh
for arg do
  case "\$arg" in
    */browser-relay/releases/latest) echo "https://github.com/machineyearningengineer/browser-relay/releases/tag/v${relay_version:-}"; exit ;;
    https://*/browser-relay/*) src="$work/relay/\${arg##*/}" ;;
    */releases/latest) echo "https://github.com/machineyearningengineer/latch/releases/tag/v${version#latch }"; exit ;;
    https://*) src="$work/release/\${arg##*/}" ;;
  esac
  [ "\$last" != -o ] || dest=\$arg
  last=\$arg
done
if [ -n "\${dest:-}" ]; then cp "\$src" "\$dest"; else cat "\$src"; fi
SH
sed -i '2i last=' "$work/bin/curl"
cat > "$work/bin/tailscale" <<SH
#!/bin/sh
exec "$work/node" "$work/machine.mjs" tailscale "$work/state/routes" "\$@"
SH
# The person's own browser, signed in to the mail service. It opens a page only
# while the person signs in.
cat > "$work/bin/xdg-open" <<SH
#!/bin/sh
[ -e "$work/state/signing-in" ] || exit 1
exec /usr/bin/curl -fsSL -o /dev/null "\$1"
SH
chmod +x "$work/bin/"*
chmod -R a+rX "$work"

useradd -m -s /bin/sh "$user"
uid=$(id -u "$user")
home=$(getent passwd "$user" | cut -d: -f6)
chown "$user" "$work/state"
loginctl enable-linger "$user"
for _ in $(seq 100); do [ -S "/run/user/$uid/systemd/private" ] && break; sleep 0.2; done
[ -S "/run/user/$uid/systemd/private" ] || fail "no systemd user manager for $user"
bus=()
[ ! -S "/run/user/$uid/bus" ] || bus=("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus")
command -v script >/dev/null || fail "script is needed"
as() {
  sudo -u "$user" env -i HOME="$home" PATH="$work/bin:/usr/bin:/bin" \
    XDG_RUNTIME_DIR="/run/user/$uid" "${bus[@]}" "${test_env[@]}" "$@" < /dev/null
}
# At a terminal, where a person types. It has nobody at it, so a question gets no answer.
at_terminal() { as script -qec "$1" /dev/null | tr -d '\r'; }
around() { as "$work/node" "$work/machine.mjs" "$@"; }
latch=$home/.local/bin/latch

decisions=
person() {
  decisions="$decisions$1;"
  echo "== the person: $1"
}

# GitHub's runners give every user's services the runner's own directories.
as systemctl --user set-environment XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" \
  XDG_DATA_HOME="$home/.local/share" XDG_STATE_HOME="$home/.local/state" XDG_RUNTIME_DIR="/run/user/$uid"

# What was on the machine before: Cursor, and a mail service the person uses.
as mkdir -p "$home/.cursor"
sudo -u "$user" env -i "$work/node" "$work/machine.mjs" world "$work/state" < /dev/null &
world=$!
for _ in $(seq 50); do [ -s "$work/state/port" ] && break; sleep 0.1; done
mail=$(cat "$work/state/port")
if [ -z "$relay" ]; then
  as mkdir -m 700 "$home/.latch"
  printf '[routes.mail]\nkind = "oauth2"\nurl = "http://127.0.0.1:%s/mcp"\n' "$mail" | sudo -u "$user" tee "$home/.latch/config.toml" >/dev/null
fi

said_line='main/scripts/install.sh | sh && PATH=[^ ]* latch up --setup$'
[ -z "$relay" ] || said_line='browser-relay/.*latch up --setup$'
line=$(grep -m1 "$said_line" "$root/docs/INSTALL.md") || fail "docs/INSTALL.md has no line to paste"
echo "$line"
person "paste one line"
said=$(at_terminal "$line") || { echo "$said"; fail "the line did not work"; }
echo "$said"
grep -q '^inbox: *https://fresh.tail.ts.net:4732$' <<<"$said" || fail "setup published no inbox"
[ -z "$relay" ] || grep -q 'for 30 days: cursor$' <<<"$said" || fail "setup did not say who gets the browser"
grep -q "\"$latch\"" "$home/.cursor/mcp.json" || fail "Cursor has no latch server"
code=$(sed -n 's/^Code: \([0-9 -]*\).*/\1/p' <<<"$said")
[ -n "$code" ] || fail "setup showed no pairing code"

# Only a test may send pushes to this machine.
port=$(as "$work/node" -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).port' "$home/.latch/inbox.json")
as sed -i 's/^{/{"push_loopback": true,/' "$home/.latch/inbox.json"
as "$latch" up --reload
phone=$work/state/phone.json
printf '{"port":%s,"origin":"https://fresh.tail.ts.net:4732","push":"http://127.0.0.1:%s/push/1","pushes":"%s"}' \
  "$port" "$mail" "$work/state/pushes" | sudo -u "$user" tee "$phone" >/dev/null
person "pair a phone"
around phone "$phone" pair "$code"

if [ -n "$relay" ]; then
  viewer=$home/.browser-relay/default/view.json
  viewer_port=$(as "$work/node" -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).port' "$viewer")
  device() {
    as env PKG="$home/.local/share/browser-relay/current" ORIGIN=https://fresh.tail.ts.net \
      PORT="$viewer_port" "$work/node" "$work/fresh-device.mjs" "$@"
  }
  # Relay's service starts its viewer a moment after setup returns, sooner than a
  # person could tap the link, but not always sooner than this test does.
  for _ in $(seq 150); do (: < "/dev/tcp/127.0.0.1/$viewer_port") 2>/dev/null && break; sleep 0.2; done
  (: < "/dev/tcp/127.0.0.1/$viewer_port") 2>/dev/null || fail "the viewer is not listening 30 seconds after setup"
  # The phone's one tap on the link the inbox gave it.
  around phone "$phone" viewer "$work/state/invite"
  device pair "$work/state/invite" "$work/state/viewer-key" >/dev/null
  sudo -u "$user" env -i PKG=- ORIGIN=- PORT=- "$work/node" "$work/fresh-device.mjs" \
    site 47999 "$work/state/site.log" < /dev/null &
  site=$!

  person "sign in once"
  device signin "$work/state/viewer-key" http://127.0.0.1:47999/ fresh
  grep -q '^signed in fresh$' "$work/state/site.log" || fail "the site never saw the sign-in"
  visits=$(wc -l < "$work/state/site.log")

  around browse "$home/.cursor/mcp.json" http://127.0.0.1:47999/ "Signed in as fresh" &
  agent=$!
  around phone "$phone" notified 1
  [ "$(wc -l < "$work/state/site.log")" = "$visits" ] || fail "the agent opened the site before anyone approved it"
  person "approve the first risky step"
  around phone "$phone" approve 127.0.0.1:47999
  wait "$agent" || fail "the agent did not finish"
else
  person "sign in once"
  as touch "$work/state/signing-in"
  as "$latch" login mail
  as rm "$work/state/signing-in"

  around agent "$home/.cursor/mcp.json" first@example.com &
  agent=$!
  around phone "$phone" notified 1
  [ ! -e "$work/state/sent" ] || fail "the mail went out before anyone approved it"
  person "approve the first risky step"
  around phone "$phone" approve first@example.com
  wait "$agent" || fail "the agent did not finish"
  [ "$(cat "$work/state/sent")" = first@example.com ] || fail "the mail was not sent exactly once"
fi
around phone "$phone" waiting 0

[ "$decisions" = "paste one line;pair a phone;sign in once;approve the first risky step;" ] \
  || fail "a person had to do more, or less: $decisions"

# Setup again changes nothing, and nothing is missing.
kept=("$home/.cursor" "$home/.config/systemd" "$home/.latch/inbox.json" "$home/.latch/config.toml" "$work/state/routes")
[ -z "$relay" ] || kept+=("$home/.browser-relay/default/view.json" "$home/.browser-relay/default/devices.json")
files() { as find "${kept[@]}" -type f -exec sha256sum {} +; }
pid() { as systemctl --user show -p MainPID --value latch.service browser-relay-default.service; }
before=$(files; pid)
[ ! -e "$home/.latch/master.key.cred" ] || [ ! -e "$home/.latch/master.key" ] || fail "latch made two master keys"
echo "master key: $(basename "$home"/.latch/master.key*)"
again=$(at_terminal "PATH=$home/.local/bin:\$PATH latch up --setup") || { echo "$again"; fail "setup did not work twice"; }
! grep -q 'about to:' <<<"$again" || { echo "$again"; fail "setup turned something on the second time"; }
grep -q '^phones: *1 paired$' <<<"$again" || { echo "$again"; fail "setup did not see the phone"; }
[ "$(files; pid)" = "$before" ] || fail "setup changed something the second time"
report=$(as env PATH="$home/.local/bin:$work/bin:/usr/bin:/bin" latch doctor) || { echo "$report"; fail "doctor found something missing"; }
if [ -n "$relay" ]; then
  servers=$(as "$work/node" -p 'Object.keys(JSON.parse(require("fs").readFileSync(process.argv[1])).mcpServers).join()' "$home/.cursor/mcp.json")
  [ "$servers" = latch ] || fail "Cursor has more than the one server: $servers"
  echo "latch and Browser Relay: set up with four decisions"
  exit
fi

# The phone is lost. A new one takes its place with the recovery code, and the
# old one is shut out.
as cp -p "$phone" "$work/state/lost.json"
around phone "$phone" recover
around phone "$work/state/lost.json" gone
around agent "$home/.cursor/mcp.json" second@example.com &
agent=$!
around phone "$phone" approve second@example.com
wait "$agent" || fail "the agent did not finish after the recovery"
[ "$(wc -l < "$work/state/sent")" = 2 ] || fail "a mail was not sent exactly once"
echo "latch alone: set up with four decisions"
