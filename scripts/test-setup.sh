#!/usr/bin/env bash
# Fresh-machine test of latch alone. Creates a Linux user with a systemd user
# session and nothing of latch's, then does only what a person has to:
#
#   1. paste one line (the one in docs/INSTALL.md, word for word)
#   2. pair a phone
#   3. sign in once
#   4. approve the first risky step
#
# Every command gets an empty standard input, so a new question fails here, and
# every act of the person goes through `person`, which allows those four only.
# Then: setup again changes nothing, doctor finds nothing missing, and a lost
# phone is replaced with its recovery code. The release download, Tailscale,
# the mail service, the push service, the phone and its passkey are stand-ins.
# Run it as root on a disposable Linux VM only: it creates and deletes a user.
#
#   sudo scripts/test-setup.sh target/debug/latch
set -euo pipefail
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || { echo "Run this as root on a disposable Linux VM" >&2; exit 1; }
binary=$(realpath "${1:?Expected the latch binary}")
root=$(cd "$(dirname "$0")/.." && pwd -P)
node=$(command -v node) || { echo "node is needed" >&2; exit 1; }
user="latch-fresh"
fail() { echo "FAILED: $*" >&2; exit 1; }
id "$user" >/dev/null 2>&1 && { echo "User $user already exists" >&2; exit 1; }

work=$(mktemp -d /opt/latch-setup.XXXXXX)
world=
cleanup() {
  [ -z "$world" ] || kill "$world" 2>/dev/null || true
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
cat > "$work/bin/curl" <<SH
#!/bin/sh
for arg do
  case "\$arg" in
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
case "\$1 \$2" in
  "status --json") echo '{"BackendState":"Running","Self":{"DNSName":"fresh.tail.ts.net."}}' ;;
  "serve status") cat "$work/state/routes" 2>/dev/null || true ;;
  "serve --bg")
    port=\${3#--https=}
    printf '{"TCP":{"%s":{"HTTPS":true}},"Web":{"fresh.tail.ts.net:%s":{"Handlers":{"/":{"Proxy":"%s"}}}}}' "\$port" "\$port" "\$4" > "$work/state/routes" ;;
  *) exit 1 ;;
esac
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
as() {
  sudo -u "$user" env -i HOME="$home" PATH="$work/bin:/usr/bin:/bin" \
    XDG_RUNTIME_DIR="/run/user/$uid" "${bus[@]}" "$@" < /dev/null
}
around() { as "$work/node" "$work/machine.mjs" "$@"; }
latch=$home/.local/bin/latch

decisions=
person() {
  decisions="$decisions$1;"
  echo "== the person: $1"
}

# What was on the machine before: Cursor, and a mail service the person uses.
as mkdir -p "$home/.cursor"
sudo -u "$user" env -i "$work/node" "$work/machine.mjs" world "$work/state" < /dev/null &
world=$!
for _ in $(seq 50); do [ -s "$work/state/port" ] && break; sleep 0.1; done
mail=$(cat "$work/state/port")
as mkdir -m 700 "$home/.latch"
printf '[routes.mail]\nkind = "oauth2"\nurl = "http://127.0.0.1:%s/mcp"\n' "$mail" | sudo -u "$user" tee "$home/.latch/config.toml" >/dev/null

line=$(grep -m1 'latch up --setup$' "$root/docs/INSTALL.md") || fail "docs/INSTALL.md has no line to paste"
echo "$line"
person "paste one line"
said=$(as sh -c "$line") || { echo "$said"; fail "the line did not work"; }
echo "$said"
grep -q '^inbox: *https://fresh.tail.ts.net:4732$' <<<"$said" || fail "setup published no inbox"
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
around phone "$phone" waiting 0

[ "$decisions" = "paste one line;pair a phone;sign in once;approve the first risky step;" ] \
  || fail "a person had to do more, or less: $decisions"

# Setup again changes nothing, and nothing is missing.
files() { as find "$home/.cursor" "$home/.config/systemd" "$home/.latch/inbox.json" "$home/.latch/config.toml" "$work/state/routes" -type f -exec sha256sum {} +; }
pid() { as systemctl --user show -p MainPID --value latch.service; }
before=$(files; pid)
[ ! -e "$home/.latch/master.key.cred" ] || [ ! -e "$home/.latch/master.key" ] || fail "latch made two master keys"
echo "master key: $(basename "$home"/.latch/master.key*)"
again=$(as "$latch" up --setup) || { echo "$again"; fail "setup did not work twice"; }
grep -q '^phones: *1 paired$' <<<"$again" || { echo "$again"; fail "setup did not see the phone"; }
[ "$(files; pid)" = "$before" ] || fail "setup changed something the second time"
report=$(as "$latch" doctor) || { echo "$report"; fail "doctor found something missing"; }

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
