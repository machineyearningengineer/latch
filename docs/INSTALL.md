# Install & Upgrade

## Set up a machine

Paste one line. It installs latch and sets the machine up:

```sh
curl -fsSL https://raw.githubusercontent.com/machineyearningengineer/latch/main/scripts/install.sh | sh && PATH="$HOME/.local/bin:$PATH" latch up --setup
```

With latch already installed, `latch up --setup` is enough. It needs v0.3.0
or later. It does this, and says what it did:

- runs latch as a service that starts with your session
- gives Claude Code, Codex and Cursor one MCP server, `latch`, that holds every
  tool latch serves. A `latch` server you already have is kept as it is
- opens the approval inbox to your own devices with
  [Tailscale Serve](https://tailscale.com/kb/1312/serve), at
  `https://<machine>.<tailnet>.ts.net:4732`. It is never open to the internet,
  and a route you made yourself is left alone
- shows a code that pairs your phone

With [Browser Relay](https://github.com/machineyearningengineer/browser-relay)
installed, the same command also gives your agents a browser. Run it in a
terminal: before it turns anything on, it says what it is about to do, which
agents get access and how to undo it. Where nobody can read that, as in a script
or an agent's shell, it leaves the browser as it is, says so and does the rest.

Relay needs Chrome or Chromium on the machine. Once Relay has a release, one
line installs both; until then, install Relay from its checkout first.

```sh
curl -fsSL https://raw.githubusercontent.com/machineyearningengineer/latch/main/scripts/install.sh | sh && curl -fsSL https://github.com/machineyearningengineer/browser-relay/releases/latest/download/install.sh | sh && PATH="$HOME/.local/bin:$PATH" latch up --setup
```

- the browser comes through the `latch` server, so agents get no second entry
- the agents found here may use Relay's default browser for 30 days. Relay's
  action policy is on, so opening a new site or submitting a form waits for you
- the phone that pairs with setup's own code gets a **Connect the browser** link
  to the viewer, for steps only you can do, such as signing in. For another
  phone, run `browser-relay pair`
- a `browser` server an agent had of its own stops working, as latch decides now.
  Remove it from that agent

Open the address on the phone and enter the code. Then tap **Create passkey**,
keep the recovery code it shows somewhere other than the phone, and tap **Turn
on** for notifications.

From then on an agent's risky step reaches the phone, and you approve it with
the passkey. Until a passkey exists you approve with `latch gate`; after that,
only the passkey approves.

The phone also hears once when a saved login ends and only a new sign-in helps.
The inbox then shows the route, the machine and the command to run there.

Run it again whenever you like: it changes nothing that is in place. If
something is missing, such as Tailscale, it says what to do and finishes the
rest. `latch doctor` names the same things later. To use an HTTPS address of
your own instead of Tailscale, add `--inbox-url https://latch.example.com` and
forward that address to the loopback port it names.

| To | Run |
| --- | --- |
| Pair another device | `latch inbox pair` |
| See paired devices | `latch inbox devices` |
| Remove a lost device | `latch inbox unpair <ID>`, or **Unpair** on another paired device |
| Get a new recovery code | **New recovery code** in the inbox, with the passkey |
| Stop an agent using the browser | `latch browser revoke agent <name>` |
| Turn browser control off | `browser-relay latch off`, `browser-relay policy off`, `browser-relay down`, then remove the `browser` route from `~/.latch/config.toml` and run `latch up --restart` |
| Close the inbox | `latch inbox off` |

If the lost phone was your only device, open the inbox on a new one, tap
**Lost your paired device?** and enter the recovery code. It unpairs every other
device, ends standing browser grants and lets the new device make its own
passkey. The code works once, and a new one is shown. If the connection drops
before you see it, enter the same code again on that phone within a day.

The phone's pairing with Relay's viewer is separate. Find the lost phone with
`browser-relay devices`, remove it with `browser-relay revoke --device <ID>`, and
pair the new one with `browser-relay pair`.

A browser that syncs its logins to Browser Relay is a device of its own, with
its own key. If you lost one, also run `latch browser` to find it, then
`latch browser revoke device <ID>`.

On Linux:

- If Tailscale lets only root publish, run
  `sudo tailscale set --operator=$USER` once. Setup says so when it is needed.
- On a machine without a desktop, setup asks systemd to keep your services
  running after you log out.
- With systemd 256 or later and no TPM, a new home's master key is encrypted for
  your user on this machine, in `~/.latch/master.key.cred`. A copy of `~/.latch`
  then does not open on another machine or after a reinstall. To keep a key you
  can back up, write one before you first run latch:
  `(umask 077; mkdir -p ~/.latch; openssl rand -hex 32 > ~/.latch/master.key)`.

One machine has one kind of approval. If `latch gate --enroll` set up Touch ID
on this Mac, the phone cannot approve until `latch gate --unenroll`.

## Updating a running daemon

Use the same installation method and executable path for upgrades. Run
`latch --version --json` to see the installed version, supported SQLite schema
and IPC generation. Run `latch doctor` to compare them with the running daemon.

The daemon checks its executable every ten seconds. After an atomic replacement
it checks the file owner, permissions, version, schema and IPC generation. It
waits for active leases, pending approvals and parked evaluations to finish,
then for IPC requests and HTTP streams. If those leave no quiet moment, it holds
new requests back for up to five seconds so the running ones can finish, and
tries again later if one runs longer. A request that arrives during the switch
is sent to the new daemon. Idle HTTP connections can reconnect to it.

A running `latch mcp serve` follows its own executable the same way and switches
between requests. The agent stays connected, and its session and lease go on. It
keeps the routes and blocked tools it started with. Without a daemon it keeps its
build, because the MCP servers it started would stop. So does a session shown more
than 64 KiB of tool names and checksums, about 600 tools. One started by a release
that cannot switch needs a last reconnect.

Set `LATCH_AUTO_RESTART=0` in the environment of either process to opt out.
Neither downloads releases.

On the first upgrade from a legacy daemon, check `latch top` for active work,
then run `latch up --restart` when idle. A manual restart can interrupt clients.
If the service still points at an old executable, run `latch up --install-agent`
from the intended installation and check `latch doctor` again. Homebrew service
installation uses the stable `opt` path when it points at the current keg.

### SQLite recovery

Only the daemon holding the state directory lock upgrades an existing managed
database. A client that needs a new schema asks for a daemon upgrade, even
when the service is stopped. The Hub and standalone stores migrate on open.
Before migration Latch saves a private SQLite snapshot beside the database,
including committed WAL pages, for example `state.db.before-v2-<id>`. Keep
enough free space for a copy. Protect these files like the original database.

If the database is newer than the binary, install a build that supports the
recorded schema. Keep the database and its version markers intact. Restoring an
old snapshot can lose newer activity and invalidate rotated OAuth tokens.
Snapshots require the original master key. Remove outdated snapshots once
you have verified the upgrade and your regular backups.

## Homebrew (macOS and Linux)

```sh
brew install machineyearningengineer/tap/latch
```

Upgrade anytime:

```sh
brew upgrade latch
```

## Prebuilt binary (macOS and Linux)

Downloads the latest GitHub Release archive and verifies its SHA-256 checksum:

```sh
curl -fsSL https://raw.githubusercontent.com/machineyearningengineer/latch/main/scripts/install.sh | sh
```

Re-run the command to upgrade. Set `LATCH_INSTALL_DIR` for a custom path or
`LATCH_VERSION=v0.2.0` for an exact stable release. The installer refuses
downgrades. It verifies the archive and executable version before renaming
the staged file into place. Upgrading an existing installation uses Python 3
for crash-safe file locking. If an installer-managed executable can no longer
run, use `sh scripts/install.sh --repair` after checking the target release.
Repair cannot check the version of a broken executable.

If you put an older binary in place by hand after latch was stopped for a day
or more, start the newer daemon once first. Version 0.2.1 and earlier delete
every stored MCP task older than 24 hours, including one a crash cut off
before its unknown outcome reached the audit log.

### Going back to an older version

Releases from 0.2.1 to 0.6.0 use the same database form, so your saved logins,
API keys and routes stay as they are, also those stored by the newer version.
Don't put an old copy of `state.db` or `~/.latch` back: it can hold a login that
was renewed since, and such a login no longer works.

With the installer, turn off automatic updates if you use them, move the newer
program aside and install the version you want:

```sh
python3 scripts/auto-update.py disable   # only if you turned them on
mv ~/.local/bin/latch ~/.local/bin/latch.newer
curl -fsSL https://raw.githubusercontent.com/machineyearningengineer/latch/main/scripts/install.sh | LATCH_VERSION=v0.5.0 sh
latch up --restart
latch doctor
```

The restart can interrupt running calls, so check `latch top` first. Reconnect
agents that are still open. The install is now pinned to that version. To go
forward again, run the installer without `LATCH_VERSION`, then
`latch up --restart`, and turn automatic updates on again. With Cargo, use
`cargo install latch-cli --version 0.5.0 --force`; with npm, install
`@machineyearningengineer/latch@0.5.0`.

An older version ignores what it doesn't know, so check these first:

- **Before 0.6.0,** a machine that uses another one as home no longer gets its own
  servers next to home's, only those of home. Nobody is told on the phone that a
  login ended. Routes made with `latch add <service>` stay and work.
- **Before 0.5.0,** there is no `latch home`. If another machine holds your logins,
  run `latch home move here` first. Rules on tools also no longer hold for programs
  that send their own tool calls.
- **On a Hub, before 0.5.0,** first change `hub.toml` as
  [HUB.md](HUB.md#tool-rules) says.

### Automatic updates on macOS and Linux

Choose one channel per user. The scheduler uses launchd on macOS or the
systemd user manager on Linux. Run setup from a trusted checkout as the
installing user. Both channels require Python 3.8+ at `/usr/bin/python3`.

**Stable** is the default. It checks daily for a newer GitHub release, verifies
the archive SHA-256 and checks the version of the extracted executable.
Start with a native install in `~/.local/bin/latch`.

```sh
sh scripts/install.sh --check
sh scripts/install.sh
python3 scripts/auto-update.py enable --channel stable
```

**Edge** checks every 15 minutes. It downloads source for the newest commit on
`main` of `machineyearningengineer/latch` that passed the repository's push CI
workflow. It skips newer commits whose run is pending, failed or cancelled. If
no newer commit has passed, the current executable stays in place. The first
update of a newly enabled or adopted install waits for the latest commit to
pass, since the updater cannot tell how old that build is. The updater builds
locally with `cargo build --locked --release`, then rechecks that the commit is
still on `main` and its CI still passes.
Switch an existing native install with the following command.

```sh
python3 scripts/auto-update.py enable --channel edge
```

Edge requires Git, Rust and the [native build dependencies](#cargo--cargo-binstall).
Allow disk space for a release build under `~/.cache/latch/edge`. The first
build can take several minutes. Edge trusts code merged into the repository,
including Cargo build scripts, to run as your user. It uses public GitHub access
and needs no GitHub token. Each update must descend from the last installed Edge
commit. A new commit can have the same package version.

To explicitly hand over a standalone source build without an installer receipt,
add `--adopt` on first use. For a source build at `~/.cargo/bin/latch`, use
the following command. Keep the same `--bin` argument when changing channels.
Choose one installation owner to avoid conflicting updates.

```sh
python3 scripts/auto-update.py enable --channel edge --adopt --bin .cargo/bin/latch
```

Re-run `enable` from a trusted checkout to refresh the installed updater.
Selecting Stable again waits for a release with a higher version. Both channels
refuse pins, symlinks, unrecognized binary changes, version or schema downgrades
and IPC changes. The updater stages the executable beside the installed file
and replaces it atomically. Each `latch mcp serve` switches to it between requests. The
daemon switches once no lease, approval or task needs it.

```sh
python3 scripts/auto-update.py status
python3 scripts/auto-update.py run
python3 scripts/auto-update.py disable
```

`status` shows the configured channel, executable and receipt. `run` checks
immediately. `disable` removes the schedule and keeps the executable.
Check `~/.local/share/latch/update.log` on macOS or
`journalctl --user -u latch-update.service` on Linux for errors.

Installing over a managed executable by hand, for example with `cargo install`,
stops scheduled updates. `latch doctor` then reports `updates: stopped`. To keep
the installed build and resume updates, run the `enable` command above again with
`--adopt`. To go back instead, restore the executable whose SHA-256 matches the
adjacent `.latch-release` receipt. Pinned versions stay pinned either way.

Keep Homebrew and npm installations under their own package manager.
For a containerized Hub, pull the desired image and redeploy with the existing
state volume and master key. The local daemon watcher only follows its own
executable.

### macOS privacy prompts

`latch` never needs App Management, Full Disk Access or Automation itself. Each `stdio` MCP server it starts is its own macOS privacy identity, so if a server needs one of those permissions, the prompt names that server (or its interpreter, such as `node` or `python3`) and you grant it there, not to `latch`.

## Cargo / cargo-binstall

Install a prebuilt binary via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall) or compile from source (requires Rust `1.89+`, plus `cmake` and a C compiler on Linux):

```sh
cargo binstall latch-cli
# or compile from crates.io once published:
cargo install latch-cli
# or directly from git:
cargo install --git https://github.com/machineyearningengineer/latch latch-cli
```

## npm / npx (Node 18+)

Zero-dependency wrapper that downloads and SHA-256-verifies the native binary from GitHub Releases:

```sh
npx @machineyearningengineer/latch --version
npm install -g @machineyearningengineer/latch
```

## Container (Remote Hub, multi-arch `linux/amd64` + `linux/arm64`)

Pull the minimal Alpine image from GitHub Container Registry and mount the folder that holds your `hub.toml` (here `./config`, writable) + a persistent state volume (see [HUB.md](./HUB.md) for [Docker Compose](./hub/docker-compose.yml), container-cloud requirements, and `systemd` setup). `.env.hub` holds the master key: keep it, because a new key cannot open the Hub's data. For a Hub you already run, follow [these steps](./HUB.md#already-running-a-hub-in-a-container) instead: these are for a new Hub only, and never replace an existing `.env.hub`.

```sh
docker pull ghcr.io/machineyearningengineer/latch:latest
(umask 077; set -C; printf 'LATCH_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" > .env.hub)
docker run -d --name latch-hub -p 8443:8443 --stop-timeout 60 \
  --env-file .env.hub \
  -v ./config:/etc/latch \
  -v latch-state:/var/lib/latch \
  ghcr.io/machineyearningengineer/latch:latest --config /etc/latch/hub.toml
```

Or build locally:

```sh
docker build -t latch .
```

## Maintainer release pipeline

Run `./scripts/bump-version.sh 0.2.1`, update the changelog, run `scripts/check-release.sh v0.2.1` and `cargo xtask gate --locked`, and merge the reviewed change. Tag the verified main commit with an annotated tag and push only that tag.

The release workflow builds four native binaries, both npm archives and the offline playground. It uploads them to GitHub Releases with SHA256SUMS.txt and publishes multi-architecture images to GHCR. The crates.io job publishes latch-kernel, latch-disclaim and latch-cli in order. Both npm packages need separate GitHub Actions trusted publishers for this repository and release.yml, without an environment. The CLI uses the default tag. The Wasm SDK stays on `preview` at the release version with `-preview.1` appended. For the hosted playground, use the matching release HTML and SDK archive on the gh-pages branch, keeping previous download links intact.

If the SDK upload fails after the GitHub release, run the Release workflow manually on `main`. It retries only the SDK for the version in `npm/latch/package.json`, checks the published tarball against the release checksums and publishes those exact bytes. Confirm the preview is absent from npm before retrying.

The [Homebrew tap workflow](https://github.com/machineyearningengineer/homebrew-tap/actions/workflows/update-latch.yml) checks the latest stable GitHub release every four hours and on manual dispatch. It uses the tap's own workflow token and only updates the formula version and four SHA-256 digests. It refuses a downgrade or a changed binary for the same version.
