# Install & Upgrade

## Updating a running daemon

Use the same installation method and executable path for upgrades. Run
`latch --version --json` to see the installed version, supported SQLite schema
and IPC generation. Run `latch doctor` to compare them with the running daemon.

The daemon checks its executable every ten seconds. After an atomic replacement
it checks the file owner, permissions, version, schema and IPC generation. It
waits for IPC requests, HTTP streams, active leases, pending approvals and
parked evaluations to finish before switching in place. Idle HTTP connections
can reconnect to the new daemon. Set `LATCH_AUTO_RESTART=0` in the daemon's environment to opt out.
The daemon itself never downloads releases.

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

### Optional daily native updates

From a trusted checkout, run the following as the installing user with Python
3.8+ and the default path `~/.local/bin/latch`.

```sh
sh scripts/install.sh --check
sh scripts/install.sh
python3 scripts/auto-update.py enable
```

This registers a per-user LaunchAgent on macOS or a systemd user timer on Linux.
It saves a local copy of the installer under `~/.local/share/latch/update.sh`.
The schedule calls that copy with `--update`. Run the enable command again to
refresh the local script. Use `python3 scripts/auto-update.py disable` to remove
the schedule and keep the installed binary.

The timer skips pins and checks the installation receipt before replacing an
executable. It requires both builds to report their schema and IPC generation.
It rejects a schema downgrade or IPC change. Check `~/.local/share/latch/update.log`
on macOS or `journalctl --user -u latch-update.service` on Linux for failures.

Keep Homebrew, npm and Cargo installations under their own package manager.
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

Pull the minimal Alpine image from GitHub Container Registry and mount `hub.toml` + a persistent state volume (see [HUB.md](./HUB.md) for [Docker Compose](./hub/docker-compose.yml), container-cloud requirements, and `systemd` setup):

```sh
docker pull ghcr.io/machineyearningengineer/latch:latest
docker run -d --name latch-hub -p 8443:8443 \
  -e LATCH_MASTER_KEY="$(openssl rand -hex 32)" \
  -v ./hub.toml:/var/lib/latch/hub.toml:ro \
  -v latch-state:/var/lib/latch \
  ghcr.io/machineyearningengineer/latch:latest
```

Or build locally:

```sh
docker build -t latch .
```

## Maintainer release pipeline

Bumping a release updates every channel from a single annotated git tag:

```sh
./scripts/bump-version.sh 0.2.0
git add -A && git commit -m "chore(release): v0.2.0"
git tag -a v0.2.0 -m "latch v0.2.0" && git push origin main --follow-tags
```

Tag pushes trigger `.github/workflows/release.yml` to build all 4 native binaries + `SHA256SUMS.txt`, publish the GitHub Release, push multi-arch `ghcr.io/machineyearningengineer/latch` images, update `machineyearningengineer/homebrew-tap` (when `HOMEBREW_TAP_TOKEN` is set), publish `latch-kernel`, `latch-disclaim` and `latch-cli` to crates.io, and publish `@machineyearningengineer/latch` to npm with provenance. Both registries use trusted publishing: they trust this workflow through GitHub OIDC, so no registry token is stored.
