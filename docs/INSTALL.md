# Install & Upgrade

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

Re-run the same command to upgrade. Override the install path with `LATCH_INSTALL_DIR` or pin a version with `LATCH_VERSION=v0.1.0`.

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
