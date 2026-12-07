# Changelog

All notable changes to `latch` are documented here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.2] - 2026-12-07

### Added

- One-shot loopback browser card (`latch add [routes...] --web`) matching the Dark Cockpit design language, with blended route/secret compound inputs, progressive `+ Add key`, paste-anywhere / drag-and-drop `.env` batch expansion (skipping app-internal vars by default), 256-bit single-use token, and strict `Host` + `Origin` CSRF protection.
- Remote Hub deployment guide and vendor-agnostic container recipe: `docs/HUB.md` and `docs/hub/docker-compose.yml` (raw TCP passthrough on port `8443` preserving end-to-end `X25519MLKEM768` TLS 1.3).

### Changed

- Rewrote `ARCHITECTURE.md` into a concise codebase map with native Mermaid diagrams for trust boundaries, request/policy verdicts, and non-cascading revocation.
- Grouped `latch --help` into `Core`, `Inspect`, and `Remote Hub` sections, and updated `docs/AGENT-SETUP.md` with the 3-tier secret intake ladder (`request_secret` -> `--web` -> TTY).

## [0.1.1] - 2026-12-07

### Added

- Non-breaking protocol negotiation across local and remote edges: `X-Latch-Protocol` / `X-Latch-Version` headers on Hub traffic, `/v1/health` capability discovery (`version`, `protocol`, `min_protocol`, `max_protocol`, `features`), and `426 Upgrade Required` only when a peer's major wire protocol generation is genuinely unsupported.
- Local daemon version/IPC reporting in `Pong`, `TopSnapshot`, and `HubCtlResponse::Status`, soft version-skew advisories in `latch doctor` / `latch top`, `latch up --restart`, and `latch doctor --hubs` live Hub probing.
- Fail-closed SQLite forward-schema guard (`StoreError::UnsupportedSchemaVersion`) so rolling back to an older binary never corrupts a newer database.
- Optional `min_version` guard across `config.toml`, `hub.toml`, and `.config/latch.toml`, plus non-fatal stderr warnings on unknown top-level keys in `config.toml` and `hub.toml`.
- End-to-end compatibility and release distribution test coverage (`compat_e2e.rs`), multi-arch GHCR container publishing, Homebrew tap formula generation, crates.io/`cargo-binstall` packaging, and `@machineyearningengineer/latch` npm wrapper.

## [0.1.0] - 2026-12-07

### Added

- Local daemon (`latch up`, `--install-agent`) with split operator (`ctl.sock`) and agent (`data.sock`) Unix sockets, `LaunchAgent` (macOS) and `systemd --user` (Linux) autostart, and live lease/spend telemetry in `latch top` and `latch log`.
- Strict OS Keychain custody (failing loudly on locked/denied macOS Keychain access instead of silently downgrading to plaintext `master.key`), SQLite `key_canary` mismatch detection, hidden-echo TTY secret prompts (`latch add <name>`), and safe targeted `latch add --from-env .env --shred`.
- Three-layer narrow-only scoping: zero-repo-file `[scopes."<path-or-glob>"]` and `[profiles.<name>]` (`--profile <name>`) in `~/.latch/config.toml`, plus optional git-committed `.config/latch.toml` (preferred) or `latch.toml` with interactive TTY TOFU approval (`latch trust`, `--revoke`) and fail-closed checks on ambiguous or deleted trusted manifests.
- Local MCP router (`latch mcp list`, `call`, `serve`, `import mcporter`) with `stdio` and Streamable HTTP transports, OAuth 2.1 single-writer refresh, repo `blocked_tools` enforcement, destructive tool gating (`destructiveHint` / `gate_tools`, opt-out via `allow_destructive = true`), and `--compact` mode (`search`, `call`, sandboxed Luau `eval`).
- Zero-secret command runner (`latch run`) with authenticated loopback HTTP/2 proxy (`127.0.0.1:4731`), OAuth2 bearer auth forwarding, per-route `allow_unpriced` enforcement (`402 Payment Required` on unpriced budgeted calls), and exact integer decimal budget caps with ISO 4217 currency tagging.
- Human approval gates (`latch gate`, `latch approve`, `latch hub gate`) using a unified 4-slot `ActionCard` bound to the canonical request digest.
- Remote Hub (`latch hub`) with 6-digit SPAKE2+ pairing over TLS 1.3 (`X25519MLKEM768`), offline lease attenuation (`latch grant --save-as <alias>`, automatic `--hub --budget` child attenuation), RFC 9449 DPoP, on-behalf-of intersection, fork-safe CI OIDC (`latch up --oidc --alias <name>`), signed webhook bridge, `1Password` / `Bitwarden` / `SOPS` sync adapters, encrypted DR backups, and `<100 ms` active stream revocation (`latch revoke`).
- Mechanical workspace gate (`cargo xtask gate`) covering formatting, clippy, tracked-file limits, type boundaries, SQL query plans, cross-boundary E2E tests, and 80,000 kernel property-test cases.

[Unreleased]: https://github.com/machineyearningengineer/latch/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/machineyearningengineer/latch/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/machineyearningengineer/latch/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/machineyearningengineer/latch/releases/tag/v0.1.0
