# Agent Contributor Guide

Mechanical checks live in `cargo xtask gate` (`fmt`, `clippy`, `msrv` when that Rust is installed, `gate-repo`, `gate-types`, unit/E2E/proptests). Run `cargo xtask quick` while iterating and `cargo xtask gate` before finishing. For one test file, run `cargo test --workspace --test NAME`: `-p latch-cli` picks other dependency features, so it compiles them again. To run `latch` itself by hand, set `LATCH_HOME` and `LATCH_MASTER_KEY_FILE` to a temporary folder and a file in it, and `LATCH_NO_OPEN=1`, so that it opens no page in the person's browser. Kani proofs of the kernel laws run separately with `cargo xtask kani` (`spec/kani/README.md`).

This file covers only the judgment boundaries no linter can decide.

## Architecture & License Boundary
- **Dual-license split:** `crates/latch-kernel` is **Apache-2.0** (pure policy, canonicalization, Ed25519 leases, money — zero I/O, zero async, zero secret types). `crates/latch` is **AGPL-3.0-only** (CLI, daemon, proxies, custody, Remote Hub). Never pull AGPL code or I/O dependencies into `latch-kernel`.
- **Single enforcement choke point:** Every outbound upstream request must pass through `latch_kernel::authorize_hop` and `crate::upstream::AuthorizedHttpClient`. Never bypass it with a raw `reqwest::Client`. The MCP messages that run no tool (`McpControl` in `upstream.rs`) are its only requests without a hop.
- **Browser Relay is fenced off:** latch says whether an agent may use a browser (grants, leases, decisions, approvals, revokes). What a browser is and does (profiles, logins, pages, drivers) belongs in Browser Relay. Latch's side lives in `crates/latch/src/browser/`, `store/browser/` and `cli/browser.rs`; `gate-types` lists the few other files that may use it (`BROWSER_USERS`). Prefer a change in Relay over a longer list.
- **A catalogue is read only by `latch add`:** what a route needs is copied into the config, so a catalogue can be deleted. It is a private module of `add::service`, so nothing else can read one. Keep it private, and don't build one on presets, which calls read.
- **Why `panic = "unwind"`:** `mlua` Luau propagates runtime errors across C++ FFI via unwind; release builds must never set `panic = "abort"`.

## Security & Custody Invariants
- **Zero-secret spokes:** Raw API keys and OAuth tokens never enter child `env`, stdout, stderr, audit events, or non-secret metadata endpoints (`GET /v1/meta/pull`).
- **Write-only Hub secrets:** Never add a network API that exports raw secrets out of a Hub (not even for `owner`). Disaster recovery stays host-local (`latch hub backup`).
- **Strict `N = 1` active OAuth custody:** Rotating OAuth2 refresh tokens self-destruct if two machines refresh concurrently. A token that moves (`latch push`, `latch send --move-oauth`) is fenced at the source under a transfer ID, decided once by the destination, and deleted only when the destination says it took it (`custody/moving.rs`, `spec/p2`). Nothing but an answer or a person ends a fence. Laptop→laptop clone skips OAuth tokens by default.
- **No grants in env/argv:** Portable ephemeral-VM grants are accepted only via `stdin` or `0600`/`0400` files (`--grant-file`, `--holder-key-file`), never env vars or positional CLI args.
- **Wire & storage compatibility:** Binary version skew (`0.1.x` vs `0.2.x`) must never break peers on its own. Freeze golden binary fixtures whenever adding a v1 wire/archive format and only bump major protocol versions when genuinely incompatible.

## UX & Design Judgment (`DESIGN.md`)
- **Dark Cockpit aesthetic:** 90% monochrome (`#131317` canvas), reserving Amber (`#FBBF24`) strictly for waiting/gates and Coral (`#F87171`) strictly for deny/cut.
- **Zero decorative clutter:** No middots (`·`), no card-in-card borders, no status pills, no pulsing dots. Keep CLI output quiet and literal (`latch` never prints marketing copy).

## See Also
- [ARCHITECTURE.md](./ARCHITECTURE.md) — module map and Mermaid trust-boundary diagrams
- [DESIGN.md](./DESIGN.md) — visual & terminal UX rules
- [docs/AGENT-SETUP.md](./docs/AGENT-SETUP.md) — user-facing setup & 3-tier secret intake ladder
