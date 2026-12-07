# Architecture

## 1. Wedge, Modes & Threat Model

Secret managers (`Infisical`, `Doppler`, `1Password`) dump raw keys into `process.env`; AI gateways (`LiteLLM`, `Portkey`) ignore MCPs and Git; connector runtimes (`Executor`) author custom JS tools; IDE muxes stop at one app. `latch` sits at the **environment and worktree boundary** underneath every ADE, agent, and app:

```text
ADE worktrees / agents / `pnpm dev` / CI -> latch (allow / gate / deny / hide) -> APIs / MCPs / Git / Events
```

- **Upstreams are generic:** HTTP APIs, local `stdio` MCPs, remote MCPs, Git helpers, and `Executor` all share one route model; provider-specific URLs, OAuth settings, and usage extractors live in declarative TOML presets (`presets/*.toml`), never hardcoded Rust glue.
- **Same-user threat model (honest boundary):** `latch` protects against prompt-injected agents, accidental `env`/log leaks, cross-origin browser CSRF/DNS rebinding, untrusted cloned repos, concurrent OAuth refresh races, and runaway `$` spend. It does **not** defeat root or an unsandboxed same-user debugger (`ptrace`). Internal app-only strings (`DATABASE_URL`, `SESSION_SECRET`) stay outside `latch`'s scope.

### One Binary (~10–15 MB), Two Modes & Three Ownership Scopes

| Mode | Command | Role & Lifecycle |
|---|---|---|
| **Edge (Local)** | `latch up` | Plain `LaunchAgent` / `systemd --user` daemon holding `keep-alive` `stdio` MCPs, upstream sessions, and outbound Hub tunnels; optional idle-exit **only** when `active_streams == 0 && keepalive_stdio == 0 && parked_gates == 0 && hub_tunnels == 0`. In CI/containers without a daemon, `latch run` uses an ephemeral in-process pipe. |
| **Hub (Remote)** | `latch hub serve` | Single-node server on a **dedicated non-prod VPS / Fly volume** (never co-located on prod) with persistent NVMe SQLite, `0 ms` cold start, team custody, org policy, and ledger. |

| Scope | Owner | Holds |
|---|---|---|
| **Machine (`~/.latch/`)** | Developer | Sealed identity key, master DB wrapping key (Keychain), `[defaults]` global routes, `[scopes]` path/glob narrowing, `[profiles]`, local accounts, and paired Hub links (`0..N`). |
| **Repo (`.config/latch.toml` or `latch.toml`, optional)** | Git repo (zero secrets) | **Narrow-only** route list, hub target, budget, `blocked_tools`, `gate_paths`, and `require_env` names (never values). Requires interactive `latch trust` TOFU approval (`BLAKE3(canonical_repo_path || manifest)`), fails closed if modified, ambiguous, or deleted. |
| **Hub (`hub.toml`)** | Team / personal server | Upstream custody, roles, policies, budgets, `[[workloads]]` CI OIDC rules, and billing ledger. |

### Control vs. Data Plane, Local Auth & Core Rules

- **Strict control/data plane split:** Operator commands (`add`, `grant`, `revoke`, `trust`, `login`, `approve`, `hub`) bind to `~/.latch/ctl.sock` (`0600`), require an interactive TTY (plus Touch ID on macOS for mint/widening), and **hard-refuse** execution when `LATCH_LEASE` is set in the environment so an agent inside `latch run` can never escalate its own authority.
- **Local data-plane auth (no unauthenticated TCP):** Default transport is Unix socket `~/.latch/data.sock` (`0600`). Optional loopback TCP binds **`127.0.0.1:4731`** (never `4317`, which collides with OTLP/gRPC), requires a per-lease capability token (`Authorization: Bearer <lease>` or `/l/<lease>/up/<hub>/<route>`), enforces a strict `Host` allowlist (`127.0.0.1` / `localhost`), and **hard-rejects** requests carrying browser headers (`Origin`, `Sec-Fetch-*`, `Referer`).
- **Explicit, reversible harness wiring:** `latch up` never silently edits IDE or agent client configs; harness integration is explicit, opt-in, and reversible. Direct CLI (`latch mcp list`, `latch mcp call`) always runs non-interactively (never pops a browser headlessly; exits with a distinct `auth_required` code for `latch login <server>`).
- **Untrusted repo defense:** Repo `latch.toml` and `.latch/presets/` may **never** execute arbitrary `mcp-stdio` commands or override `destination_origin`, `issuer`, or `token_origin` of existing user/Hub accounts.
- **Four policy verdicts (`allow`, `gate`, `deny`, `hide`):** Autonomous by default (~99% of calls, including LLM inference, `GET`/`HEAD`, `readOnlyHint: true`, and permitted dev writes, run silently under `allow`, and dev/CI routes can set `allow = ["*"]` under a budget cap). `hide` removes `blocked_tools` from `tools/list` and `search`; `gate` pauses only for ~1% irreversible mutations (`destructiveHint: true`, email send, payments, DNS, prod deploys) via a cross-platform `UserPresence` trait (Touch ID / Windows Hello / Polkit locally, TTY `latch gate` / `latch approve` remotely or over SSH, fail-closed in CI) bound to a single-use BLAKE3 digest (`status = 3` atomic consume); everything else fails closed (`deny`).
- **Three roles & non-cascading human revoke:** `owner` (cannot revoke the last `owner`), `admin` (onboards/revokes `member`s and manages own bots), and `member` (uses routes + narrows sub-leases). Revoking an `admin` cascades immediately to their `leases` and bots (`principals.owner_id`), **never** to human teammates they invited (`principals.invited_by` is audit-only). Hubs optionally hot-reload `hub.toml` (zero Terraform required) and enforce live revocation immediately on active leases.
- **Hierarchical `min()` budgets & metering:** `effective_cap = min(global, route, principal, repo, worktree)`, enforced authoritatively where the secret lives (Hub for remote routes, local daemon for `local`). Uses **in-memory atomic pre-stream micro-dollar reservations** settled on SSE EOF (async batched SQLite flush) to prevent parallel stream races, in-memory token buckets for sub-hour `rate`/`calls` limits, and declarative `presets/pricing.toml` (`models.dev`-syncable; integer `cost_micros`, `$1 = 1_000_000`). **Unknown models fail closed on budgeted leases** unless `allow_unpriced = true`.
- **On-Behalf-Of (`bot ∩ user`):** Bots mint OBO leases bounded by `principal(bot) ∩ principal(user)`, resolving credentials from the user's own `accounts(owner_id, route_key)` and recording both identities in `events`.
- **Multi-version MCP (legacy-first upstream):** Upstream client speaks `2024-11-05` / `2025-03-26` / `2025-06-18` / `2025-11-25` (`initialize`, `Mcp-Session-Id` auto-reinit, persistent `upstream_sessions` pinning for stateful approvals, `/sse` fallback) alongside **`2026-07-28` stateless core** (`server/discover`, per-request `_meta`, `MCP-Protocol-Version`). Aggregated tools namespace as **`<route>__<tool>`** (never `.`, keeping LLM regex compatibility). Upstream server-initiated `sampling/createMessage` and `roots/list` fail closed (`deny`).
- **OAuth 2.1 parity & single-writer refresh:** Supports static client overrides (`client_id`, `redirect_url`, `scopes`, `token_endpoint_auth_method`), Dynamic Client Registration (`RFC 7591`), and `CIMD`, with `RFC 9728` issuer pinning. Token refresh is single-writer per `account_id`: in-process `tokio::sync::Mutex` + cross-process `flock` + SQLite `BEGIN IMMEDIATE` `generation` CAS check before releasing.
- **Cascading presets & off-hot-path custody:** Built-in `presets/<provider>.toml` -> user `~/.latch/presets/` (override/add anytime without recompiling; repo `.latch/presets/` is metadata/extractor-only). Password managers (`Bitwarden`, `1Password`, `SOPS`) are optional read-on-boot/rotate adapters, never called on the request hot path. Headless Linux Hubs unseal the master wrapping key from env/file/`age`/`systemd-creds`.
- **Zero-secret CI runners (native OIDC):** GitHub Actions, GitLab CI, and Buildkite exchange short-lived OIDC JWTs (`latch up --oidc`) against `hub.toml` `[[workloads]]`, pinning **`iss`, `aud`, `repository_id`, and `workflow_ref`** (fork-PR safe), auto-revoking on job exit.
- **Outbound HTTP safety:** Hardcode `redirect::Policy::none()`, connect-time bogon-IP SSRF blocking on discovery/JWKS/webhook fetches (`127.0.0.0/8`, `169.254.169.254`, `100.100.100.100`, RFC1918), `HeaderValue::set_sensitive(true)` (prevents HTTP/2 HPACK dynamic table caching), `RLIMIT_CORE = 0`, `Zeroizing<String>` JSON decoding, and strip reflected `Set-Cookie` / `WWW-Authenticate` / auth headers.

## 2. Prior Art: What We Take & What We Refuse

| System | Take | Refuse |
|---|---|---|
| **`bendlang/bend` (Bend 2)** | `gate-repo` file allowlist + deterministic size caps; optional Lean 4 oracle. | Blocking local dev on uninstalled proof toolchains. |
| **`poteto` (`pstack`)** | Codebase-as-agent-memory (one canonical pattern); gardener loop (promote bugs into types/lints); real-binary E2E proofs. | Repeating PR comments instead of encoding invariants. |
| **`cedar-policy/cedar` & `tigerbeetle`** | 10,000-case algebraic `proptest` invariants; `TIGER_STYLE` explicit bounds; bounded hot-path allocations. | Unbounded scans or stringly-typed policy checks. |
| **`pingdotgg/t3code`** | ADE worktree model; last-hop `/up/` injection; `(issuer, resource, url)` pinning; RFC 9449 DPoP; `code@host` pairing. | Unauthenticated loopback TCP; IDE-only scoping. |
| **`UsefulSoftwareCo/executor`** | Reusable `Account` vs. route separation; `--compact` (`search` + `call`) discovery. | 25-package JS app-hosting monolith. |
| **`Infisical` Agent Vault** | OBO (`bot ∩ user`) intersection; declarative presets; optional `--proxy` mode. | Mandatory global MITM Root CA; 10–60s polling revoke; Node/Postgres/Redis + metered tax. |
| **`openclaw/mcporter`** | `blockedTools` hiding; single-flight OAuth refresh locks; caller env scrub; direct CLI `list`/`call --no-oauth`. | Node runtime dependency; unguarded ambient access across work/personal repos. |
| **`superlogical/rex` (`OSC 7577`)** | Token-MAC'd `latch resume <lease-id>` (`OSC7577_TOKEN` stripped from children); PID + start-time check; `need=` fail-closed key. | Saving secret-bearing `env` maps across restarts. |
| **`latchagent/latch` & `latch-core`** | Digest-bound single-use step-up approvals; webhook approver option. | Competing PTY/worktree ADE with diff replay; `process.env` secret injection; LLM-evaluated rules. |

## 3. Language, Crypto & Transport

- **Functional core (`latch-kernel`), Rust systems shell (`latch`):** `latch-kernel` is a pure Rust library crate (network/fs/process/async banned by clippy + `gate-types`; no brittle `#![no_std]` gymnastics) wrapped in zero-copy `tokio`/`hyper`/`rustls` I/O. `UpstreamClient::send` requires an unforgeable `AuthorizedHop<'frame>` witness; `SecretBytes` (`zeroize` on drop) omits `Display`/`Serialize` and lives in `crates/latch`, not the policy kernel.
- **Transport (zero `iroh` bloat):** Outbound multiplexed **TLS 1.3 (`rustls` + `aws-lc-rs`, hybrid `X25519MLKEM768` post-quantum key exchange)** over HTTP/2, punching through corporate firewalls where UDP is blocked. (`quinn` UDP QUIC stays a planned optional transport.)
- **Pairing (`code@host`):** `latch up 849-201@host` uses **SPAKE2+ PAKE** with 5-minute TTL, strict rate limiting, and Hub-side confirmation so the 6-digit code cannot be intercepted or brute-forced.
- **Sound lease crypto (delegated Ed25519 chains, UCAN/Biscuit-style):** Hub/local root leases are signed with Ed25519 (versioned `alg_id` header for future crypto-agility). Offline attenuation appends a caveat block signed with the parent key to a fresh ephemeral child keypair: **caveats cannot be stripped**, and verification requires only public keys. Every token carries `root_lease_id` + `jti` for `<100 ms` revocation via `tokio::sync::watch`. (Note: macOS Secure Enclave supports P-256, not Ed25519; `principals.key_alg` supports `ed25519` | `p256-se`, and software keys are sealed in Keychain.)
- **DPoP (remote hops):** RFC 9449 proofs bound to `leases.dpop_jkt`, verified against an in-memory time-bucketed `jti` replay cache + `ath`/`htm`/`htu`.

## 4. Three-Crate Workspace & Mechanical Gates (`cargo xtask gate`)

```text
latch/
├── Cargo.toml
├── crates/latch/presets/      # Compiled-in TOML provider presets + pricing.toml
├── crates/
│   ├── latch-kernel/          # Pure policy core: AuthorizedHop, verdict evaluator, OBO intersect, path/tool canonicalizer
│   └── latch/                 # Single binary: store, custody, gate, pipe::{mcp,http,tunnel}, cli
└── xtask/                     # `cargo xtask gate` (fmt, clippy, gate-repo, gate-types, gate-sql, cargo test)
```

- **Cycle-free boundary:** `custody` accepts an `AuthPrompt` trait (implemented by `gate`/`cli`) so OAuth interactive flows never create a circular module dependency.
- **`gate-repo`:** Tracked-file allowlist + deterministic byte/line caps (no LLM tokenizer dependency).
- **`gate-types`:** Bans `std::net`/`fs`/`process`/`tokio` inside `latch-kernel`, bans `unwrap()`/`expect()` outside tests via `clippy.toml`, forbids secret/`OSC7577_TOKEN` inheritance in child `env`, and requires `AuthorizedHop` on all upstream sends.
- **`gate-sql`:** Runs `EXPLAIN QUERY PLAN` against the single centralized SQL registry with pinned `ANALYZE` stats; flags any unindexed `SCAN` (outside an explicit bounded-table allowlist), `OFFSET`, or `USE TEMP B-TREE`.

## 5. First-Class Schema (`STRICT`, Properly Indexed for `gate-sql`)

Large-blob tables (`account_secrets`, `policies`) use standard rowid B-trees per SQLite guidance; narrow index-heavy tables use `WITHOUT ROWID`.

```sql
CREATE TABLE schema_meta (version INTEGER PRIMARY KEY) STRICT;

-- 1. IDENTITY
CREATE TABLE principals (
  id                 BLOB PRIMARY KEY,               -- 16-byte UUIDv7
  kind               INTEGER NOT NULL,               -- 1=human, 2=agent, 3=node, 4=workload
  role               INTEGER NOT NULL DEFAULT 3,     -- 1=owner (last-owner guarded), 2=admin, 3=member
  subject            TEXT NOT NULL UNIQUE,
  owner_id           BLOB REFERENCES principals(id), -- owns bots/workloads (cascades on revoke)
  invited_by         BLOB REFERENCES principals(id), -- audit only (never cascades to humans)
  key_alg            TEXT,                           -- 'ed25519' | 'p256-se' | NULL (OIDC workload)
  public_key         BLOB,                           -- NULL for OIDC workloads
  created_at_ms      INTEGER NOT NULL,
  revoked_at_ms      INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_principals_active_role ON principals(role) WHERE revoked_at_ms IS NULL;
CREATE UNIQUE INDEX idx_principals_pk ON principals(public_key) WHERE public_key IS NOT NULL;
CREATE INDEX idx_principals_owner ON principals(owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX idx_principals_invited_by ON principals(invited_by) WHERE invited_by IS NOT NULL;

-- 2. CUSTODY (per-user OBO safe; generation CAS prevents refresh races)
CREATE TABLE accounts (
  id                 BLOB PRIMARY KEY,               -- 16-byte UUIDv7
  owner_id           BLOB NOT NULL REFERENCES principals(id),
  route_key          TEXT NOT NULL,                  -- e.g. 'openai', 'github', 'linear'
  kind               TEXT NOT NULL,                  -- 'oauth2' | 'oidc' | 'github-app' | 'api-key' | 'stdio' | 'http'
  destination_origin TEXT NOT NULL,                  -- pinned resource origin
  issuer             TEXT,                           -- pinned OAuth issuer (RFC 9728)
  token_origin       TEXT,                           -- pinned OAuth token endpoint origin
  config_json        TEXT NOT NULL,                  -- non-secret preset/static OAuth config
  updated_at_ms      INTEGER NOT NULL,
  UNIQUE(owner_id, route_key)
) STRICT;

CREATE TABLE account_secrets (
  account_id         BLOB PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  generation         INTEGER NOT NULL DEFAULT 1,     -- incremented on every rotation (CAS lock)
  ciphertext         BLOB NOT NULL,                  -- AEAD-sealed with master wrapping key
  rotated_at_ms      INTEGER NOT NULL
) STRICT;

-- 3. AUTHORITY (content-addressed policies + atomic single-use gates)
CREATE TABLE policies (
  hash               BLOB PRIMARY KEY,               -- 32-byte BLAKE3 digest
  snapshot           BLOB NOT NULL                   -- canonical binary allow/gate/deny/hide snapshot
) STRICT;

CREATE TABLE leases (
  id                 BLOB PRIMARY KEY,               -- 16-byte UUIDv7
  root_lease_id      BLOB NOT NULL,
  parent_id          BLOB REFERENCES leases(id),
  principal_id       BLOB NOT NULL REFERENCES principals(id),
  on_behalf_of_id    BLOB REFERENCES principals(id), -- optional OBO human (bot ∩ user)
  dpop_jkt           BLOB,                           -- optional RFC 9449 key thumbprint
  policy_hash        BLOB NOT NULL REFERENCES policies(hash),
  budget_micros      INTEGER,                        -- optional hard cap for this lease
  expires_at_ms      INTEGER NOT NULL,
  revoked_at_ms      INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_leases_active ON leases(principal_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_leases_parent ON leases(parent_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_leases_obo ON leases(on_behalf_of_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_leases_exp ON leases(expires_at_ms) WHERE revoked_at_ms IS NULL;

CREATE TABLE gates (
  id                 BLOB PRIMARY KEY,               -- 16-byte UUIDv7
  lease_id           BLOB NOT NULL REFERENCES leases(id),
  route              TEXT NOT NULL,
  request_digest     BLOB NOT NULL,                  -- BLAKE3 of canonical call + args
  display_summary    TEXT NOT NULL,                  -- human-readable approval prompt payload
  status             INTEGER NOT NULL,               -- 0=pending, 1=approved, 2=denied, 3=consumed
  expires_at_ms      INTEGER NOT NULL,
  decided_by         BLOB REFERENCES principals(id),
  decided_at_ms      INTEGER,
  consumed_at_ms     INTEGER,
  UNIQUE(lease_id, request_digest)
) STRICT;
CREATE INDEX idx_gates_pending ON gates(expires_at_ms) WHERE status = 0;

-- 4. OPERATIONAL STATE (repo trust, stateful MCP sessions, paired hubs, pending OAuth)
CREATE TABLE repo_trust (
  repo_path          TEXT PRIMARY KEY,               -- canonical absolute path
  manifest_hash      BLOB NOT NULL,                  -- BLAKE3(repo_path || latch.toml)
  trusted_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE upstream_sessions (
  route_key          TEXT NOT NULL,
  client_key         TEXT NOT NULL,
  session_id         TEXT NOT NULL,                  -- Mcp-Session-Id for stateful approval resume
  protocol_ver       TEXT NOT NULL,
  updated_at_ms      INTEGER NOT NULL,
  PRIMARY KEY (route_key, client_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE paired_hubs (
  alias              TEXT PRIMARY KEY,
  endpoint           TEXT NOT NULL,
  host_pk            BLOB NOT NULL,
  created_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE oauth_pending (
  state              TEXT PRIMARY KEY,
  route_key          TEXT NOT NULL,
  pkce_verifier_ct   BLOB NOT NULL,
  expires_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- 5. LEDGER (UUIDv7 ordered events + true <=24-row dimensional budget seeks)
CREATE TABLE events (
  id                 BLOB PRIMARY KEY,               -- 16-byte UUIDv7 (inherently time-ordered)
  lease_id           BLOB NOT NULL,
  principal_id       BLOB NOT NULL,
  on_behalf_of_id    BLOB,
  route              TEXT NOT NULL,
  model              TEXT,
  decision           INTEGER NOT NULL,               -- 1=allow, 2=gate, 3=deny, 4=hide
  status             INTEGER NOT NULL,
  latency_us         INTEGER NOT NULL,
  input_tokens       INTEGER NOT NULL DEFAULT 0,
  output_tokens      INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_micros        INTEGER NOT NULL DEFAULT 0,
  pricing_ver        TEXT
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_events_lease ON events(lease_id, id);
CREATE INDEX idx_events_principal ON events(principal_id, id);
CREATE INDEX idx_events_route ON events(route, id);

CREATE TABLE budget_counters (
  scope_kind         INTEGER NOT NULL,               -- 1=global, 2=route, 3=principal, 4=repo, 5=worktree
  scope_id           BLOB NOT NULL,
  bucket_hour_ms     INTEGER NOT NULL,
  calls              INTEGER NOT NULL DEFAULT 0,
  errors             INTEGER NOT NULL DEFAULT 0,
  cost_micros        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope_kind, scope_id, bucket_hour_ms)
) STRICT, WITHOUT ROWID;
```

## 6. Isolated Luau `eval`

`crates/latch` optionally embeds sandboxed **Luau** (`mlua`, ~1.1 MB, `sandbox(true)`, `table`/`string`/`math`/`utf8`/`json` only, zero `io`/`os`/`package` globals) in one isolated module (`pipe/mcp/eval.rs`) for `--compact` (`search`, `call`, `eval`). It is strictly data-plane, never policy:
- **Hard bounds:** `4 MB` RAM per VM, `100k`-op interrupt fuel **plus** wall-clock timeout (catches C `string.find` backtracking), max `32` sub-calls, max `8` concurrent parked VMs (inhibits daemon idle-exit while parked), and recursive `eval`/`call`/`search` blocked inside `latch.call`.
- **Safe `gate` yield:** Coroutines live **in memory** (not crash-durable across daemon restarts; documented honestly). On resume after approval, `latch` **re-verifies** the lease, revocation, OBO user, and budget to mint a fresh `AuthorizedHop<'frame>`. `SecretBytes` never enters the Lua heap.

## 7. Surface Discipline

- **CLI-first, zero dashboard GUI:** Core ships zero web servers, dashboards, or GUI windows. Optional native UI surfaces (ephemeral Touch ID step-up sheet and 1-icon tray indicator) are specified in [DESIGN.md](./DESIGN.md).
- **Measured performance targets (see [bench/_pin_/v0.md](./bench/_pin_/v0.md)):** ~10–15 MB stripped binary, `<1 ms` local `allow` overhead, `<25 ms` macOS cold start, zero-copy streaming TTFT, `<100 ms` active stream revocation on local daemon and single-node Hub.
