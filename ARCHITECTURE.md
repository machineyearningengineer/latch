# Architecture

`latch` is a single native Rust binary (~10 MB) that sits between untrusted agent/app processes and upstream APIs, MCP servers, and webhooks so credentials are **used without ever being held** by the caller.

## 1. System & Trust Boundaries

`latch` runs in two modes from the same binary: a local user daemon (`latch up`) and an optional Remote Hub (`latch hub serve`). Untrusted callers only ever touch the **data plane**; custody and authority changes live exclusively on the **control plane**.

```mermaid
flowchart LR
  subgraph Untrusted["Untrusted Callers (zero raw secrets in env)"]
    A["Coding Agents / IDE / Worktrees"]
    B["pnpm dev / Scripts / CI"]
  end

  subgraph Control["Operator TTY (refuses if LATCH_LEASE set)"]
    O["add / trust / gate / grant / revoke"]
  end

  subgraph Local["Local Daemon (latch up)"]
    DS["data.sock (0600)\n127.0.0.1:4731 (Bearer lease)"]
    CS["ctl.sock (0600)"]
    K["latch-kernel\nPure Policy + Lease Core"]
    V["Keychain + STRICT SQLite"]
    M["MCP Router + Luau eval"]
  end

  subgraph Upstreams["Upstreams"]
    U1["Local APIs & stdio/HTTP MCPs"]
    H["Remote Hub (latch hub serve)\nTLS 1.3 X25519MLKEM768 + DPoP"]
    U2["Team APIs & Vault Sync"]
  end

  A --> DS
  B --> DS
  O --> CS
  CS --> V
  DS --> K
  K --> M
  M --> U1
  DS -- "HTTP/2 + DPoP + attenuated LeaseChain" --> H
  H --> U2
```

- **Honest threat model:** Defends against prompt-injected agents, `.env`/log/transcript secret leaks, cross-origin browser CSRF/DNS rebinding, untrusted cloned repos, concurrent OAuth refresh races, and runaway `$` spend. Does **not** defend against root or an unsandboxed same-user debugger (`ptrace`). Gate approvals are refused from the gated agent's own process tree; unenrolled hosts trust same-user processes outside that tree. A machine that others use as [home](docs/HOME.md#who-can-approve) can't see the caller's process tree, so there every approval needs an enrolled key. [Enrolled hosts](docs/HUB.md#operator-approvals) also verify the signature over the gate and request at decision and consumption. Protect the enrollment directory separately from SQLite. A deliberately hostile same-user agent needs OS-level isolation (a separate user or sandbox). App-internal strings (`DATABASE_URL`, `SESSION_SECRET`) stay outside `latch`'s scope.

## 2. Request Lifecycle & Policy Verdicts

Every HTTP proxy call and MCP tool invocation passes through the same pure authorization boundary before any secret is unsealed:

```mermaid
flowchart LR
  R["Incoming Request\n(HTTP or MCP tool)"] --> L["Verify Lease + DPoP\n+ Live Revocation Watch"]
  L --> P["latch_kernel::authorize_hop\n(User ∩ Profile ∩ Repo ∩ Lease)"]
  P -- "allow" --> W["Mint AuthorizedHop witness"]
  P -- "gate" --> G["Single-use BLAKE3 Gate\n(latch gate / hub gate)"]
  G -- "approved" --> W
  G -- "denied / expired" --> X["403 Forbidden"]
  P -- "deny / hide" --> X
  W --> B["Atomic pre-stream\nmicro-dollar reserve"]
  B -- "over cap / unpriced" --> E["402 Payment Required"]
  B -- "ok" --> I["Unseal secret & inject\n(last hop only)"]
  I --> S["Stream upstream\n& settle spend on EOF"]
```

- **Four verdicts:** `allow` (~99% of routine reads/inference), `gate` (irreversible writes & `destructiveHint: true` MCP tools, opt-out via `allow_destructive = true`), `hide` (strips `blocked_tools` from `tools/list`, `search`, `skills/list`), and `deny` (fail-closed default).
- **Tool rules hold on every path:** both HTTP proxies read a raw JSON-RPC `tools/call` in [`pipe/tool_calls.rs`](./crates/latch/src/pipe/tool_calls.rs), judge it as the same `McpTool` target that `latch mcp` uses, and forward the message they judged. Such a call is forwarded or refused and never waits: one that needs an approval is refused, as only `latch mcp` asks for one. The HTTP request that carries it is authorized before latch lists the server's tools to judge it. The laptop sends what may be a call to a Hub at `/v1/call/`, and a push with tool rules to `/v1/custody/push-rules`: a Hub too old to hold calls to rules knows neither path. What can't be read with one meaning is refused on a route that has tool rules or is an MCP server, which the operator's config says and never the caller's path.
- **Hierarchical budgets** A single SQLite transaction checks settled spend, outstanding holds and the new estimate against every applicable cap. This includes the signed root, each delegated ancestor, the leaf, principals, repo, route and global limits. The ledger uses integer USD micro-units. Unknown models on budgeted leases fail closed unless explicitly allowed. See [accounting and recovery](docs/HUB.md#spend-and-recovery).

## 3. Roles & Non-Cascading Revocation (Remote Hub)

```mermaid
flowchart TD
  O["Owner\n(last-owner guarded)"] --> A["Admin\n(invites members, owns bots)"]
  A -. "invited_by (audit only)\nNEVER cascades" .-> M["Member\n(uses routes, narrows leases)"]
  A -- "owner_id\nCASCADES on revoke" --> Bot["Bot / Workload\n(OBO: bot ∩ user)"]
  M -- "offline Ed25519 caveat" --> Sub["Child Sub-Lease\n(<100 ms revoke via root_lease_id)"]
```

- Revoking an `admin` immediately kills their active leases and bots (`principals.owner_id`), never human teammates they invited (`principals.invited_by`).
- Active streams terminate in `<100 ms` via in-process `tokio::sync::watch` locally and `/v1/leases/revocations` SSE on Remote Hubs.

## 4. Code Map

```text
latch/
├── crates/latch-kernel/       # Pure policy, money, canonicalization & Ed25519 LeaseChain core (zero I/O)
├── crates/latch/
│   ├── presets/               # Compiled-in TOML provider presets & pricing.toml
│   ├── services/              # Compiled-in service entries (`server.json`)
│   └── src/
│       ├── crypto.rs          # OS Keychain master key & AEAD sealing
│       ├── safe_http.rs       # SSRF-safe outbound HTTP clients
│       ├── custody/           # OAuth 2.1 single-writer login, refresh & moves
│       ├── daemon/            # Split ctl.sock / data.sock IPC & local daemon supervisor, this machine's approval inbox
│       ├── home/              # Using another machine's logins over SSH, and moving home (docs/HOME.md)
│       ├── hub/               # PQC TLS 1.3 Hub, SPAKE2+ pairing, DPoP, CI OIDC, OBO, webhooks, vault sync, approval inbox (`hub/inbox/`)
│       ├── pipe/              # Loopback HTTP/2 proxy, MCP router (+ sandboxed Luau eval), Hub tunnel
│       ├── store/             # STRICT SQLite schema + centralized indexed query registry
│       ├── cli/               # Subcommand dispatch, one-command setup, doctor, hub admin, MCP CLI
│       ├── compat.rs          # Protocol headers, /v1/health capabilities, semver & unknown-key checks
│       ├── tailscale.rs       # Publishes the approval inbox on the tailnet with Tailscale Serve
│       ├── trust.rs           # 3-layer monotonic scoping ([scopes], --profile, .config/latch.toml TOFU)
│       ├── add.rs             # CLI/stdin/.env secret ingestion & targeted --shred
│       ├── add/service.rs     # `latch add <service>`, from bundled and own entries or the MCP Registry
│       ├── web_intake.rs      # One-shot loopback browser card for single & batch secret sealing
│       ├── browser/           # Everything for Browser Relay: decisions, approval cards, provider channel, lease.sock & provider.sock
│       ├── budget.rs          # Atomic pre-stream reservations
│       └── gate.rs            # Single-use BLAKE3 human approval broker
└── xtask/                     # Mechanical workspace gate (`cargo xtask gate`)
```

### Module order

A module of `crates/latch/src` uses only modules before its own:

1. **No latch state:** `process`, `secret`, `action_card`, `presets`, `compat` and other small helpers, on top of `latch-kernel`
2. **State and settings:** `store`, `crypto`, `safe_http`, `oidc`, `trust`, `config`
3. **Credentials, and who may use them:** `upstream`, `custody`, `budget`, `gate`, `browser`
4. **Calls:** `pipe`, `hub`, `daemon`, `run`, `mcp_serve`
5. **Commands:** `add`, `import`, `local_clone`, `peer_transfer`, `home`, `cli`

[`xtask/src/layers.rs`](./xtask/src/layers.rs) has the full order, and `cargo xtask gate-types` fails on an import that goes up. If two modules need the same thing, move it down to the lower one. The few upward imports still there are listed in that file with the reason; the list only gets shorter. Tests may use any module.

## 5. Core Invariants

- **Zero I/O in `latch-kernel`:** Enforced mechanically by `cargo xtask gate-types` (bans `std::net`, `std::fs`, `std::process`, `tokio`, `reqwest`, `rusqlite`) and 80,000 algebraic `proptest` cases ([proptest_laws.rs](./crates/latch-kernel/tests/proptest_laws.rs)).
- **Unforgeable `AuthorizedHop` witness:** Outbound upstream sends require a kernel-minted witness; `SecretBytes` (`zeroize` on drop, no `Display`/`Serialize`) never enters `latch-kernel`, Luau, or child `env`.
- **One upstream request shape:** [`latch_kernel::UpstreamRequest`](./crates/latch-kernel/src/request.rs) holds the method, upstream host, exact raw path, ordered query and forwardable caller headers. Authorization and request signing read the same value. Input a URL parser would rewrite (dot segments, characters it percent-encodes) is rejected, never normalised, so the request authorized, signed and sent are byte-identical.
- **One browser policy table:** [`latch_kernel::browser::decide`](./crates/latch-kernel/src/browser.rs) answers each browser operation from its policy level, consequence class and what the provider knows (grants, adapter evidence, password switch, spend cap), as SEAM C3's matrix. Rules combine by precedence (deny, human step, ask, allow), so a grant or relaxation never makes an answer stricter and a new rule never makes one looser. It must pass every vector in `seam/v1/suite/policy-matrix.json`.
- **Three-layer monotonic narrowing:** User `[scopes."<glob>"]` ∩ `--profile <name>` ∩ optional trusted `.config/latch.toml` (or `latch.toml`) ∩ CLI flags. Repo manifests are strictly narrow-only (`#[serde(deny_unknown_fields)]`), require interactive TTY `latch trust`, and fail closed if modified, ambiguous, or deleted.
- **A catalogue is read once:** `latch add <service>` copies what the route needs into `config.toml`. The catalogue is private to `add::service`, so calls, refreshes, restarts, pushes and backups can't depend on it. Entries are untrusted: one that is not bundled needs a person's yes, and none can change a route, take over a saved credential or start a program.
- **Control/data isolation:** Operator commands hard-refuse when `LATCH_LEASE` is set. Loopback HTTP (`127.0.0.1:4731`) requires a per-lease token, enforces a strict `Host` allowlist, and rejects browser headers (`Origin`, `Sec-Fetch-*`, `Referer`).
- **Sound crypto & transport:** Delegated Ed25519 `LeaseChain` (`LCH1` binary codec; caveats can only narrow, never strip), RFC 9449 DPoP with replay cache, SPAKE2+ 6-digit pairing, and outbound HTTP/2 over TLS 1.3 (`X25519MLKEM768` post-quantum hybrid).
- **Single-writer OAuth 2.1 refresh:** In-process `tokio::sync::Mutex` + cross-process `flock` + SQLite `BEGIN IMMEDIATE` CAS on the generation and ciphertext read. Outbound HTTP enforces `redirect::Policy::none()`, connect-time bogon-IP SSRF blocking, `HeaderValue::set_sensitive(true)`, and `RLIMIT_CORE = 0`.
- **Tool discovery** Scope filters run before listing servers. The daemon coalesces concurrent listings per route, shares raw HTTP and keep-alive catalogs for 60 seconds and applies visibility per session. On-demand stdio uses its existing fingerprinted disk cache. A sweep every 30 seconds evicts only processes configured with `lifecycle = "idle"` after five minutes of inactivity. Reload detaches changed launches without waiting on busy slots.
- **Sandboxed Luau** Each VM gets 4 MiB of memory, 100k interrupt ticks, five seconds of active time and up to ten minutes of cumulative operator wait while all outstanding host calls are gated. The daemon admits eight VMs. Each script can run at most 32 calls, with up to eight concurrent jobs per batch. Gate resume rechecks the lease and route configuration. See [examples](docs/NANOCODE.md).
- **Non-breaking versioning & compatibility ([compat.rs](./crates/latch/src/compat.rs)):** Binary version skew (`0.1.0` <-> `0.1.x`) never breaks compatible traffic. Hub advertises capabilities on `/v1/health` and only returns `426 Upgrade Required` on an unsupported major `X-Latch-Protocol`. SQLite fails closed if a DB's `schema_meta` version exceeds the running binary (`UnsupportedSchemaVersion`).

## 6. Storage, Mechanical Gates & Performance

All persistent state lives in one `STRICT`, WAL-mode SQLite database (`0600`) defined in [schema.rs](./crates/latch/src/store/schema.rs), with every query registered in [queries.rs](./crates/latch/src/store/queries.rs):

| Domain | Tables | Purpose |
|---|---|---|
| **Identity** | `principals` | Humans, agents, nodes, OIDC workloads, roles, `owner_id` / `invited_by` |
| **Custody** | `accounts`, `account_secrets`, `key_canary` | Pinned origins/issuers, AEAD-sealed ciphertexts with CAS `generation`, master-key mismatch canary |
| **Authority** | `policies`, `leases`, `gates` | Content-addressed policy snapshots, delegated lease tree, single-use BLAKE3 approval gates |
| **Operational** | `repo_trust`, `upstream_sessions`, `paired_hubs`, `oauth_pending` | TOFU manifest hashes, pinned `Mcp-Session-Id`s, paired Hub metadata, PKCE verifiers |
| **Ledger** | `events`, `budget_counters`, `budget_holds` | UUIDv7 time-ordered audit log and hourly spend buckets and durable reservations |

- **Mechanical CI gate (`cargo xtask gate`):** Enforces `rustfmt`, `clippy -D warnings` (forbidding `unsafe`, `unwrap`/`expect`/`panic`), tracked-file size/allowlist caps (`gate-repo`), kernel/env type boundaries (`gate-types`), `EXPLAIN QUERY PLAN` with `0 SCAN` / `0 OFFSET` / `0 TEMP B-TREE` across every EXPLAIN-audited query in `queries.rs`, unit + cross-boundary E2E suites, and 80,000 kernel property tests.
- **Measured benchmarks:** See [bench/_pin_/v0.md](./bench/_pin_/v0.md).

## WebAssembly policy experiment

Run `rustup target add wasm32-unknown-unknown` and then [`scripts/wasm/check.sh`](scripts/wasm/check.sh) with Node installed. It builds a release [kernel example](crates/latch-kernel/examples/wasm_policy.rs), checks for zero host imports and executes fixed read, destructive-action and money assertions. The script prints the actual module size.

A thin agent runtime could use the kernel for local policy previews before it requests a tool or a sandbox. This experiment has no public policy input ABI. It measures the linked example only. Credentials, current revocation state, reservations, approval proofs and final authorization stay on the Latch host. The experiment adds no Wasm runtime to the daemon.
