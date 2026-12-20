# Latch plan (draft)

Status: draft v5, 2026-12-20. v4 added Owen's power and control decisions
(D6-D9 in SEAM.md); v5 folds in Astra's xhigh review of v4. Companion files:
[SEAM.md](SEAM.md) for everything shared with Browser Relay, and Browser
Relay's `docs/PLAN.md`.

## What latch is

Latch answers one question for every agent call: **may this agent use this
credential, for this, at this price?** Agents never hold keys, OAuth tokens or
logins. Every call is checked against policy, capped, approvable and cuttable.

It must stay a first-class primitive on its own: any agent, IDE, script, CI
runner or VM, with or without Browser Relay. With Relay it also governs a
browser, which reaches the many sites that have no API.

### Alone, locally and remotely

| Where | What runs | What the person does |
|---|---|---|
| One laptop | `latch` with the Keychain; `latch run` and `latch mcp serve` proxy each call | Paste one line; approve with Touch ID |
| Many machines (VMs, CI, desk) | A Hub holds secrets; machines are spokes with no secrets, holding only leases | Pair each machine with a 6-digit code; approve on a phone |
| CI | Runner's own OIDC token is exchanged at the Hub for a lease | Nothing per run |

### Positioning

- Cloudflare `federated_credentials` removes static keys for code inside
  Workers, and the provider's IAM can restrict which resources the role
  reaches. Latch removes static keys on every other machine (once L1 ships)
  and adds per-call policy, spend caps, human approval and instant cut.
- Spend caps are enforced on estimates at admission and settled on actual
  cost (`docs/HUB.md`, budget section). Claims say "capped", not "exact".

## Where it stands (verified 2026-12-20)

- Release v0.2.1 (signed gate approvals, tested Wasm SDK). Brew tap, install
  script, `latch up --install-agent`, and a "paste this into your agent" line.
  macOS binaries ship without an Apple Developer account.
- `crates/latch-kernel`: about 2.4k lines, no I/O, Apache-2.0. Eight proptest
  laws (`tests/proptest_laws.rs`), four cargo-fuzz targets on wire parsers,
  cargo-mutants, one Kani proof (`policy.rs`, verdict combination). The
  nightly workflow runs them and passed (run 50610151237).
- Hub: 6-digit SPAKE2+ pairing, inbound CI OIDC (`hub/oidc.rs`), Ed25519
  leases with DPoP, PQC TLS 1.3, org spend caps, Touch ID and passkey gate
  approvals, revocation in under 100 ms.
- Existing upstream exchange code (`hub/custody_ext.rs:110`) expects a
  bearer-like token and caches by route (`hub/state.rs:584`). L1 replaces
  both for cloud providers.
- `latch mcp serve` filters and gates MCP servers at tool-name granularity.
  **It is not yet safe in front of Browser Relay**: the default stdio mode
  starts a process per call, which loses Relay's session; keep-alive mode
  shares one process per route and retries once after any process error,
  including the 60-second timeout (`pipe/mcp/stdio.rs:338-392`). Relay allows
  120-second handoffs, so a retried `browser_run` could repeat a purchase. L3
  fixes this.
- It forwards only tool name and arguments, so callers' correlation metadata
  (Job Harness ACP tags) is dropped.
- It has no stable agent identity: each ordinary call mints a fresh one-route
  lease signed by the router's own key (`pipe/mcp/call.rs:71-95`). Its events
  are `events/list` and `events/poll` (`mcp_serve.rs:195-228`); Job Harness
  needs a live event stream. L3 fixes both.
- README compares latch with Cloudflare `federated_credentials`
  (uncommitted, on branch `fix/sdk-release-tarball`; README matches `main`).
  Its "Exact decimal caps" row now says caps are enforced on estimates and
  settled on actual cost, matching `docs/HUB.md`.

## Workstreams

Lanes match SEAM.md: A can start now; D, E and F wait for the seam contract.

### L1. OIDC upstream (lane A, start now)

Remove stored cloud keys. Latch holds an identity and exchanges it for
short-lived credentials, the same idea as Cloudflare's binding, for any
machine.

1. Latch signs a short JWT. `iss` = latch issuer URL. `sub` = a **stable**
   grant name (`latch:<hub>:grant:<name>`), so a cloud trust policy does not
   need editing every time a lease renews. `jti` is a fresh unique ID per
   token (RFC 7519). The lease ID goes in its own claim and in the session
   name (AWS `RoleSessionName`), so cloud audit logs show which lease acted.
   `aud` per provider.
2. Issuer discovery: serve `/.well-known/openid-configuration` and a JWKS over
   public HTTPS (AWS requires both). The Hub serves them; a laptop-only latch
   publishes static files (for example on GitHub Pages or an R2 bucket). The
   signing key stays in the Keychain or Hub. It is a new ES256 (P-256) key,
   separate from the Hub's Ed25519 keys: AWS accepts RS256-512 and ES256-512
   OIDC signatures, not EdDSA. Where it lives: the Secure Enclave on a Mac
   that has one (P-256 is the only curve it supports, and the key can never
   be extracted), the Keychain otherwise, and a software key on a Linux
   Hub. Lane A first proves an ad-hoc-signed latch can create and use an
   Enclave key without an Apple Developer account (D3); if it cannot, the
   Keychain is the Mac default. The JWKS can also publish an RS256 key if a
   future provider needs one.
3. Key rotation: publish the next key before using it, keep the old key
   until every token it signed has expired, and test a rotation with a mock
   provider.
4. Exchange: AWS STS `AssumeRoleWithWebIdentity` returns three values (access
   key ID, secret key, session token). Latch signs each forwarded AWS request
   with SigV4; the agent sees none of them. Google Cloud workload identity
   federation next. Anthropic and OpenAI only after reading their federation
   docs; unverified here.
5. Cache key: lease, provider, role, audience and effective scope (a lease
   can cover several routes, `lease.rs:31`). Two agents never share
   credentials. Expire the cache with the lease.
6. Destination limits: each OIDC route lists the services, regions and hosts
   it may reach. Latch strips any credentials the caller sent before signing,
   as Cloudflare does.
7. Revoke: latch stops forwarding at once and refuses new exchanges. The AWS
   session itself lives at least 15 minutes, but only latch holds it. AWS's
   "revoke active sessions" kills **every** older session on the role, so it
   is a separate emergency command (`latch oidc revoke-role-sessions`) that
   says so and asks first, never part of an ordinary revoke.
8. `latch oidc trust aws --role …` prints the trust policy, pinning `iss`,
   `aud` and `sub`. It never edits IAM by itself. Prerequisites the person
   does once: a public HTTPS place for the issuer files, and creating the IAM
   identity provider and role.
9. No raw-token export. Unlike Cloudflare's `oidc_tokens`, latch never hands an
   OIDC token to code.

Done when: an agent under `latch run` reads an S3 object with no AWS key
stored anywhere; revoke stops it at once; tests cover a mock STS and mock S3,
SigV4 signing, key rotation and revoke racing an exchange; one manual
authorized real-AWS smoke test is recorded.

### L2. Custody provider for Relay (lane D/F)

Implements SEAM.md C1, C2, C5: lease identity with proof of possession on
Relay's socket, policy and revoke for login jars and generated passwords per
Identity. Jars stay on the relay host (decision D2); the Hub never exports
secrets.

### L3. Agent sessions and safe MCP passthrough (lane E, first)

Prerequisite for putting latch in front of Relay or any stateful MCP server.
- Session principal (SEAM C0): each `latch mcp serve` session gets its own
  key and a lease delegated to that key, with expiry, reconnect within the
  lease, and revoke. Replaces the per-call lease minted with the router key.
- A persistent connection per authorized agent session, never shared across
  sessions or agents.
- Never retry a call that may have changed something. A lost reply is
  reported as `unknown`, like Relay does.
- No fixed timeout on a whole `browser_run`: Relay's 120 seconds applies to
  each Luau handoff, not the workflow. Time out on silence, report status
  while a person is acting, and support cancellation.
- Forward Relay's event stream concurrently, with cursor recovery after a
  reconnect, using the methods Job Harness reads (`events/stream`).
- Forward caller metadata (Job Harness ACP correlation tags) unchanged. Tags
  correlate; they never grant authority.
- Integration test: drop the reply after the upstream acts; assert no second
  call and an `unknown` result.

### L4. Browser action policy (lane E)

Implements SEAM.md C3.
- One route per Identity (for example `browser-mac-chrome`); route keys allow
  only `[A-Za-z0-9_-]` (`canonical.rs:214`). The origin is a policy field, not
  part of the route key.
- Defaults by consequence: `read` and `navigate` within an already granted
  site are silent; first `submit` or a new site asks once and becomes a
  standing grant; `login` restoring a known session is routine; `pay`,
  `send`, `delete` ask every time; `unknown` becomes a human step.
- Anything uncertain is `unknown`: typing that could auto-submit, a navigation
  to a URL that acts, a Luau script, uploads, redirects across origins.
- Gate approvals are single-use and signed. They bind epoch, ticket, expiry
  and, through site adapters, operation, account, amount and destination.
  Relay revalidates right before dispatch.
- Standing grants name the agent, Identity, origin and consequence class, and
  expire (default 30 days). Visible and revocable in the inbox.
- Site adapters start with the few sites where money moves. Without one, a
  consequential step is a human step, not a guaranteed approval.
- Three policy levels (SEAM C3, D7): `strict`, `default` and `trusted`.
  `trusted` is a scoped, expiring relaxation a person approves for named
  routes and Identities, inside that person's own authority: it can turn off
  gates, denies, hides and caps, and still records receipts. It never
  relaxes latch's invariants (zero-secret spokes, the Hub never exports a
  secret, N=1 OAuth, grants never in env or argv, authority and budget
  intersection in `hop.rs`) or the two safety rules. Raising a level needs a
  person's approval, never an agent's request.

### L5. One approval inbox

Implements SEAM.md C4. Today a Hub passkey approval needs a fresh private link
per request, and Touch ID enrollment needs the Xcode Command Line Tools.
Target: a paired phone gets a notification and approves with a passkey in one
tap, no app install; permission requests and human steps in one list;
standing grants visible and revocable there. A missing login follows one
path: load a synced jar if one exists; otherwise one private notification
opens live sign-in. A passkey sign-in by an agent passkey (Relay R10) is an
inbox item naming agent, Identity, origin and action; approving it allows
exactly one assertion.

### L6. Setup: nothing to configure

- `latch up` detects Browser Relay and offers one MCP entry that includes the
  browser. Running it twice changes nothing.
- Consequence-based default policy, so a new user writes no config.
- Phone approvals need HTTPS the phone trusts and a reachable Hub. Default:
  Tailscale Serve when Tailscale is present; otherwise `latch doctor` says
  exactly what is missing. No silent half-setup.
- Notifications: iOS web push needs the inbox added to the Home Screen and
  permission granted. Pairing does both in the same step. If refused,
  approvals wait in the inbox and the agent tells the person where.
- Headless Linux has no Keychain: secrets are encrypted at rest with a key
  from the service manager's credential store, or held by the Hub.
- Lost-device recovery: revoke the device from any other paired device, or
  with a recovery code shown at first pairing.
- Fresh-VM CI jobs, one each for latch alone, Relay alone, and both together.
  Each fails if a human decision is added beyond: paste one line, pair a
  phone, sign in once, approve the first risky step. (Playbook lesson L002: a
  promise counts only when a check runs it.)

### L7. Assurance

Why Quint over TLA+: the same temporal logic and the same checkers (TLC and
Apalache), plus Quint Connect, which drives the real Rust code from model
traces. Closer to the source of truth means "checked against the code that
runs", and Connect does that natively; TLA+ needs extra tools such as
Modelator for the same, which are less maintained. TLA+ is stronger at
spec-to-spec refinement (one spec implementing another) and machine-checked
proofs (TLAPS); we need neither yet, and Lean through Veil covers proofs if
ever needed.

- Quint models P1, P2, P3 (definitions in SEAM.md), with these corrections:
  - P1: define when revoke takes effect; bytes already sent cannot be
    recalled; the time bound holds only under stated scheduling and network
    assumptions; include refusing token exchange after revoke.
  - P2: a lost ACK after the destination activates makes custody ambiguous.
    Model fencing, durable transfer IDs, recovery and provider-side rotation.
    Separate recoverable possession from active refresh authority.
  - P3: admission uses estimates, settlement uses actual cost (`budget.rs`
    reserve, `store/ledger.rs`). Prove estimates bound charges or state the
    overspend bound. Include window rollover and unresolved dispatched holds.
- Each model states its bounds (agents, leases, steps) beside its claims.
  Liveness needs explicit fairness; TLC for exhaustive finite checks,
  Apalache for bounded symbolic ones.
- Quint Connect: each model action maps to one test-driver call, each model
  variable to one observed field. Counterexamples become regression tests.
- CI: `quint test` and `quint verify` on every PR touching the modelled
  modules; longer runs nightly.
- Kani proofs for all eight kernel laws; Verus where a law must hold with no
  bound (money, attenuation).
- Keep fuzzing, mutants and nightly.

### L8. Docs

- Commit the README comparison on its own branch.
- Keep the "what latch is" sentence identical across README, site and
  AGENT-SETUP.
- Once the pattern above is proven, add an assurance-ladder template to
  `~/dev/project-playbook`: kernel with no I/O, property laws, fuzz targets
  on parsers, mutants, Kani or Verus for the laws, Quint models with Connect
  for protocols, nightly CI, and a fresh-VM first-run test.

### L9. Tool surfaces per job (lane E)

Port's "virtual MCP" pattern (one endpoint per job, exposing only its tools)
is mostly here: `--profile`, `[scopes]` and `--servers` pick the endpoint,
`--compact` keeps tool lists out of context, `hide` and `deny` drop tools,
custody runs each tool as its caller, and `gate` adds the human approval Port
lacks. Two gaps:
- **Argument rules** on any MCP tool or HTTP route: fixed values, allowed
  values and patterns per argument, checked in the kernel before dispatch
  (for example `deploy.env in [test, staging]`). A violation is a `deny`
  with the rule named, never a silent rewrite. Add a kernel law: a call that
  passes its rules is never widened by them.
- **Virtual tools**: a profile can expose a tool under a new name with
  hidden fixed arguments and its own description. The underlying tool stays
  hidden. Receipts record both names.
- Order of checks: expand the virtual tool to the real tool and arguments
  first, then authorize. A caller that supplies a fixed argument is denied,
  not merged. Leaving a tool out of a profile's catalog is not the kernel's
  `Hide` decision, which denies dispatch; both are tested. For HTTP routes,
  query parameters are part of what rules check and what approval digests
  bind. Today `hub/proxy.rs` authorizes the path alone (226-233) and appends
  the query afterwards (490-493).

Done when a `cve-patching` profile exposes only read tools plus `open_pr`,
cannot reach `merge_pull_request`, and a call with a forbidden argument value
is denied with a test.

## Order

1. L1 OIDC upstream now (lane A), in parallel with Relay's lanes B and C.
2. SEAM.md v1 agreed with schemas and fixtures, then L3 before anything puts
   latch in front of Relay.
3. L2, L4, L5, L9.
4. L6 fresh-VM tests as each piece lands.
5. L7 throughout; P1 to P3 after the seam lands.

## Lane A brief (for a parallel thread)

Repository: latch, worktree from `origin/main`. Read AGENTS.md invariants,
`hub/custody_ext.rs`, `hub/state.rs`, `hub/oidc.rs`, this file and SEAM.md.
Own L1 only: issuer discovery, key rotation, STS exchange, SigV4 forwarding,
per-lease cache, revoke refusing exchange, `latch oidc trust aws`. Migrate
the existing exchange path rather than adding a second. Tests: mock STS and
S3, rotation, revoke racing exchange; STS fixtures in AWS's XML response
format; a new ES256 signing key, not the Hub's Ed25519 keys, in the
Secure Enclave if the spike in L1 step 2 passes. Do not touch
MCP, Relay or SEAM.md.
Real AWS only with Owen's authorization. Done-when as in L1.

## Not doing

- Rattle (research preview, unmaintained, x86-64 Linux only) and Bend (a
  rewrite into a young language).
- A raw OIDC token API.
- Claims of "bug-free". The claim is: a small proven core, model-checked
  protocols, and fail-closed everywhere else.
