# Latch plan (draft)

Status: draft v6, 2026-12-20. v4 added Owen's power and control decisions
(D6-D9 in SEAM.md); v5 folded in Astra's xhigh review of v4; v6 folds in
Astra's review of plan readiness. Companion files: [SEAM.md](SEAM.md) for
everything shared with Browser Relay, [LANES.md](LANES.md) for who builds
what and in what order, and Browser Relay's `docs/PLAN.md`.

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
  nightly workflow runs the fuzzers and mutants (run 50610151237). Kani,
  pinned, runs in `assurance.yml`: the kernel's proof and lane M's bounded
  harnesses (`spec/kani`, `cargo xtask kani`). L7 lists what they
  prove and what is only tested.
- Hub: 6-digit SPAKE2+ pairing, inbound CI OIDC (`hub/oidc.rs`), Ed25519
  leases with DPoP, PQC TLS 1.3, org spend caps, Touch ID and passkey gate
  approvals, revocation in under 100 ms.
- OIDC upstream (L1) is built: latch is an ES256 issuer, exchanges with AWS
  STS and Google STS per lease, and signs S3 requests with SigV4 on a
  laptop and on a Hub. The older per-route exchange cache is gone; the
  older GCP `subject_token_env` form still loads and now exchanges per
  lease. Setup: [OIDC.md](OIDC.md). Real-cloud checks are Owen's
  (`scripts/live/oidc-aws.sh`, `scripts/live/oidc-gcp.sh`).
- `latch mcp serve` filters and gates MCP servers at tool-name granularity.
  **It is not yet safe in front of Browser Relay**: the default stdio mode
  starts a process per call, which loses Relay's session, and keep-alive mode
  shares one process per route. A `tools/call` is no longer resent once
  written: a lost reply, including the 60-second timeout, returns an
  `unknown` result (`pipe/mcp/stdio.rs`, `pipe/mcp/http.rs`). Relay allows
  120-second handoffs, so that timeout still cuts long ones short. Serve
  answers requests concurrently: a call that is waiting never holds up the
  next request, and `notifications/cancelled` stops that request (see the
  cancellation entry below). L3 fixes the rest.
- With a `tools/call` it forwards the tool name, the arguments and the one
  `CallerMeta` key, `org.job-harness/acp-session`, when it is a valid
  `CallerTag`; every other `_meta` key is dropped.
- Each `latch mcp serve` session has its own key and a lease delegated to it
  (`pipe/mcp/session.rs`), held over one proven daemon connection
  (`daemon/session.rs`); its direct calls and `eval` run under that lease.
  Durable tasks and `latch mcp call` still mint a lease per call. The
  events of a kept-alive stdio server (SEP-3415) reach the agent as
  `<route>__<event>` through `events/list`, `events/poll` and
  `events/stream`, beside running calls. latch keeps no cursor: a stream that
  ends is opened again from the agent's last one. To policy an event is a
  read-only tool, so `blocked_tools = ["browser_control"]` hides
  `browser.control`. Events of HTTP servers are not forwarded:
  no route needs them (#128).
- A route with `lease_channel = true` starts its command, Browser Relay's
  adapter, with the lease channel on fd 3 and `--lease-fd 3` (SEAM C1). Each
  agent session's adapter has a channel of its own, and no other child gets
  one. The adapter cannot start without its session's lease, so each session
  also lists the route's tools and events from its own adapter, and the route
  must be `keep-alive`. A caller outside a session (`latch mcp list`, `latch
  mcp call`, a gated task resumed after the daemon restarted) has no agent to
  be granted a browser, so it gets none. A request gets a
  signed lease of up to an hour if a person granted the session's agent a
  browser (`latch browser grant`). A grant may cover Identities by a name
  prefix (`jobs-*`); a lease names exact ones. The signing key comes from the master key.
  Revoking the session, or the grant, cuts the leases already issued. An
  adapter latch did not start asks the daemon on `lease.sock`, and gets one
  only from a grant made with `--direct`. Relay cannot use a lease until it is
  paired with latch.
- The README comparison with Cloudflare `federated_credentials` is in #36.
- Each agent session has its own upstream connections: a keep-alive stdio
  process of its own, and an HTTP `Mcp-Session-Id` pinned under its lease,
  started once even when its first calls overlap. The daemon lets go of both
  once the session's last connection closes. Listing and callers outside a
  session still share the default ones. The HTTP pipe's remaining retries (a
  401 refresh, an expired session) happen before the upstream acts.
  `latch mcp call`, discovery and `tasks/get` still open a daemon connection
  per request with a fixed total deadline (`daemon/ipc.rs`).
- Calls time out on silence, not length. Latch asks the upstream for progress
  (`_meta.progressToken`); only progress the upstream reports for that call
  resets the route's `silence_secs` (default 130 s). On a session connection the daemon
  sends a heartbeat every 2 s while requests run, and the session gives up
  after 12 s without one. An agent that asks for progress
  (`_meta.progressToken`) hears the upstream's under its own token, and,
  while its call waits for approval, that it waits and for which gate, every
  10 s.
- An agent's `notifications/cancelled` stops the call it names, with or
  without the daemon: a call waiting at its gate withdraws the gate and never
  runs; one already sent is cancelled upstream (`notifications/cancelled` by
  the id the upstream got, on stdio and HTTP), its outcome audited as
  unknown, and its session goes on.

## Workstreams

Lanes, order and file ownership: [LANES.md](LANES.md).

### L1. OIDC upstream (lane A)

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
   public HTTPS (AWS requires both). Both a laptop-only latch and a Hub
   publish them as static files to a public host (for example GitHub Pages
   or an R2 bucket); the Hub's private endpoint (self-signed, port 8443)
   does not meet AWS's issuer requirements, so discovery is never served
   from it. The signing key stays on the machine that signs. It is a new ES256 (P-256) key,
   separate from the Hub's Ed25519 keys: AWS accepts RS256-512 and ES256-512
   OIDC signatures, not EdDSA. Where it lives: the Secure Enclave on a Mac
   that has one (P-256 is the only curve it supports, and the key can never
   be extracted), otherwise a software key sealed under latch's master key,
   as on a Linux Hub. Lane A proved an ad-hoc-signed latch creates and uses an Enclave
   key without an Apple Developer account (D3) and signs unattended, with
   no Touch ID prompt, so the Enclave is the Mac default (result in
   [OIDC.md](OIDC.md#secure-enclave-result)). It is a separate key from
   the approval key in `presence/enclave.swift`, which requires user
   presence. The JWKS publishes ES256 keys only; an RS256 key would be
   added if a future provider needs one.
3. Key rotation: publish the next key before using it, keep the old key
   until every token it signed has expired, and test a rotation with a mock
   provider.
4. Exchange: AWS STS `AssumeRoleWithWebIdentity` returns three values (access
   key ID, secret key, session token). Latch signs each forwarded AWS request
   with SigV4; the agent sees none of them. Google Cloud workload identity
   federation exchanges at Google's STS and sends the federated token as a
   bearer token (no service-account impersonation). Anthropic and OpenAI
   only after reading their federation docs; unverified here.
5. Cache key: lease, provider, role, audience and effective scope (a lease
   can cover several routes, `lease.rs:31`). Two agents never share
   credentials. Expire the cache with the lease.
6. Destination limits: each OIDC route lists the services, regions and hosts
   it may reach. Before signing, latch drops the credential headers it knows
   (`Authorization`, `Proxy-Authorization`, `Cookie`, API-key headers, and
   on AWS `dpop`, the SigV4 headers it sets, `x-amz-s3session-token` and
   `x-amz-region-set`), with `Connection` and `Transfer-Encoding` (on AWS
   every hop-by-hop header), and refuses presigned `X-Amz-*` query
   parameters on AWS. The full list, and what
   SigV4 covers, is step 5 of the flow in OIDC.md.
7. Request shape: the plan was one authorized-request type in the kernel
   (method, raw path, ordered query, host, allowed headers) shared by
   authorization and signing, with E2 building L9 on it; what was built
   differs, as the end of this item says. AWS routes keep
   the raw path: `canonical.rs:146-153` rejects `//` and strips a trailing
   slash, which can change which S3 object a path names. Policy matches
   path segments without collapsing them, and a path the kernel cannot
   represent unchanged is denied, never rewritten. As built, authorization
   reads the kernel's `RequestFrame`: route, method, canonical path, the
   exact query, the forwarded `AllowedHeaders` and the body, all bound by
   the gate digest (`latch-request-frame-v2`, #62). Dispatch and SigV4
   read the query and headers back from the `AuthorizedHop`, so what was
   approved is what is sent and signed. SigV4 still builds its
   `UpstreamRequest` from those, after any body rewrite. A request either
   would change is refused.
8. Where routes live: OIDC routes work on a laptop-only latch as well as on
   a Hub. Existing GCP OIDC configuration (`subject_token_env`) keeps
   working under the same limits as the `grant` form: an
   `https://<service>.googleapis.com` url, and a `token_endpoint` that is
   omitted, empty, or names `https://sts.googleapis.com/v1/token` (a regional
   STS endpoint is refused; a loopback test route may name a local
   mock). An AWS route needs a `grant`;
   `subject_token_env` is GCP only. There is no automatic migration. A route with OIDC never also uses a stored secret: if both are
   configured, its requests are refused until one is removed, so a
   migration cannot leave a long-lived key in use. A grant name used in `sub` is never reused
   after deletion; a tombstone keeps it reserved.
9. Revoke: latch stops forwarding at once and refuses new exchanges. The AWS
   session itself lives at least 15 minutes, but only latch holds it. AWS's
   "revoke active sessions" kills **every** older session on the role, so it
   is a separate emergency command (`latch oidc revoke-role-sessions`) that
   says so and asks first, never part of an ordinary revoke.
10. `latch oidc trust aws --role …` prints the trust policy, pinning `iss`,
   `aud` and `sub`. It never edits IAM by itself. Prerequisites the person
   does once: a public HTTPS place for the issuer files, and creating the IAM
   identity provider and role.
11. No raw-token export. Unlike Cloudflare's `oidc_tokens`, latch never hands an
   OIDC token to code.

Engineering done: tests cover a mock STS (AWS's XML responses) and mock
S3, SigV4 signing, raw S3 paths, key rotation, revoke racing an exchange and
a local HTTPS issuer; an agent under `latch run` reads a mock S3 object with
no AWS key stored anywhere, and revoke stops it at once. Live check (Owen,
LANES.md): host the issuer, create the IAM provider and role, run the
recorded real-AWS smoke test.

### L2. Custody provider for Relay (lane D1; sync policy F2)

Implements SEAM.md C1, C2, C5 and the latch side of the Action lifecycle:
the provider channel, session leases for both topologies, signed decisions,
revoke push with heartbeat and revocation-log sync, dispatch-intent acks,
receipt intake with de-duplication and `receipt/query`. Jars stay on the
relay host (decision D2); the Hub never exports secrets.

Login sync (F2): a person allows each device a relay host has paired before
that host takes its logins, and removes it with `latch browser revoke
device`. The removal is an entry in the revocation log, so a relay host that
was offline deletes the device's logins when it is back. P5 traces replay
against this (`spec/connect/tests/p5.rs`).

### L3. Agent sessions and safe MCP passthrough (lane E1)

Prerequisite for putting latch in front of Relay or any stateful MCP server.
- Session principal (SEAM C0): each `latch mcp serve` session gets its own
  key and a lease delegated to that key, with expiry, reconnect and revoke.
  A lease lasts 24 hours and is renewed under the same ID when the session
  uses it, even after it lapsed; a revoked one never is. Replaces the
  per-call lease minted with the router key.
- A persistent connection per authorized agent session, never shared across
  sessions or agents.
- Never retry a call that may have changed something. A lost reply is
  reported as `unknown`, like Relay does.
- No fixed timeout on a whole `run_workflow`: Relay's 120 seconds applies to
  each Luau handoff, not the workflow. Time out on silence, report status
  while a person is acting, and support cancellation.
- Forward Relay's event stream concurrently, with cursor recovery after a
  reconnect, using the methods Job Harness reads (`events/stream`).
- Forward caller metadata: only the allowlisted `org.job-harness/*` keys
  defined in `seam/v1/` (SEAM C6), bounded in size. Tags correlate; they
  never grant authority.
- Fronted topology (SEAM C1): when latch starts Relay's adapter, it hands
  the adapter a provider channel on an inherited file descriptor, never
  argv or env.
  The setting SEAM C1 leaves to this lane, which makes a grant eligible for
  the direct path, is the grant's `direct` flag (`latch browser grant
  --direct`): `lease.sock` may then issue it to that grant's agent. A grant
  without it is fronted only.
- The other paths that can lose or repeat a call: `mcp_serve.rs:88-99,
  180-194` serializes input and drops notifications without IDs;
  `daemon/ipc.rs` opens a connection per request with a fixed deadline;
  `pipe/mcp/http.rs` keys sessions by a default client and retries. Each
  gets per-session state, no fixed deadline on a call that may wait for a
  person, and no retry after a call may have acted.
- Tests: two simultaneous sessions never share state; with and without the
  daemon; a long approval; cancellation; event cursor truncation and
  recovery; a process restart; drop the reply after the upstream acts and
  assert no second call and an `unknown` result.

### L4. Browser action policy (lane E2)

Implements SEAM.md C3.
- One route per Identity (for example `browser-mac-chrome`); route keys allow
  only `[A-Za-z0-9_-]` and forbid `__` (`canonical.rs:214-235`). Relay
  rejects `__` in Identity names (lane B1), so `browser-<name>` never
  collides. The origin is a policy field, not part of the route key.
- Defaults by consequence: SEAM C3's policy matrix, the same table Relay's
  built-in provider uses. S2 publishes it as test vectors both sides run.
- Anything uncertain is `unknown`: typing that could auto-submit, a navigation
  to a URL that acts, uploads, redirects across origins. A Luau script is
  not a decision of its own; each operation inside it is authorized.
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
  intersection in `hop.rs`) or the safety rules in SEAM C3. Raising a level
  needs a person's approval, never an agent's request.

  As built, the decision itself: `latch_kernel::browser::decide` (pure,
  no I/O) passes all of S2's `policy-matrix.json` vectors. A class grant
  counts only at `default`, and covers only its own class: leave to open
  pages on a site is not leave to type there. At `strict` only a site with a
  grant, of any class, opens anything.
  Latch's side is `browser/policy.rs` over `store/browser.rs`: standing
  grants (30 days, per agent, Identity, origin and class), a person's
  expiring relaxations by Identity or route, each Identity's base level,
  and gates. `decide` returns the signed seam `decision` and records any
  gate first; `answer` settles a gate at most once, never approving a
  human step, and records the grant in the same transaction when the
  person keeps "remember", deriving it from the approved gate row. Gates
  record their session lease, and revoking a lease closes its gates.
  `approval` signs the recorded answer, single-use, binding epoch, ticket,
  expiry and adapter evidence.
  `latch-seam` stays a test-only dependency, so every decision and
  approval the tests produce is opened and checked with it. N lists and
  revokes grants. D1 carries the messages: `browser/provider/decisions.rs` holds one
  write transaction across the lease check, `decide` and the entry in
  `browser_decisions`, and a revoke closes a lease's gates in another, so no
  gate is recorded after the revoke that should have closed it.

### L5. One approval inbox (lane N)

Implements SEAM.md C4. Built: a device pairs to the Hub's inbox page with
SEAM's SPAKE2+ code, signs every request with its own key, lists waiting
permission requests, and approves with one passkey ceremony bound to the
gate's digest ([HUB.md](HUB.md#approval-inbox)), and gets one encrypted Web
Push per new request that carries only its ID. Lane E2's browser gates and
human steps join the list, approved by a passkey challenge over the whole
gate, and standing grants are listed and revoked there. Answers are recorded
in the store, and D1 signs and sends them to the relay host that asked. An
agent-passkey sign-in (I2) is an item too: `browser/provider/passkey.rs` takes
`passkey_request`, asks every time and answers with `passkey_approval`, which
says whether the person passed Touch ID or a passkey. Touch ID enrollment still needs the Xcode Command Line Tools.
Target: a paired phone gets a notification and approves with a passkey in one
tap, no app install; permission requests and human steps in one list;
standing grants visible and revocable there. A missing login follows one
path: load a synced jar if one exists; otherwise one private notification
opens live sign-in. A passkey sign-in by an agent passkey (Relay R10) is an
inbox item naming agent, Identity, origin and action; approving it allows
exactly one assertion.

### L6. Setup: nothing to configure (lane U)

Built: `latch up --setup` ([INSTALL.md](INSTALL.md#set-up-a-machine))
installs the service, gives each agent one MCP server, serves the inbox from
the daemon through Tailscale Serve and pairs a phone; `latch doctor` names what
is missing; a recovery code replaces a lost phone; and `scripts/test-setup.sh`
runs it on a fresh machine and fails on a fifth decision. With Browser Relay
installed the same command puts it behind latch (`cli/relay.rs`), through
`browser-relay up --latch`.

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
  with a recovery code shown when the passkey is created.
- Fresh-VM CI jobs for latch alone and both together (Relay alone is lane
  B2). Each fails if a human decision is added beyond: paste one line, pair
  a phone, sign in once, approve the first risky step. CI uses a software
  authenticator and a mock push service; the real phone is a live check.
  (Playbook lesson L002: a promise counts only when a check runs it.)

### L7. Assurance (lane M)

Why Quint over TLA+: the same temporal logic and the same checkers (TLC and
Apalache), plus Quint Connect, which drives the real Rust code from model
traces. Closer to the source of truth means "checked against the code that
runs", and Connect does that natively; TLA+ needs extra tools such as
Modelator for the same, which are less maintained. TLA+ is stronger at
spec-to-spec refinement (one spec implementing another) and machine-checked
proofs (TLAPS); we need neither yet, and Lean through Veil covers proofs if
ever needed.

- Quint models P1, P2, P3 (definitions in SEAM.md), each with the five
  requirements in SEAM's Formal models section, written before D1 so they
  can govern it, with these corrections:
  - P1: define when revoke takes effect; bytes already sent cannot be
    recalled; the time bound holds only while the provider channel is up,
    with SEAM C5's heartbeat bound under a partition; include refusing token
    exchange after revoke.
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
- Kani proofs of the kernel laws, each within the bounds in
  `spec/kani/README.md`, with exhaustive tests and mutants. No law is proven
  without a bound: Verus was planned for money and attenuation and dropped.
  - Proven: fail-closed needs (2), canonical paths (3), traversal (4), tool ID
    wire names (5) and the hop witness (7).
  - Proven in part. Intersection (1): for two policies of one layer each, it is
    commutative and idempotent and never more permissive in verdict or cap.
    Attenuation (6): for one caveat and no needs, with a root that grants all
    routes and a caveat that grants none; and the wire codec for chains that
    name no route. Money (8): a currency matches
    itself and no other.
  - Only tested: that intersection is associative, and policies of more than
    one layer; encoding, decoding or verifying a chain that names a route; that
    a formatted amount parses back to itself; what one HTTP rule decides. #172 tracks these.
- Keep fuzzing, mutants and nightly.

### L8. Docs

- Each lane updates the docs its change makes stale (LANES.md rule).
- Keep the "what latch is" sentence identical across README, site and
  AGENT-SETUP.
- Once the pattern above is proven, add an assurance-ladder template to
  `~/dev/project-playbook`: kernel with no I/O, property laws, fuzz targets
  on parsers, mutants, Kani for the laws, Quint models with Connect
  for protocols, nightly CI, and a fresh-VM first-run test.

### L9. Tool surfaces per job (lane E2)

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
  bind. Approval digests bind the query and forwarded headers since #62.
- **Built in the kernel** (`argument.rs`): `PolicyLayer::argument_rules`,
  applied by `authorize_hop` before a gate opens, for MCP arguments and HTTP
  query parameters. The law is `law_argument_rules_never_widen`. HTTP bodies
  are not read. A Hub route sets them in `hub.toml` (query parameters
  only), a laptop route in `config.toml`.
- **Virtual tools are built** (`mcp_serve/surface.rs`): a profile's
  `read_only_tools` and `virtual_tools`, expanded by `mcp serve` before the
  call is authorized. `virtual_tools_e2e.rs` is the `cve-patching` test below.

Done when a `cve-patching` profile exposes only read tools plus `open_pr`,
cannot reach `merge_pull_request`, and a call with a forbidden argument value
is denied with a test.

## Order and lanes

[LANES.md](LANES.md) is the only order: lanes A, E1, E2, M, N, D1, F2 and U
here; S1-S3 own the contract. Lane A's brief is its row there plus L1.

## Not doing

- Rattle (research preview, unmaintained, x86-64 Linux only) and Bend (a
  rewrite into a young language).
- A raw OIDC token API.
- Claims of "bug-free". The claim is: a small proven core, model-checked
  protocols, and fail-closed everywhere else.
