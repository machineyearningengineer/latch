# Latch and Browser Relay seam (draft v5)

Status: draft v5, 2026-12-20. v4 added decisions D6-D9; v5 folds in Astra's
xhigh review of v4 (D1, D6, D7 and D8 reworded; passkeys rewritten). Owner: the latch
repository. One named seam editor (the seam thread) edits this file; lane
threads propose changes to it and never edit it directly.

**This file explains the seam; it is not the contract.** The contract is
what machines check: the schemas and golden fixtures in `seam/v1/` (see
[Wire](#wire)) and the Quint models P1-P5. If this prose disagrees with
them, they win and this file is fixed.

Latch and Browser Relay are separate primitives. Each must install, run and be
documented on its own. This file defines the only places they touch, so both
can be built in parallel without inventing the interface twice.

- **Latch** answers: may this agent use this credential, for this, at this price?
- **Browser Relay** answers: where does the browser live, and who is driving now?

## Rule: a plug, not a wire

Relay talks to a **custody provider** through one interface. Relay ships a
built-in provider: host profile, OS secret store, its own pairing, viewer
approvals and a built-in consequence policy. When latch is installed and
paired, latch is the provider. Relay's behaviour, tests and protocol are the
same with either provider. Neither repository imports the other's code. A
missing or mismatched provider fails closed.

| Capability | Relay alone | Latch alone | Together |
|---|---|---|---|
| Logins and passwords | Host profile and OS secret store | API keys, OAuth, cloud via OIDC | Latch sets policy and revoke; logins still stay on the relay host |
| Pairing | SPAKE2+ code or QR | SPAKE2+ code | One pairing covers both |
| Asking a person | Relay viewer | Touch ID or phone passkey | One inbox |
| Revoke | Ends the agent's claim on the browser | Cuts every call the lease makes | One revoke cuts both |
| Spend | None | Caps per route and org | Caps on browser `pay` too |

## Shared vocabulary

| Term | Meaning |
|---|---|
| Identity | A named browser (`mac-chrome`, `desk-jobs`) with its own profile, login set and custody scope. One concept in both tools; naming and pinning shipped in relay #25. |
| Login jar | The login state for one site the person selected: its cookies (including partitioned cookies) by default, plus other storage only where a site recipe says which keys hold the login. Never a whole profile directory. |
| Site recipe | Checked-in rules for one supported site: which storage holds the login, which origins it belongs to, how to tell it is logged out. |
| Lease | Latch's signed, attenuated agent grant (Ed25519, DPoP-bound). The agent's identity at the seam. |
| Permission request | "May this happen?" Answered by policy or by a person. |
| Human step | "A person must do this step": sign in, passkey, CAPTCHA, a decision outside scope. |
| Consequence class | `read`, `navigate`, `input`, `submit`, `login`, `pay`, `send`, `delete`, `unknown`. |
| Receipt | Result of one admitted action: `done`, `refused` or `unknown`. |

## Contracts

### C0. Agent identity

Every request names one authenticated agent session, alone or together.
- A session has its own key, generated when it starts. Its grant is
  delegated to that key, expires, survives a reconnect within the grant, and
  is revocable on its own.
- With latch: `latch mcp serve` holds the session key and a lease delegated
  to it (latch PLAN L3).
- Relay alone: `browser-relay grant <agent>` issues a per-agent grant bound
  to a key. Socket roles alone cannot tell apart two agents under one OS
  user.
- ACP tags and session labels are correlation only, never identity.

### C1. Proof and pairing

- When latch is the provider, every request on relay's agent socket carries
  proof of possession of the session key (a DPoP-style signature over the
  request), not just the grant. A copied grant alone is useless.
- Built-in mode adds the same proof to relay's per-agent grants, on top of
  socket roles and OS user isolation.
- Grants never appear in `browser_status`, argv, environment variables or
  logs. Status reports the Identity, the provider and a lease ID only.
- Pairing target: one mechanism, a 6-digit SPAKE2+ code also shown as a QR
  code, replacing manual `cert.pem` exchange. Until the seam lands, relay
  keeps its own QR pairing (today one device per viewer) and lane B extends
  it to several devices.

### C2. Login and password custody

- Jars and generated passwords (relay issue #33) stay on the relay host for
  their Identity (decision D2), encrypted, with the key in the OS secret
  store.
- Export takes cookies for the selected origins, and localStorage, IndexedDB
  or OPFS keys only through a site recipe. Unknown storage is rejected, since
  it can hold tokens or private files. Import accepts a jar only for the
  origins it was exported from. Latch decides who may use them and can revoke; it never receives the
  values.
- Values never enter the agent's context, MCP transcripts, tool arguments,
  logs, argv or audit events. Relay redacts password fields in screenshots
  and accessibility snapshots, and strips tokens from URLs it reports.
- Relay loads a jar into the host browser through CDP. The agent only drives
  that browser.
- Replacing a site's jar is atomic, with rollback to the previous jar.
  Tested: roll back after the site has logged the session out.
- Device-bound (DBSC) cookies and passkeys never move. Rotating OAuth refresh
  tokens are not jars; latch's N=1 rule owns them.
- Every recipient of a jar is a credential custodian: dedicated profile,
  isolated browser process under its own OS user where possible,
  authenticated pairing, narrow extension permissions.
- Cookie scope is domain, path and partition, not just origin. Opaque cookies
  can hold rotating refresh credentials, so sites known to do that need a
  recipe that names which cookies may move. Rollback restores bytes, not a
  session the site has already invalidated.
- Third-party browsers (Relay R6) are an exception to D1's recipients and
  need their own grant: a person approves provider, site and Identity
  together, sees the provider's retention terms, and gets a deletion step.
  Off by default.

### C3. Authorizing browser actions

- Policy is enforced on the relay host for **every** operation: clicks,
  keys, typing, form fills, uploads, navigation, redirects and each step
  inside a Luau `browser_run`. Nothing bypasses it.
- Policy also covers what the page does by itself: relay intercepts
  navigations and requests through CDP's Fetch domain, so a JavaScript-
  triggered POST to a new origin is checked like a click. Today relay
  enforces at the input layer only (`pipe.ts:142-169`). Fetch does not see
  everything: service and shared workers, new targets before they are
  attached, and WebSocket frames need their own handling (auto-attach every
  target; WebSockets limited by origin), and the docs list what stays
  uncovered.
- Before dispatch, relay sends an **action descriptor**: op, Identity, origin,
  URL (tokens stripped), target role and accessible name, field names (never
  values), consequence class, epoch and ticket. When a site adapter applies,
  it adds **adapter evidence**: amount, currency, destination and account,
  read from the page.
- Anything relay cannot classify with confidence is `unknown`, which becomes
  a human step.
- Latch returns `allow`, `gate`, `deny` or `hide`, using standing grants and
  consequence defaults (latch PLAN L4). Built-in mode applies the same
  defaults in relay.
- A `gate` approval is single-use and signed. It always binds the epoch,
  ticket and an expiry, and binds operation, origin, account, amount and
  destination when a **site adapter** can read them. Relay revalidates it
  immediately before dispatch; a changed page, epoch or ticket voids it.
- Standing grants name the agent, Identity, origin and consequence class, and
  expire.
- Browser spend: an adapter's amount is reserved against latch's cap before
  dispatch and settled from the confirmation the adapter reads afterwards.
  An `unknown` outcome keeps the hold until a person reconciles it. The
  adapter re-reads the page immediately before dispatch; a page can still
  change in that gap, which the docs state rather than hide. Without an
  adapter there is no browser spend cap, only the human step.
- Restoring a known login (loading a jar) is routine and separate from
  irreversible actions.
- **Policy levels** (D7), the same names and meaning in both tools:
  `strict` (every guard on, sync locked off, CAPTCHAs go straight to the
  person), `default` (the
  consequence defaults above) and `trusted`.
  `trusted` is a relaxation a person approves for named routes or
  Identities, with an expiry, inside the authority that person already
  holds. It can turn off gates, denies, hides, caps, navigation limits and
  inspect-only handback. Password powers are separate switches, each
  approved on its own: type passwords (on at every level today), copy out
  of password fields, and reveal a password Relay stores for that Identity.
  Revealing a password puts it in the agent's transcript, where it cannot be
  recalled; the approval says so. Forwarding, sync and CAPTCHA handling
  keep their own switches and are not implied by `trusted`.
  Never relaxed at any level: authentication and revoke, a lost reply is
  never replayed, one driver per epoch with ticket checks, receipts, and
  latch's invariants (zero-secret spokes, the Hub never exports a secret,
  N=1 OAuth, grants never in env or argv, an agent's authority and budget
  never exceed its caller's). Only a person raises a level; an agent's
  request to do so is refused.
- Argument rules (latch PLAN L9) apply to browser tools too: for example
  `browser_goto.url` limited to listed origins.
- Without a site adapter, generic clicks and keys cannot prove what they buy.
  Those steps are human steps ("you do this"), never guaranteed transaction
  approval.

### C4. One approval inbox

- Permission requests and human steps share one inbox: Touch ID or passkey
  approval, on a phone or laptop, with no app install.
- A first approval for a new site or agent can become a standing grant that
  the person can see and revoke.
- Missing login: load a synced jar if one exists; otherwise send one private
  notification that opens live sign-in. Never ask twice for the same thing.
- Built-in mode uses relay's viewer and approval socket.

### C5. Revocation and events

- `latch revoke` on a lease, Identity or device makes relay release the agent
  claim, rotate the epoch and stop any share route, within the P1 bound.
- Cutting agent access is different from signing out at the site. "Sign out
  everywhere" for a site is a separate, explicit action.
- Relay sends receipts to latch's audit log: `done`, `refused` and `unknown`
  after a disconnect. Nothing is ever replayed.

### C6. MCP between them

- MCP is the transport, not the governance. Policy, approvals and revoke
  live in latch or relay's built-in rules; events are for watching. MCP plus
  events is enough to carry both.
- When latch fronts relay's MCP server it keeps one persistent connection per
  authorized agent session and never retries a call that may have acted
  (latch PLAN L3). A lost reply is `unknown`.
- No fixed timeout on a whole workflow: relay's 120 seconds is per Luau
  handoff. Status is reported while a person acts; cancellation is
  supported.
- Relay's event stream is forwarded concurrently with calls, with cursor
  recovery after reconnect.

### C7. Job Harness

Job Harness is a third consumer, not a third owner. It starts `latch mcp
serve` per session and pins a browser host. Both tools must:
- pass `ACP_SESSION_TAG` and the `org.job-harness/*` metadata through
  unchanged to relay and into receipts, so operator cards match browser
  events;
- keep the browser event stream (`events/stream`, read by Job Harness
  `crates/harness-cli/src/browser.rs`) and host pin working;
- treat tags as correlation only. ACP permission answers never decide latch
  gates, and a tag never grants authority.

## Wire

JSON over the existing local Unix socket style, versioned `seam/v1`.
Owners before any lane starts: these three files merged to each repository's
`main`; the seam thread owns schemas, fixtures, P5 and the shared pairing
mechanism; lane B owns relay's standalone pairing and recovery; latch owns
its own recovery. Before lanes D, E and F start, the seam editor publishes:
- JSON Schemas and golden fixtures for every message in `seam/v1/` in this
  repository, the only home, run as tests in both repositories. Fixtures
  include messages each side must reject;
- message types generated from those schemas, never written by hand: Rust
  for latch (for example with `typify`), TypeScript for Relay. A schema
  change breaks both builds until both sides follow;
- Relay's pinned copy: Relay vendors `seam/v1/` at a recorded latch commit
  and content hash, and its CI fails if the copy differs from that pin.
  Moving the pin is a reviewed change in Relay;
- decoding at the boundary: each side validates every incoming message
  against the schema before using it, and errors are a closed set of tagged
  variants defined in the schema, so both sides handle the same failures.
  These are patterns, not a framework: neither side adds Effect or a
  similar runtime library for the seam;
- authentication (C1), failure and downgrade rules: version negotiation at
  connect; a mismatch fails closed and tells the person which tool to update;
  no silent fallback from latch to built-in mode;
- cross-provider acceptance tests: the same relay suite passes with the
  built-in provider and with latch.

## Formal models (Quint)

| Model | Owner | Covers |
|---|---|---|
| P1 revoke | latch | Linearization point, buffered bytes, bounded closure under stated assumptions, refusing token exchange after revoke, relay cut through C5 |
| P2 OAuth custody | latch | N=1 refresh authority, fencing, durable transfer IDs, lost ACK, recovery, provider rotation |
| P3 budget | latch | Reservation vs settlement, estimate bound, window rollover, unresolved holds |
| P4 handoff | relay | Epoch, ticket; takeover changes ownership at once but waits for admitted actions before human input; handback grants inspect only; `done`/`refused`/`unknown` receipts; fairness or timeout for liveness |
| P5 login custody | seam | Pairing, membership epochs, device removal, key rotation, stale offline copies, replay, deletion tombstones, concurrent session rotation, logout propagation, the strict sync-off switch, the agent passkey's one-assertion window |

Ordering and race rules (revoke, handoff, one driver per epoch, sync) live
in these models; the prose sections summarise them and point here. Each
model states its bounds. Counterexamples are replayed against real
integration tests with Quint Connect. Bounded checks do not prove arbitrary
sizes or that the Rust code refines the spec; the plans say so where they
make claims.

## Passkeys and WebAuthn

The person chooses where each passkey lives; the plans make the custody of
each choice explicit (Relay R10).
- **Defaults (shipped):** A, Chrome on the machine with the authenticator,
  and B, the site's own approval on the person's device.
- **Platform and hardware keys** (iCloud Keychain, Google Password Manager,
  Windows Hello, security keys) never leave the person's devices. Reach them
  through A or forwarding.
- **A password manager in the Identity's profile** (Bitwarden, 1Password):
  installed and unlocked by the person in that profile, scoped to a vault
  for that Identity. The vault signs; no key is exported. Relay profiles
  start with no extensions (`HANDOFF.md:83`), so this is a deliberate step.
- **Agent passkey (experimental, opt-in):** a separate passkey per Identity
  and site, created by Relay through CDP's virtual authenticator and added to
  the person's account once. Its private key is custody like a password
  (C2): encrypted on the relay host, never sent to the agent, the Hub or a
  third-party browser. Each use is a C4 inbox item naming agent, Identity,
  origin and action. Receipts record only an opaque credential reference,
  RP ID, approval ID and outcome: CDP's `credentialAsserted` event carries
  the private key, so raw CDP traffic never reaches receipts, diagnostics or
  recordings. It stays opt-in until tests show one approval allows exactly
  one assertion (below).
- **Export** (Bitwarden JSON or CLI, FIDO CXF files) discloses the private
  key. It is a one-off migration a person runs, never a routine signing path.
- **Forwarding** to the person's own Chrome through `webAuthenticationProxy`
  and `remoteDesktopClientOverride`: a separate spike, its own switch.
Approval for any agent assertion binds the challenge, RP ID, origin,
account, agent, epoch and expiry. Ceremonies are serialized and the
signature counter persisted. Tests cover concurrent requests, cancellation,
a crash mid-ceremony and revoke. CDP has no single-assertion primitive, so
this is proved by test, and P5 models it.
We do not fork Chromium for WebAuthn, as Executor Browse does.

## Decisions (Owen, 2026-12-20)

- **D1. Login sync: allowed, with a strict off switch.** This changes relay
  issue #20's rule that profiles are never copied; update #20 with the change.
  Sync carries only the logins for sites the person picks, only to the paired
  relay host for that Identity, never whole profiles, never to agents.
  `sync = off` (global or per Identity) is enforced by the relay host, which
  refuses every incoming jar, not only by the extension. Turning it off also
  stops the extension exporting, drops queued transfers, stops restoring
  stored jars and offers to delete them. A strict install can lock it off so
  a later prompt or config change cannot turn it on.
  `browser-relay doctor` and `browser_status` show the setting.
  v5: loading a jar into a third-party browser (Relay R6) is an explicit
  exception, granted per provider, site and Identity (C2), off by default.
- **D2. Where synced logins live: on the relay host, never in the Hub.**
  latch's rule that the Hub never exports secrets stays intact. The extension
  encrypts each jar to that Identity's relay host key. The jar is stored
  encrypted on that host and loaded into the browser locally. The Hub holds
  only policy, membership, epochs and revoke. Before lane F: authenticated
  recipient, proof of possession on the agent socket, atomic replace with
  rollback, and OAuth refresh tokens excluded.
- **D3. No Apple Developer account.** Relay ships like latch already does:
  GitHub release tarballs, a Homebrew tap and an install script, with the
  ad-hoc signature the Rust linker applies. Files fetched by brew formulae
  or `curl` carry no quarantine flag, so Gatekeeper's Developer ID check does
  not block them; macOS still scans them for known malware. A browser
  download would be blocked, so docs never offer one. Cost: no notarized app
  bundle, and the Keychain may ask again after an upgrade.
  Revisit if a native Mac app or signed passkey API is ever needed.
- **D4. Hosted relay route: not now.** Pinned TLS and SSH cover always-on
  hosts.
- **D5. Chrome Web Store: yes.** Pay the one-off $5 developer registration
  when lane F ships the extension, so nobody loads it in developer mode.
- **D6. Match Browser Use per agent.** Fold in: a proxy per Identity,
  attaching to any cloud browser over CDP, standby, passkey choice with an
  opt-in agent passkey, and the forwarding spike (Relay R6, R9, R10).
- **D7. As open as the person wants, within what they hold.** Three policy
  levels (C3). `trusted` is a scoped, expiring relaxation a person approves;
  password powers are separate switches; the safety rules and latch's
  invariants never relax. (v5 narrows v4's "removes every restriction",
  which would have broken latch's invariants.)
- **D8. CAPTCHA: our own, no external services.** Relay avoids challenges
  (clean IP, real Chrome), clicks checkbox challenges itself, and lets the
  agent's own model try a puzzle, all on by default; then the person takes
  over in the viewer (shipped). No paid solving service, ever. Cloud
  providers' built-in solving is off unless the person turns it on for
  that backend.
- **D9. No Chromium fork for stealth.** Real headed Chrome, a small CDP
  footprint and a proxy per Identity; attach a cloud browser for fork-grade
  stealth.
