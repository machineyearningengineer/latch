# Lanes: who builds what, in what order (v6)

Status: v6, 2026-12-20. This is the only order and ownership list for latch
and Browser Relay. [PLAN.md](PLAN.md), Relay's `docs/PLAN.md` and
[SEAM.md](SEAM.md) say what to build; this file says which thread builds it,
when it may start, which files it owns and when it is done. If a plan's
wording about order disagrees with this file, this file wins.

## Rules for every lane

- One lane is one thread, one repository and one worktree from
  `origin/main`. A row that names a second repository allows exactly the
  listed follow-up PR there, from its own worktree.
- Before starting, read the repository's AGENTS.md, this file, SEAM.md and
  the plan sections named in the row.
- **Done means engineering done:** the row's acceptance runs in CI with
  mocks, software authenticators, synthetic sites, disposable profiles and
  isolated HTTPS. Useful existing harnesses: latch
  `crates/latch/tests/presence_e2e.rs` (software authenticator) and Relay
  `scripts/test-https.sh` (isolated HTTPS origin and trust store). Live
  checks are listed separately below; they never block a lane's merge, and
  the lane leaves each one ready as a script plus a short instruction.
- A lane edits only the files its row owns. Files shared between lanes are
  in the table at the end, with the lane that integrates them.
- Contract changes (`seam/v1/`, SEAM.md) go through lane S. Other lanes open
  an issue or a PR against S's branch; they never edit the contract
  themselves.
- A change to modelled behaviour updates the Quint model, its adapter and
  its tests in the same PR (SEAM.md, Formal models).
- A lane installs and pins the tools it needs (Quint, Apalache, typify,
  cargo-fuzz) through repository scripts, not by hand.
- A lane updates the docs its change makes stale, in the same PR.
- "Starts after X" means X's PRs are merged to `origin/main`, not just
  open. A lane branches from `origin/main` after that merge.
- H2 and I1 may start before G is finished (2026-12-23), on the parts that need
  nothing of G's: H2 on `backends/` (R6), I1 on `doctor`, the docs and the
  feasibility tests. Anything in G's files waits for G's host wiring.
- CI machines are shared by every lane and both repositories. A batch of
  experiments runs at most four jobs at once (`max-parallel`), so pull requests
  don't queue behind it.
- A lane merges its own PR (merge commit, not squash) once CI is green and no
  reported P0 or P1 is open. The lane checks its own fixes; no outside review
  is required (Owen, 2026-12-22, replacing the review rule of 2026-12-21).
  Stacked PRs merge bottom-up. Owen still merges anything that publishes or
  spends.
- P2, P5 and P6 run on a PR only when it changes a path they list. If the PR
  changes a listed path, wait for its check to appear and pass. If it does
  not, a check that did not run does not hold up a merge. `weekly.yml` runs
  all three on main.
- Relay's #15 approval flake is fixed (Relay #40). Every CI failure blocks. A
  macOS job that GitHub cancels before it gets a runner has not passed: rerun
  it. latch's main reruns its own, up to ten attempts for its newest commit
  (`retry-main-mac.yml`). latch pull requests run only the tests on an Intel
  Mac; main runs the whole gate on Apple Silicon, on its newest commit once
  GitHub has a machine free, and `weekly.yml` runs clippy and the MSRV check
  there. **A lane that changes macOS-only code runs `cargo xtask clippy` on a
  Mac before it merges**, and a lane whose merge fails on main fixes it before
  anything else.
- Work outside the lanes that touches a running lane's files is agreed with
  that lane first. latch #56 landed in E1's files while #47 was open and left
  it in conflict; Relay #59 renamed tools that Job Harness calls by name.
- A lane that renames or removes something another repository calls updates
  that caller first, or keeps the old name working.
- On Owen's Mac, a lane never launches a local browser, fresh-install test
  or fake-HOME test; those run in Linux CI or a container. Any Chrome a test
  launches on macOS passes `--use-mock-keychain` (`--password-store=basic`
  on Linux).
- Don't ask Owen (Owen, 2026-12-23). A lane decides what the plans leave open,
  asks the coordinator thread when a choice crosses lanes, and uses the
  default under "Still Owen's" for the rest. A lane that would need money, a
  publication or a real account leaves that step ready and finishes without it.

## Order

```text
Stage 0  latch #36 and Relay #38 (merged 2026-12-21)
Stage 1  A   B1   C   S1   J   X                    (all parallel)
Stage 2  H1 (after B1)   E1, S2, M (after S1)
Stage 3  G (after H1, S2, J)   E2 (after E1 + A's request type)
         N (after E1, S2)   S3 (after S2)
Stage 4  D1 (after E2, N)   D2 (after G; final run needs D1)   D3 (after D2)
         B2 (after G)   H2 (after G)   I1 (after G)
Stage 5  I2 (after I1 passes, N, D2)   F1 (after B2, D2, S3)
         F2 (after D1, S3)   U (after D1, D2, B2)
Stage 6  Live checks
```

## Lane register

| Lane | Repo | Starts after | Owns | Delivers | Engineering done |
|---|---|---|---|---|---|
| **A** OIDC upstream | latch | Stage 0 | New issuer and AWS signing modules; `hub/custody_ext.rs`; exchange cache in `hub/state.rs`; signing hook in `hub/proxy.rs`; new `crates/latch-kernel/src/request.rs` | PLAN L1. First PR: the shared authorized-request type (method, raw path, ordered query, host, allowed headers) that E2 builds on | L1's tests with mock STS, mock S3 and a local HTTPS issuer; written Enclave result: unattended signing with no prompt, or Keychain as the Mac default |
| **B1** Relay install | browser-relay; homebrew-tap PR | Stage 0 | Release workflow, `scripts/package.sh`, install script, `up` and `doctor` in `cli.ts`, Identity provisioning, multi-device QR pairing in `view.ts` and `auth/` | Relay PLAN R1, R2 and R8, except the items for B2 and G | Fresh-VM CI: install from a locally built tarball, pair a software device, sign in once on a synthetic site; offline pin fails closed; Identity names reject `__` |
| **C** P4 and actor tests | browser-relay | Stage 0 | New `spec/p4/`, its Quint Connect adapter, socket fuzz target, actor property tests | Relay PLAN R7, except #15 | Bounded P4 checks and trace replay against the Rust actor in CI; mismatches filed as issues, production code unchanged |
| **S1** Contract bootstrap | latch; Relay pin PR | Stage 0 | `seam/`, `scripts/seam/` (pinned TypeScript generators), `xtask` seam commands, gate hook and root allowlist, the `seam/v1/rust` workspace member, `docs/SEAM.md`, `docs/LANES.md`; Relay `seam.lock`, vendored copy and a new `.github/workflows/seam.yml` (not `scripts/package.sh`) | SEAM Wire: codegen spike, schema profile, signed envelope, handshake, session lease, descriptor variants, decisions, receipts, errors; fixtures including rejects; export and pin; licence files | Fixtures run in both repositories' CI; Relay CI fails on a changed vendored byte |
| **S2** Provider contract | latch; Relay PR | S1 | As S1, plus Relay's shared acceptance suite and TypeScript reference provider under its test tree | Provider channel, dispatch intent, receipt ack and query, heartbeat and revoke messages; shared SPAKE2+ pairing contract; P6 action-lifecycle model | Relay's shared suite passes against the reference provider; P6 bounded checks pass; packaged validators pass without either source checkout (added to `scripts/package.sh` after B1 lands) |
| **S3** Sync contract | latch | S2 | As S1 | P5 model; extension-to-host messages; site recipe schema | P5 bounded checks; fixtures for sync messages and recipes |
| **J** Approval flake #15 | browser-relay | Stage 0 | `approval.test.ts` and whatever the root cause needs (see shared files for `auth/`) | Root cause written on #15, then the fix | 20 consecutive green CI runs |
| **X** Forwarding spike | browser-relay | Stage 0 | `docs/spikes/webauthn-forwarding.md` and a throwaway branch | Relay PLAN R10, forwarding | Written result from a disposable Linux Chrome with the policy file and a software authenticator, with its success criteria. A negative result is a valid finish |
| **H1** Transport split | browser-relay | B1 | `pipe.ts`, new transport module | `pipe.ts` split into transport (pipe or WebSocket) and browser lifecycle; no behaviour change | All existing tests pass; the transport interface is documented |
| **E1** Agent sessions | latch | S1 | `mcp_serve.rs`, `pipe/mcp/*`, `daemon/ipc.rs` | PLAN L3, including its extra paths and the metadata allowlist | L3's listed tests, including reply loss, restart and long approvals |
| **M** Assurance | latch | S1 | `spec/p1..p3/`; moving OAuth tokens between machines: `custody/moving.rs`, `store/custody_moves.rs`, `hub/custody_sync*.rs`, `local_clone.rs`, `peer_transfer.rs`; Kani harnesses, project-playbook template | PLAN L7 and L8's playbook template | Bounded P1–P3 checks and Connect replay in CI; Kani proofs of the kernel laws, as far as PLAN L7 lists them |
| **G** Built-in provider | browser-relay | H1, S2, J | `cdp.ts`, Fetch interception module (sole owner), policy module, durable operation log, password store, built-in grants and handshake in `src/main.rs` | Relay PLAN R3 and R4's built-in half; SEAM C3 and lifecycle in built-in mode | S2's shared suite passes against the built-in provider; #33 synthetic signup and refill; leak checks on every output surface |
| **E2** Browser policy and tool rules | latch | E1, A's request type | Kernel `policy.rs`, authorization in `hub/proxy.rs` and `pipe/http_proxy/mod.rs` | PLAN L4 and L9 | L9's done-when; S2's policy-matrix vectors pass |
| **N** Approval inbox | latch | E1, S2 | Hub inbox, web push and approval page | PLAN L5 | Inbox end-to-end with a software authenticator and mock push; standing grants listed and revocable |
| **D1** Latch provider | latch | E2, N | Provider channel server, decisions, revoke push, receipt intake | PLAN L2 | S2 fixtures; latch's side of the shared suite |
| **D2** Relay seam client | browser-relay | G (final run needs D1) | Provider client, capability negotiation | Relay PLAN R4's seam client | Shared suite passes against built-in, reference and real latch, with latch built from the pinned commit in CI; SEAM's nightly compatibility job runs in both repositories |
| **D3** Job Harness | job-harness | D2 | `crates/harness-cli/src/browser.rs` and its tests | SEAM C7 | A real `jh browser mcp` and watch test on a disposable Identity, built-in and with latch |
| **B2** Relay acceptance | browser-relay | G | Fresh-VM test, upgrade path | First risky-step approval, multi-device migration, idle upgrade | Relay-alone fresh-VM CI passes the full promise: paste one line, pair, sign in once, approve the first risky step |
| **H2** Backends and reach | browser-relay | G | New `backends/`, proxy settings, detection suite | Relay PLAN R6 and R9 | Mock Kernel, Browserbase and Browser Use APIs; a borrowed disposable Chrome over CDP WebSocket; stop-what-we-created tests; CAPTCHA steps 2–3 against providers' published test site keys; a nightly detection score recorded |
| **I1** Passkey choice and gate | browser-relay | G | `doctor` checks, passkey docs, feasibility tests | Relay PLAN R10: password manager in the profile; agent-passkey feasibility gate | Written result. If positive: the mechanism plus adversarial tests. If negative: the agent passkey stays off and the docs say why |
| **I2** Agent passkey | browser-relay | I1 positive, N, D2 | Agent-passkey custody and ceremony | Relay PLAN R10, agent passkey | The single-assertion tests in SEAM Passkeys pass |
| **F1** Login sync, Relay | browser-relay | B2, D2, S3 | Extension, host import, recipes | Relay PLAN R5. First milestone: atomic replace with rollback | Unpacked test extension, disposable sites, storage parity per type, rollback after logout, offline queue, strict off |
| **F2** Login sync, latch | latch | D1, S3 | Sync policy, membership epochs | Device removal and revoke propagated to the relay host | P5 traces replayed against latch |
| **U** Combined setup | latch | D1, D2, B2 | `latch up` and `doctor`, fresh-VM jobs | PLAN L6 | Fresh-VM CI for latch alone and for both together |

## Lane notes

- **A.** Read AGENTS.md invariants, `hub/custody_ext.rs`, `hub/state.rs` and
  `hub/oidc.rs` first. Migrate the existing exchange path rather than adding
  a second. Do not touch MCP, Relay or SEAM.md. STS fixtures use AWS's XML
  response format.
- **B1.** Read DESIGN.md, PROTOCOL.md, INSTALL.md and SECURITY.md first.
  Defer the shared SPAKE2+ mechanism to S2. Coordinate with C before
  changing actor behaviour.
- **C.** Read PROTOCOL.md, HANDOFF.md and the actor in `src/main.rs` (about
  lines 366-398 and 510) first. Model current behaviour. Hand B1, or G
  after it starts, any change the model shows is needed.
- **J.** Write the root cause on #15 before changing code. If it lies in
  `auth/`, land the fix before B1's pairing changes there, or rebase onto
  them.

## Live checks (Owen)

Each lane leaves these ready as a script plus a short instruction. They are
not part of engineering done.

| Lane | Check |
|---|---|
| A | Host the issuer files publicly; create the IAM identity provider and role from `latch oidc trust aws`; run the recorded S3 smoke test. Allow the Enclave key once if macOS asks. Confirm Google Cloud accepts the exchange request #40 changed. |
| B1, B2 | Sign in once on the desk browser's Identity; one real desk run through it; pair a real phone; allow notifications from the Home Screen on iOS. The desk keeps its own browser by default; `mac-chrome` is opt-in only (Owen, 2026-12-21, henny-linux#61). Logins reach the desk browser through F1's login sync. |
| B1 | Publish the first Relay release and the tap update. Update Job Harness before Relay on every machine: Relay #59 renamed the tools its CAPTCHA guard matches. |
| SDK | On npmjs.com, add a trusted publisher to `@machineyearningengineer/latch-kernel`: repository `machineyearningengineer/latch`, workflow `release.yml`, no environment. Then run the Release workflow on `main`. |
| H2 | Optional: provider accounts, keys and billing limits for live cloud-browser tests; a proxy provider; Cloudflare signed-agent registration. |
| X, I1, I2 | Set the forwarding policy on the Mac; enrol a real passkey; unlock a password manager in an Identity's profile. |
| F1 | Chrome Web Store registration ($5, D5), publication and review; consent before using a real site's login in tests. |
| E2, G | Name the first real sites for a payment adapter. Until then, `pay` on a real site is a human step, which works without one. |

## Still Owen's

None of these holds up a lane. Until Owen says otherwise:

- **Payment adapters on real sites:** none. `pay` stays a human step.
- **Cloud browser providers:** mocks only, nothing spent.
- **First public Relay release and the Web Store extension:** not published.
  Both install from a checkout or an unpacked build.

Decided in v6, so lanes do not wait: shared contract files (`seam/v1/`
schemas, fixtures and generated code) are licensed MIT OR Apache-2.0, so
Relay (MIT) and latch (AGPL application, Apache kernel) can both vendor
them. Owen can override.

## Shared files

| Files | Lanes | Rule |
|---|---|---|
| latch `hub/proxy.rs`, `pipe/http_proxy/mod.rs` | A, E2 | A lands the request type and signing hook first; E2 builds authorization on it. |
| latch kernel `hop.rs`, `policy.rs` | E2, M | E2 changes behaviour; M adds proofs in follow-up PRs. |
| latch `hub/state.rs`, `hub/server.rs`, daemon IPC, revoke paths | A, D1, E1, N | A owns the exchange cache; E1 owns sessions and IPC; D1 owns the provider channel; N owns the inbox. One owner per module, and integration changes go in order. |
| Relay `src/main.rs`, `protocol.ts`, `client.ts`, `sdk.ts`, Luau runner | B1, C, D2, G | C owns the test adapter; G owns agent admission and the handshake; D2 adds the provider client; B1 touches only CLI wiring. |
| Relay `pipe.ts`, `cdp.ts`, browser lifecycle, Fetch handlers | H1, G, H2, I1, F1 | H1 lands the split first. G is the only owner of Fetch interception, and other lanes add handlers through its extension point. |
| Relay `view.ts`, `viewer.ts`, `viewer.html`, `auth/` | B1, J, G, D2, I1 | B1 owns device pairing; J changes only what #15's root cause needs and lands first or rebases; G and D2 share the approval interface defined by S2. |
| Relay `cli.ts`, `scripts/package.sh`, CI, install tests | B1, S1, S2, G, H2, I1, F1 | B1 sets up packaging and its extension points before later lanes add to it. S1 uses its own workflow file and does not touch `package.sh`; S2 adds the packaged-validator check after B1. |
| `seam/v1/`, Relay's pin, fixtures, models | S1–S3, C, M, D1, D2, F1 | S owns the export and pin. P1–P3: M. P4: C. P5 and P6: S. |
