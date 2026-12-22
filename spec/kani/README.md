# Kani proofs of the kernel laws

`latch-kani` states as Kani harnesses the eight laws that
`crates/latch-kernel/tests/proptest_laws.rs` samples. Proptest checks
10,000 random cases per law; Kani checks every case within the bounds below.
The harnesses call only the kernel's public API, so a harness that verifies
proves the shipped code within its bounds. A law is proven only once every
one of its harnesses has verified in CI; [Status](#status) records which
have, with the run.

```sh
cargo xtask kani setup                 # once: installs the pinned Kani
cargo xtask kani                       # every harness except the known-failing ones
cargo xtask kani --law 6               # one law's harnesses
cargo xtask kani harnesses             # the harnesses CI gives a job each, as JSON
cargo xtask kani --harness law3_path::law3_canonical_path_idempotent_and_safe
cargo xtask kani --kernel              # latch-kernel's own harnesses (policy.rs)
```

`cargo xtask kani` reads Kani's output harness by harness, because Kani 0.68
exits 0 in cases that prove nothing. It fails unless each harness it asked
for is verified, checked at least one property (a body that never runs
checks none and still passes), and satisfied every `kani::cover!`, with at
least one. Kani also reports success when every assertion is unreachable,
so `cargo xtask kani` reads the per-check results Kani exports
(`--export-json`) and requires every `assert!` and cover in the harness's
own law module to have been reached and to have held; division and overflow
checks Kani adds there may be unreachable but may not fail. Each law harness has a cover after its assumptions, so
assumptions that rule out every input fail the proof instead of passing it
vacuously, and covers for the cases worth reaching: a valid path other than
`/` (law 3), an attack after a non-root prefix (law 4), a route key ending
in `_` (law 5), both a widening and a narrowing caveat where the routes allow
one (law 6), every verdict (law 7), a fractional amount (law 8). Every
harness in `REQUIRED` (`xtask/src/kani.rs`) must exist, so deleting or
renaming one fails too.

The `kani` check passes only if every listed harness's own job succeeded,
in its latest attempt.
CI runs `--kernel` and every harness in `.github/workflows/assurance.yml`,
one job per harness with a whole runner and up to 5.5 hours each, at most 6
at once. It runs when `crates/latch-kernel`, `spec/kani`,
`xtask/src/kani.rs` or the workflow change, and every night, which catches
a dependency change in the lockfile; a failed nightly run opens or comments
on the `Scheduled assurance failed` issue. `nightly.yml` no longer runs Kani.

## What the proofs assume

Kani cannot finish on Ed25519 or BLAKE3, so harnesses that reach them replace
both with ideal models (`src/ideal.rs`):

- **Signatures are unforgeable.** Only a signature produced by `sign` for that
  key and that message verifies. Signing is deterministic, as in Ed25519;
  each new signature is 64 arbitrary bytes, distinct from every earlier one,
  and verification compares all 64.
- **BLAKE3 has no collisions.** Equal streams give equal digests; distinct
  streams give distinct digests. Each new digest is 32 arbitrary bytes,
  distinct from every earlier one.

Because no output byte is fixed, a codec or witness that drops or rewrites
a signature or digest byte fails the proofs.

Nothing else is stubbed. The stubs compare messages and hashed streams with
`memcmp`, which gets its own unwind bound per law (`MEMCMP_BOUNDS` in
`xtask/src/kani.rs`), set just above the longest comparison: a bound that is
too small fails the proof, it never passes it. No proof here covers the curve arithmetic, the hash
function, or a chain of real signatures; the proptests and the
`ed25519-dalek` and `blake3` test suites cover those.

## Laws and bounds

| Law | Harness | Bounds | Stubs |
| --- | --- | --- | --- |
| 1 OBO intersection | `law1_commutative_and_idempotent`, `law1_associative`, `law1_narrowing` | one-layer policies of 2 rules (1 for associativity) over routes `{a, b}`, paths `{/, /p, /p/q, /q}`, tools `{t, tu, u}`, one blocked tool, no need or one, any `Option<u64>` cap; a rule on route `z` stands for an absent rule. The harnesses state the algebra as equality of the composed `Policy`, so verdicts, caps and `content_hash` agree too. Narrowing: any HTTP or MCP target over those alphabets; the context is empty or three needs, `z` with `x` or the unused `v` and `y` or the unused `w`, so it stands for any subset of `{x, y}` but always has three members | none |
| 2 Fail-closed need | `law2_fail_closed_need` | missing need: any 1–3 byte ASCII string; the context is empty or holds one other need of 1–3 bytes; the target is any HTTP or MCP request over the alphabets in `src/sym.rs` | both |
| 3 Canonical path | `law3_canonical_path_idempotent_and_safe` | any 1–5 byte ASCII input, not only valid paths; every input in the proptest's valid grammar parses to itself; accepted paths hold no empty, `.` or `..` segment and no `\`, `?`, `#`, control byte or space | none |
| 4 Traversal | `law4_dotdot` … `law4_space`, one per attack | any valid 1–3 byte prefix with each of the 16 attack strings | none |
| 5 Tool ID wire | `law5_tool_id_wire_bijective`, `law5_tool_id_wire_parse_inverse` | route key and tool name: any 1–3 byte ASCII string; parsing must agree with the grammar written in the harness, so every valid key, including one that ends in `_` (issue #52), takes part; the converse: any 1–8 byte ASCII wire name that parses | none |
| 6 Attenuation | `law6_widening_*` (9 scope pairs), `law6_codec_round_trip`, `law6_stripped_caveat_refused`, `law6_tampered_signature_refused`, `law6_revoked_root_refused` | any `u64` expiries after the check time, any `Option<u64>` budgets, either read-only flag; widening over 9 root/caveat scope pairs (where the caveat's routes reach beyond the root's, every caveat must be refused, one that widens only routes included) (`All`, subsets of `{a, b}`, disjoint, to empty), the rest over `{a, b}` to `{a}`, which `law6_widening_ab_to_a` checks verifies untouched; fixed distinct keys; any non-zero change to any one signature byte. Whether each scope pair narrows is written by hand, not computed by the kernel | both |
| 7 Hop witness | `law7_witness_soundness_without_obo`, `law7_witness_soundness_with_obo` | policy and OBO policy of one layer and one rule over the alphabets of law 1; any HTTP or MCP target over them; the context is empty or three needs, `z` with `x` or the unused `v` and `y` or the unused `w`, so it stands for any subset of `{x, y}` but always has three members, and covers require `Allow` and `Gate` under the empty context and every verdict; any 2-byte payload; any wrong proof | both |
| 8 Money | `law8_money_decimal_parse_format_exact` | amounts below 1,000 units (`10^9` micros); currencies of 3–4 uppercase letters | none |

## Status

A law counts as proven when each of its harnesses has verified in an
`assurance.yml` run, through the checks above. A harness that cannot finish
on a hosted runner is listed here as not proven, with its issue.

| Law | Status |
| --- | --- |
| 1–8 | Not yet proven: no law harness has finished in CI. The per-harness jobs take hours each on hosted runners; this table is filled in from the first complete run. |
| kernel `policy.rs` | Verified in every run (about one minute). |

## Known failing

`cargo xtask kani` skips the harnesses in `KNOWN_FAILING` (`xtask/src/kani.rs`):
a harness that states a law the kernel does not satisfy yet, with the issue
that tracks the fix. The list is empty. The lane that fixes such a law
deletes its entry in the same PR.

## Gaps

- Law 8 is bounded: Kani unrolls `core::fmt`'s digit loop and does not finish
  on the whole `u64` range. PLAN L7 puts the unbounded money and attenuation
  laws in Verus.
- Every bound in the table is a bound: a bug that needs a longer string, more
  rules or more layers is outside these proofs. Inputs have fixed shapes
  (always one blocked tool, `RULES` rules) and stand for smaller
  shapes with values that never apply, which keeps CBMC's heap reasoning
  small; law 6 checks listed scope pairs rather than every pair.
