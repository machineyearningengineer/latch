# Kani proofs of the kernel laws

`latch-kani` states as Kani harnesses the eight laws that
`crates/latch-kernel/tests/proptest_laws.rs` samples. Proptest checks
10,000 random cases per law; Kani checks every case within the bounds below.
Most laws are proven in parts: each harness proves one step for symbolic
inputs, and the module comment in `src/law*.rs` says how the steps give the
law.
The harnesses call only the kernel's public API, so a harness that verifies
proves the shipped code within its bounds. A law is proven only once every
one of its harnesses has verified in CI; [Status](#status) records which
have, with the run.

```sh
cargo xtask kani setup                 # once: installs the pinned Kani
cargo xtask kani                       # every harness except the known-failing ones
cargo xtask kani --law 6               # one law's harnesses
cargo xtask kani harnesses             # the harnesses CI gives a job each, as JSON
cargo xtask kani --harness law3_path::law3_prefix_match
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
vacuously, and covers for the cases worth reaching: a path accepted in another
form (law 3), a route key ending in `_` (law 5), a caveat that widens (law 6),
every verdict (law 7). Every harness in `REQUIRED` (`xtask/src/kani.rs`) must
exist, so deleting or renaming one fails too.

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
a signature or digest byte fails the proofs. No proof here covers the curve
arithmetic, the hash function, or a chain of real signatures; the tests in
`tests/exhaustive_lease.rs`, the proptests and the `ed25519-dalek` and `blake3`
test suites cover those.

Three kinds of function are also replaced, each for the harnesses whose
wrapper macro names it:

- **Allocation** (`src/alloc.rs`): `Vec::with_capacity_in`, `reserve` and
  `push`, `Box::new_uninit_in` and deallocation. Allocation always succeeds,
  which Kani assumes anyway, and memory is never freed. Contents and lengths
  are the standard library's.
- **Text** (`src/stubs.rs`): `memchr`, `str::contains(&str)`, `String::push`
  and `push_str`, written as plain loops. `tests/stubs.rs` compares each with
  the standard library.
- **Kernel calls a law does not depend on**: `PolicyLayer::evaluate` (law 1),
  `Policy::evaluate` and `RequestFrame::canonical_digest` (laws 2 and 7), and
  `RouteScope::is_subset_of` (law 6). Each stub returns any value the function
  could, and the last three assert which arguments they were given. So these
  proofs hold for every policy, request and digest; the real functions have
  their own harnesses, listed below.

Loops are bounded per harness (`#[kani::unwind]`), `memcmp` per law (`LAWS` in
`xtask/src/kani.rs`), and the path parser's nested loops per loop
(`xtask/src/kani/loops.rs`). A bound that is too small fails the proof; it
never passes it. Laws 1, 2 and 6 to 8 also let CBMC track arrays of up to
1,024 elements one by one, which changes how long a proof takes, not what it
proves.

## Laws and bounds

"Proven" is what the Kani harnesses show, for symbolic inputs. "Tested" is
every input at a stated bound, run natively by the `exhaustive tests` job;
those are tests, not proofs.

| Law | Proven in Kani | Exhaustively tested |
| --- | --- | --- |
| 1 OBO intersection | `law1_union_*`: union of one-layer policies is commutative, associative and idempotent, for layers told apart by any `Option<u64>` cap and either `allow_unpriced`. `law1_order_*`: the order those sets rely on is total and agrees with equality, for every field of a layer or rule with one-letter names and at most one set member, and for whole rules of one shape. `law1_narrowing`: verdicts narrow whatever each layer decides. `law1_caps_narrow`: so do the cap and `allow_unpriced` | no |
| 2 Fail-closed need | `law2_missing_need_denies`: a missing need of 1 to 3 ASCII bytes, with no other need or one of 1 to 3 bytes satisfied, for any request over the alphabets. `law2_hop_refuses_missing_need`: `authorize_hop` then refuses, for any policy, approved or not | no |
| 3 Canonical path | `law3_*`: any ASCII input of 1 to 5 bytes; a path of 2 to 5 bytes with `/c` or `_x` appended; escaping one byte of a path or prefix of 2 to 4 bytes changes no answer of `matches_prefix` | every ASCII string of 1 to 5 bytes; every pair of paths of 1 to 3 bytes, with each byte and all bytes escaped |
| 4 Traversal | `law4_*`, one or two per attack: the attack alone, and after any `/` and 1 or 2 ASCII bytes | each of the 16 attacks after every prefix of 1 to 3 bytes that parses |
| 5 Tool ID wire | `law5_*`: route key and tool name of 1 to 3 ASCII bytes; any wire name of 1 to 8 ASCII bytes that parses | no |
| 6 Attenuation | `law6_subset_*`: `is_subset_of` is set inclusion for up to two one-letter routes. The rest: any `u64` expiries after the check time, any `Option<u64>` budgets, either read-only flag, any non-zero change to any one signature byte, any answer from `is_subset_of`; fixed distinct keys, one caveat, no needs | every pair of scopes on `{a, b}` with edge expiries and budgets, with real signatures; every bit of one caveat signature flipped |
| 7 Hop witness | `law7_witness_soundness_*`: any evaluation, digest and approval, for any policy, with or without a user's policy. `law7_every_verdict_is_reached`: the evaluator on a one-rule layer over the alphabets, with no need satisfied | no |
| 8 Money | `law8_*`: amounts below 1,000 units (`10^9` micros); currencies of 3 or 4 upper-case letters | every such amount; every such currency with 6 amounts |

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

- Every bound in the table is a bound: a bug that needs a longer string, more
  rules, more layers or a second caveat is outside these proofs.
- Law 1's three parts are joined by hand: `intersect` reads a layer only
  through `Ord` and `Clone`, its derived `Ord` compares field by field, and
  `Policy::evaluate` reads a layer only through `PolicyLayer::evaluate`. No proof checks that; the proptest samples the law
  whole.
- Law 6 is joined the same way: apart from `is_subset_of`, the kernel copies,
  signs, encodes and returns a route scope without reading it. The tests with
  real signatures run the law whole. Needs a caveat adds are not covered.
- Laws 2 and 7 build frames with no query and no forwarded header, and do not
  show that different requests get different digests (#120).
- Law 8 is bounded: Kani unrolls the formatter's digit loop. PLAN L7 puts the
  unbounded money and attenuation laws in Verus.
