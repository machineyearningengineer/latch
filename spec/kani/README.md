# Kani proofs of the kernel laws

`latch-kani` proves the eight laws that `crates/latch-kernel/tests/proptest_laws.rs`
samples. Proptest checks 10,000 random cases per law; Kani checks every case
within the bounds below. The harnesses call only the kernel's public API, so
they prove the shipped code.

```sh
cargo xtask kani setup                 # once: installs the pinned Kani
cargo xtask kani                       # every harness except the known-failing ones
cargo xtask kani --law 6               # one law's harnesses (CI runs one law per job)
cargo xtask kani --harness law3_path::law3_canonical_path_idempotent_and_safe
cargo xtask kani --kernel              # latch-kernel's own harnesses (policy.rs)
```

CI runs every law and `--kernel` in `.github/workflows/assurance.yml`, one job
each, when the kernel, `spec/`, `xtask/` or the lockfile change. Nightly no
longer runs Kani.

## What the proofs assume

Kani cannot finish on Ed25519 or BLAKE3, so harnesses that reach them replace
both with ideal models (`src/ideal.rs`):

- **Signatures are unforgeable.** Only a signature produced by `sign` for that
  key and that message verifies.
- **BLAKE3 has no collisions.** Equal streams give equal digests; distinct
  streams give distinct digests.

Nothing else is stubbed. The stubs compare messages and hashed streams with
`memcmp`, which gets its own unwind bound per law (`MEMCMP_BOUNDS` in
`xtask/src/kani.rs`), set just above the longest comparison: a bound that is
too small fails the proof, it never passes it. No proof here covers the curve arithmetic, the hash
function, or a chain of real signatures; the proptests and the
`ed25519-dalek` and `blake3` test suites cover those.

## Laws and bounds

| Law | Harness | Bounds | Stubs |
| --- | --- | --- | --- |
| 1 OBO intersection | `law1_commutative_and_idempotent`, `law1_associative`, `law1_narrowing` | one-layer policies of 2 rules (1 for associativity) over routes `{a, b}`, paths `{/, /p, /p/q, /q}`, tools `{t, tu, u}`, one blocked tool, one need, any `Option<u64>` cap; a rule on route `z` stands for an absent rule. The algebra is proven as equality of the composed `Policy`, so verdicts, caps and `content_hash` agree too. Narrowing: any target and context over those alphabets | none |
| 2 Fail-closed need | `law2_fail_closed_need` | missing need: any 1–3 byte ASCII string; the context holds one other need of 1–3 bytes | both |
| 3 Canonical path | `law3_canonical_path_idempotent_and_safe` | any 1–5 byte ASCII input, not only valid paths; also proves accepted paths hold no empty, `.` or `..` segment and no `\`, `?`, `#`, control byte or space | none |
| 4 Traversal | `law4_dotdot` … `law4_space`, one per attack | any valid 1–3 byte prefix with each of the 16 attack strings | none |
| 5 Tool ID wire | `law5_tool_id_wire_bijective_without_trailing_underscore` | route key and tool name: any valid 1–3 byte ASCII string | none |
| 6 Attenuation | `law6_widening_*` (8 scope pairs), `law6_codec_round_trip`, `law6_stripped_caveat_refused`, `law6_tampered_signature_refused`, `law6_revoked_root_refused` | any `u64` expiries after the check time, any `Option<u64>` budgets, either read-only flag; widening over 8 root/caveat scope pairs (`All`, subsets of `{a, b}`, disjoint, to empty), the rest over `{a, b}` to `{a}`; fixed distinct keys; any non-zero change to any one signature byte | both |
| 7 Hop witness | `law7_witness_soundness_without_obo`, `law7_witness_soundness_with_obo` | policy and OBO policy of one layer and one rule; any target and context; any 2-byte payload; any wrong proof | both |
| 8 Money | `law8_money_decimal_parse_format_exact` | amounts below 1,000 units (`10^9` micros); currencies of 3–4 uppercase letters | none |

## Known failing

`cargo xtask kani` skips the harnesses in `KNOWN_FAILING` (`xtask/src/kani.rs`).
Each one states a law as written that the kernel does not satisfy yet:

- `law5_tool_id_wire_bijective`: a route key may end in `_`, so `a_` and `b`
  give the wire name `a___b`, which does not parse back (issue #52, lane A).
  The lane that fixes it deletes the entry in the same PR.

## Gaps

- Law 8 is bounded: Kani unrolls `core::fmt`'s digit loop and does not finish
  on the whole `u64` range. PLAN L7 puts the unbounded money and attenuation
  laws in Verus.
- Every bound in the table is a bound: a bug that needs a longer string, more
  rules or more layers is outside these proofs. Inputs have fixed shapes
  (always one blocked tool, one need, `RULES` rules) and stand for smaller
  shapes with values that never apply, which keeps CBMC's heap reasoning
  small; law 6 checks listed scope pairs rather than every pair.
