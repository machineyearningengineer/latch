# Kani proofs of the kernel laws

`latch-kani` states as Kani harnesses the eight laws that
`crates/latch-kernel/tests/proptest_laws.rs` samples. Proptest checks
10,000 random cases per law; Kani checks every case within the bounds below.
Laws 2, 3, 4, 5 and 7 are proven at those bounds. Laws 1, 6 and 8 are proven
in part, and the rest of them is only tested; [Laws and bounds](#laws-and-bounds)
says which part is which.

Most laws are proven in steps: each harness proves one step for symbolic
inputs, and the module comment in `src/law*.rs` says how the steps give the
law. The harnesses call only the kernel's public API, so a harness that
verifies proves the shipped code within its bounds.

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
checks Kani adds there may be unreachable but may not fail. Each law harness
has a cover after its assumptions, so assumptions that rule out every input fail the proof instead of passing it
vacuously, and covers for the cases worth reaching: a path accepted in another
form (law 3), a route key ending in `_` (law 5), a caveat that widens (law 6),
every verdict (law 7). Every harness in `REQUIRED` (`xtask/src/kani.rs`) must
exist, so deleting or renaming one fails too.

The `kani` check passes only if every listed harness's own job succeeded,
in its latest attempt.
CI runs `--kernel` and every harness in `.github/workflows/assurance.yml`,
one job per harness with a whole runner and up to an hour each, at most 4 at
once. A full run takes about two hours, so it runs:

- on a pull request that changes the kernel (its `tests/` aside), these
  harnesses, the pinned Kani, the workflow, or the packages, versions or
  features the kernel builds with. Any other `Cargo.toml` or `Cargo.lock`
  change skips the proofs. A run proves every law: no check tells reliably
  which laws a change can touch;
- on `main` every night. A failure opens or comments on the `Scheduled
  assurance failed` issue. It does not run on a push to `main`, so nothing
  that waits for push checks waits for it.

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

Other functions are replaced too, each for the harnesses whose wrapper macro
or attributes name it. CBMC loses track of constants in a tree node, in a heap
vector and across a branch that cannot happen, and then explores lengths and
positions that do not exist; most of these stubs only keep it from doing so.

- **Allocation** (`src/alloc.rs`): `Vec::with_capacity_in`, `reserve` and
  `push`, `Box::new_uninit_in` and deallocation. Allocation always succeeds,
  which Kani assumes anyway, and memory is never freed. Contents and lengths
  are the standard library's.
- **What a digest is fed** (`src/law7_frames.rs`): `blake3::Hasher::update`
  records the bytes, and the proof compares the two records.
  `blake3::Hasher::finalize` gives any 32 bytes, and the proof fails unless
  the digest is exactly those. That distinct records give distinct digests is
  the BLAKE3 assumption above.
- **Text and bytes** (`src/stubs.rs`): `memchr`, `str::contains(&str)`,
  `String::push` and `push_str`, and `<[u8]>::copy_from_slice`, written as
  plain loops. `tests/stubs.rs` compares each with the standard library.
- **Layers** (`src/layer.rs`): `PolicyLayer`'s derived `Clone` and `Eq`, and
  its derived `Ord`, whose result the harness claims in advance and the stub
  asserts against the layers' own fields. They take only layers without tools,
  needs or argument rules. `tests/stubs.rs` compares them with the derived
  ones.
- **Kernel calls a law does not depend on**: `PolicyLayer::evaluate` (law 1),
  `RuleMatcher::matches` (law 2), `Policy::evaluate`,
  `Policy::argument_violation`, `Policy::intersect` and
  `RequestFrame::canonical_digest` (laws 2 and 7), and
  `RouteScope::is_subset_of` (law 6). Each stub returns a value the harness
  chose, any where the law is about it, and those of laws 6 and 7 assert which
  arguments they were given. `Policy::intersect` returns one marked policy, and
  the proof fails if `authorize_hop` evaluates any other. So these proofs hold
  for every policy, request and digest; law 1 is what covers the real
  intersection, and only as far as the table below says.
- **`BTreeSet::is_subset`** (`law6_subset_is_set_inclusion`): that the
  standard library's answer is set inclusion is assumed.
  `tests/exhaustive_lease.rs` checks it on every pair of sets of up to four
  routes.

Loops are bounded per harness (`#[kani::unwind]`), `memcmp` per law (`LAWS` in
`xtask/src/kani.rs`), and some loops one by one (`xtask/src/kani/loops.rs`):
the path parser's nested loops, those over the levels of a `BTreeSet`, which
here always has one, and those over types a harness has none of. A bound that
is too small fails the proof; it never passes it. Laws 1, 2, 6, 7 and 8 also
let CBMC track arrays of 1,024 or 2,048 elements one by one, which changes how
long a proof takes, not what it proves.

## Laws and bounds

| Law | Proven in Kani | Only tested |
| --- | --- | --- |
| 1 OBO intersection, **in part** | For two policies of one layer each: `law1_union_*`, the intersection holds exactly their layers in order, so it is commutative and idempotent, for layers told apart by their cap with either `allow_unpriced`. `law1_narrowing_*`, verdicts narrow whatever each layer decides. `law1_caps_narrow_*`, so do any `Option<u64>` caps and `allow_unpriced`. `law1_order_*`, the order those sets rely on is total and agrees with equality, for every field of a layer or rule with one-letter names, and for sets and vectors of at most one member. `law1_arguments_narrow`, a broken argument rule only narrows | **Associativity**, and any policy of more than one layer: every three policies over four layers, and 10,000 random cases |
| 2 Fail-closed need | `law2_missing_need_denies_*`: a missing need of 1 to 3 ASCII bytes, with no other need or one of 1 to 3 bytes satisfied, whatever the layer's one rule matches. `law2_policy_decides_as_its_layer` carries that to a policy of that one layer. `law2_hop_refuses_missing_need`: `authorize_hop` then refuses, for any policy, approved or not | nothing |
| 3 Canonical path | `law3_*`: any ASCII input of 1 to 5 bytes; a path of 2 to 5 bytes with `/c` or `_x` appended; escaping one byte of a path or prefix of 2 to 4 bytes changes no answer of `matches_prefix` | past the proof's bounds: every pair of paths of 1 to 3 bytes with all bytes escaped |
| 4 Traversal | `law4_*`, one or two per attack: the attack alone, and after any `/` and 1 or 2 ASCII bytes | past the proof's bounds: each of the 16 attacks after every prefix of 3 bytes that parses |
| 5 Tool ID wire | `law5_*`: route key and tool name of 1 to 3 ASCII bytes; any wire name of 1 to 8 ASCII bytes that parses | nothing |
| 6 Attenuation, **in part** | For a root that grants all routes and one caveat that grants none: any `u64` expiries after the check time, any `Option<u64>` budgets, either read-only flag, any other caveat signature, fixed distinct keys, no needs. Widening is refused whatever `is_subset_of` answers. `law6_encodes_as_written_*` and `law6_written_decodes_*`: the codec, for every value of every field, with scopes that are all routes or none. | **Encoding, decoding or verifying a chain that names a route**: every pair of scopes on `{a, b}` with edge expiries and budgets, with real signatures; every bit of one caveat signature flipped |
| 7 Hop witness | `law7_*`: any evaluation, digest and approval, for any policy, alone or intersected with a user's. `law7_every_verdict_is_reached` and `law7_unmet_need_refuses`: what the evaluator decides on one tool rule with one-letter names, with no need satisfied. `law7_frames_*`, an approval is for one frame: two frames feed BLAKE3 the same bytes only if they are the same frame, and the digest is its output unchanged. `GET /` frames on one route may differ in the query, payload and user, each of up to 1 byte; or in the query, payload and one header, with a 1-byte name and a value of up to 1 byte. HTTP frames with no header and no user may differ in the method, a one-letter route, one of four paths, and a query and payload of up to 1 byte. Tool frames may differ in one-letter names, either hint, and a payload and user of up to 2 bytes. An HTTP frame and a tool frame never feed it the same bytes | What the evaluator decides on one **HTTP** rule: every request with two routes, seven methods and four paths. Frames with a header or a user on any other target, with two headers, with a header and a user, or with longer text: every frame over a small set of values, including text that looks like another field's length, with the real BLAKE3, and a smaller set through `authorize_hop` |
| 8 Money, **in part** | `law8_currency_must_match_*`: a currency of 3 or 4 upper-case letters matches itself and no other | **`parse(format(m, c)) = (m, c)`**: every amount below 1,000 units (`10^9` micros); every such currency with 6 amounts |

"Proven" is what the Kani harnesses show, for symbolic inputs. "Only tested"
is what they do not: the `exhaustive tests` job runs every input at the stated
bound natively, and the proptests sample the laws whole. Those are tests, not
proofs. The parts in bold ran CBMC out of a 16 GB runner's memory; #172
says what was tried.

## Status

Every harness in `REQUIRED` has its own job in `assurance.yml`, and its `kani`
check fails unless all of them verified, so a green run on a commit is the
record for that commit. A part that has no harness is not proven, and the
table above says so.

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
  `Policy::evaluate` reads a layer only through `PolicyLayer::evaluate`. No
  proof checks that; the proptest samples the law whole.
- Law 6 is joined the same way: apart from `is_subset_of`, the kernel copies,
  signs, encodes and returns a route scope without reading it. The tests with
  real signatures run the law whole. Needs a caveat adds are not covered.
- Law 7 is joined by hand too: `law7_witness` proves that a gate takes only an
  approval that carries the frame's digest, for any digest, and
  `law7_frames` that a digest stands for one frame. The law 2 and 7 proofs
  that run `authorize_hop` build frames with no query and no forwarded header.
  Beyond the digest, only `Policy::argument_violation` reads those, and these
  proofs let it answer anything.
