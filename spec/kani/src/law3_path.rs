//! Law 3, canonical paths are idempotent and segment-safe: reparsing a parsed
//! path gives the same path; `/seg` never prefix-matches `/seg_x` and always
//! prefix-matches `/seg/c`.
//!
//! Stronger than the proptest, which starts from valid paths only: here the
//! input is any ASCII string of 1 to 5 bytes. The law is split at a rule for
//! canonical paths written without the kernel (`path_rule::canonical`):
//!
//! 1. `law3_accepted_is_canonical_*`: whatever `parse` accepts gives a
//!    canonical path, so it holds no unsafe segment or byte;
//! 2. `law3_canonical_is_unchanged_*`: a canonical path parses to itself, and
//!    every path of the proptest's grammar is canonical;
//! 3. `law3_leading_slash_required_*`: an input without a leading `/`, which
//!    the harnesses above leave out, is never accepted;
//! 4. `law3_suffix_keeps_canonical`: a canonical path other than `/` stays
//!    canonical with `/c` or `_x` appended;
//! 5. `law3_child_is_unchanged_*`, `law3_sibling_is_unchanged_*`: those
//!    longer paths parse to themselves (up to 5 bytes, 2 covers them);
//! 6. `law3_prefix_match`: the first matches the path as a prefix, the second
//!    does not;
//! 7. `law3_escaped_*_matches_alike`: writing a byte of a path or of a prefix
//!    as `%XX` changes no answer, so an escape cannot dodge a rule (#137).
//!
//! 1 and 2 give idempotence: a parsed path is canonical, so it parses to
//! itself. 1, 4, 5 and 6 give the prefix rule for every parsed path. Each
//! proof parses at most one input per length, which is what lets it fit a
//! runner. Lengths and the leading `/` are constants in every harness.

use latch_kernel::CanonicalPath;

use crate::path_rule::{canonical, copy, in_valid_grammar, join, same};
use crate::sym::{path_proof, slash_then_any, text};

/// What `parse` did with an input, for the covers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Refused,
    Unchanged,
    HexUpperCased,
    SlashDropped,
}

/// `N` bytes in; `SHORT` is `N - 1`, the length less a dropped slash.
fn accepted_is_canonical<const N: usize, const SHORT: usize>() -> Outcome {
    let raw = slash_then_any::<N>();
    let Ok(parsed) = CanonicalPath::parse(text(&raw)) else {
        return Outcome::Refused;
    };
    let parsed = parsed.as_str().as_bytes();
    let (good, outcome) = if parsed.len() == N {
        let outcome = if same(parsed, &raw) {
            Outcome::Unchanged
        } else {
            Outcome::HexUpperCased
        };
        (canonical(&copy::<N>(parsed)), outcome)
    } else if parsed.len() == SHORT {
        (canonical(&copy::<SHORT>(parsed)), Outcome::SlashDropped)
    } else {
        (false, Outcome::Refused)
    };
    assert!(good);
    outcome
}

path_proof! { 8, fn law3_accepted_is_canonical_2_to_4() {
    let two = accepted_is_canonical::<2, 1>();
    kani::cover!(two == Outcome::Unchanged, "a 2-byte path");
    let three = accepted_is_canonical::<3, 2>();
    kani::cover!(three == Outcome::SlashDropped, "a trailing slash dropped");
    let four = accepted_is_canonical::<4, 3>();
    kani::cover!(four == Outcome::HexUpperCased, "hex made upper-case");
} }

path_proof! { 8, fn law3_accepted_is_canonical_5() {
    let five = accepted_is_canonical::<5, 4>();
    kani::cover!(five == Outcome::Unchanged, "a path accepted as it is");
    kani::cover!(five == Outcome::HexUpperCased, "hex made upper-case");
    kani::cover!(five == Outcome::SlashDropped, "a trailing slash dropped");
} }

/// A canonical path parses to itself. Returns whether the path is one the
/// proptest generates.
fn canonical_is_unchanged<const N: usize>() -> bool {
    let path = slash_then_any::<N>();
    let valid = in_valid_grammar(&path);
    assert!(!valid || canonical(&path));
    kani::assume(canonical(&path));
    let parsed = CanonicalPath::parse(text(&path));
    assert!(parsed.is_ok_and(|p| same(p.as_str().as_bytes(), &path)));
    valid
}

path_proof! { 8, fn law3_canonical_is_unchanged_1_to_4() {
    let root = canonical_is_unchanged::<1>();
    kani::cover!(root, "the path `/`");
    let two = canonical_is_unchanged::<2>();
    let three = canonical_is_unchanged::<3>();
    let four = canonical_is_unchanged::<4>();
    kani::cover!(two && three && four, "valid paths other than `/`");
} }

path_proof! { 8, fn law3_canonical_is_unchanged_5() {
    let five = canonical_is_unchanged::<5>();
    kani::cover!(five, "a valid path other than `/`");
    kani::cover!(!five, "a canonical path the proptest never generates");
} }

/// Any ASCII string of `N` bytes that does not start with `/` is refused.
fn no_leading_slash<const N: usize>() {
    let mut raw = slash_then_any::<N>();
    raw[0] = kani::any();
    kani::assume(raw[0].is_ascii() && raw[0] != b'/');
    assert!(CanonicalPath::parse(text(&raw)).is_err());
}

path_proof! { 8, fn law3_leading_slash_required_1_to_4() {
    no_leading_slash::<1>();
    no_leading_slash::<2>();
    no_leading_slash::<3>();
    no_leading_slash::<4>();
    kani::cover!(true, "inputs without a leading slash");
} }

path_proof! { 8, fn law3_leading_slash_required_5() {
    no_leading_slash::<5>();
    kani::cover!(true, "inputs without a leading slash");
} }

const CHILD: &[u8; 2] = b"/c";
const SIBLING: &[u8; 2] = b"_x";

/// `M` is `N + 2`, the length with a suffix.
fn suffix_keeps_canonical<const N: usize, const M: usize>() {
    let path = slash_then_any::<N>();
    kani::assume(canonical(&path));
    assert!(canonical(&join::<M>(&path, CHILD)));
    assert!(canonical(&join::<M>(&path, SIBLING)));
}

#[kani::proof]
#[kani::unwind(8)]
fn law3_suffix_keeps_canonical() {
    suffix_keeps_canonical::<2, 4>();
    suffix_keeps_canonical::<3, 5>();
    suffix_keeps_canonical::<4, 6>();
    suffix_keeps_canonical::<5, 7>();
    kani::cover!(true, "canonical paths of 2 to 5 bytes");
}

/// `N` bytes then `suffix`: if that is canonical, it parses to itself.
fn longer_is_unchanged<const N: usize, const M: usize>(suffix: &[u8; 2]) {
    let path = join::<M>(&slash_then_any::<N>(), suffix);
    kani::assume(canonical(&path));
    let parsed = CanonicalPath::parse(text(&path));
    assert!(parsed.is_ok_and(|p| same(p.as_str().as_bytes(), &path)));
}

macro_rules! longer {
    ($name:ident, $n:literal, $m:literal, $suffix:expr) => {
        path_proof! { 9, fn $name() {
            longer_is_unchanged::<$n, $m>($suffix);
            kani::cover!(true, "a canonical path, extended");
        } }
    };
}

// Paths of 2 and 3 bytes extend to 4 and 5, which 2 above already proves.
longer!(law3_child_is_unchanged_4, 4, 6, CHILD);
longer!(law3_child_is_unchanged_5, 5, 7, CHILD);
longer!(law3_sibling_is_unchanged_4, 4, 6, SIBLING);
longer!(law3_sibling_is_unchanged_5, 5, 7, SIBLING);

/// The `CanonicalPath` that holds `bytes`, built without `parse`. Harnesses
/// 2 and 5 prove `parse` returns exactly this value for a canonical path.
fn holding(bytes: &[u8]) -> CanonicalPath {
    // SAFETY: `CanonicalPath` is a struct of one `String`, which `transmute`
    // checks for size; the assertion below checks it reads back.
    let path: CanonicalPath = unsafe { std::mem::transmute(text(bytes).to_owned()) };
    assert!(path.as_str().len() == bytes.len());
    path
}

fn prefix_match<const N: usize, const M: usize>() {
    let bytes = slash_then_any::<N>();
    kani::assume(canonical(&bytes));
    let path = holding(&bytes);
    assert!(same(path.as_str().as_bytes(), &bytes));
    assert!(holding(&join::<M>(&bytes, CHILD)).matches_prefix(&path));
    assert!(!holding(&join::<M>(&bytes, SIBLING)).matches_prefix(&path));
}

path_proof! { 9, fn law3_prefix_match() {
    prefix_match::<2, 4>();
    prefix_match::<3, 5>();
    prefix_match::<4, 6>();
    prefix_match::<5, 7>();
    kani::cover!(true, "a non-root path is checked");
} }

/// The kernel's prefix rule written out for paths without escapes: the same
/// text, or the prefix followed by `/`.
fn prefix_rule<const P: usize, const Q: usize>(path: &[u8; P], prefix: &[u8; Q]) -> bool {
    let mut good = P >= Q;
    let mut i = 0;
    while i < Q {
        good &= i < P && path[i] == prefix[i];
        i += 1;
    }
    good & (P == Q || (P > Q && path[Q] == b'/'))
}

const fn hex(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'A' + nibble - 10
    }
}

/// `path` with byte `at` written as `%XX`; `E` is `N + 2`.
fn escaped<const N: usize, const E: usize>(path: &[u8; N], at: usize) -> [u8; E] {
    let mut out = [0u8; E];
    let mut i = 0;
    while i < N {
        if i < at {
            out[i] = path[i];
        } else if i == at {
            out[i] = b'%';
            out[i + 1] = hex(path[i] >> 4);
            out[i + 2] = hex(path[i] & 0x0f);
        } else {
            out[i + 2] = path[i];
        }
        i += 1;
    }
    out
}

/// Any canonical path of `N` bytes that holds no escape.
fn plain<const N: usize>() -> [u8; N] {
    let path = slash_then_any::<N>();
    kani::assume(canonical(&path));
    let mut i = 0;
    while i < N {
        kani::assume(path[i] != b'%');
        i += 1;
    }
    path
}

/// Whether a path matches a prefix, asserting that the path still gives that
/// answer with byte `AT` escaped, wherever `parse` allows the escape. `E` is
/// `P + 2`.
fn escaped_path<const P: usize, const Q: usize, const AT: usize, const E: usize>() -> bool {
    let (path, prefix) = (plain::<P>(), plain::<Q>());
    let written: [u8; E] = escaped(&path, AT);
    kani::assume(canonical(&written));
    let expected = prefix_rule(&path, &prefix);
    assert!(holding(&written).matches_prefix(&holding(&prefix)) == expected);
    expected
}

/// The same with byte `AT` of the prefix escaped; `E` is `Q + 2`.
fn escaped_prefix<const P: usize, const Q: usize, const AT: usize, const E: usize>() -> bool {
    let (path, prefix) = (plain::<P>(), plain::<Q>());
    let written: [u8; E] = escaped(&prefix, AT);
    kani::assume(canonical(&written));
    let expected = prefix_rule(&path, &prefix);
    assert!(holding(&path).matches_prefix(&holding(&written)) == expected);
    expected
}

path_proof! { 9, fn law3_escaped_path_matches_alike() {
    let same = escaped_path::<3, 3, 1, 5>();
    kani::cover!(same, "an escaped path that is the prefix");
    kani::cover!(!same, "an escaped path that is not the prefix");
    escaped_path::<3, 3, 2, 5>();
    let below = escaped_path::<4, 2, 1, 6>();
    kani::cover!(below, "an escaped path below the prefix");
    kani::cover!(!below, "an escaped path beside the prefix");
    escaped_path::<4, 2, 3, 6>();
} }

path_proof! { 9, fn law3_escaped_prefix_matches_alike() {
    let same = escaped_prefix::<3, 3, 1, 5>();
    kani::cover!(same, "an escaped prefix that is the path");
    kani::cover!(!same, "an escaped prefix that is not the path");
    escaped_prefix::<3, 3, 2, 5>();
    let below = escaped_prefix::<4, 2, 1, 4>();
    kani::cover!(below, "a path below the escaped prefix");
    kani::cover!(!below, "a path beside the escaped prefix");
} }
