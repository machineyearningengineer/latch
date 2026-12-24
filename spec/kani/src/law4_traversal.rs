//! Law 4, traversal is rejected: a path followed by any of the sixteen attack
//! strings from the proptest never parses.
//!
//! Bounds: the attack alone (the proptest replaces `/` with it), and after any
//! ASCII prefix of 2 or 3 bytes that starts with `/`. That is stronger than
//! the law, which only needs prefixes that parse; a prefix without a leading
//! `/` never parses (`law3_leading_slash_required_*`). Each attack has its own
//! harness, so every length is a constant. Law 3 covers the general case: no
//! accepted input of up to 5 bytes yields a `.` or `..` segment.

use latch_kernel::CanonicalPath;

use crate::path_rule::{canonical, join};
use crate::sym::{path_proof, slash_then_any, text};

/// `P` prefix bytes, then `attack`: `N` bytes in all.
fn rejected_after<const P: usize, const N: usize>(attack: &str) -> [u8; P] {
    let prefix = slash_then_any::<P>();
    let combined = join::<N>(&prefix, attack.as_bytes());
    assert!(CanonicalPath::parse(text(&combined)).is_err());
    prefix
}

macro_rules! attack {
    ($name:ident, $unwind:literal, $attack:literal) => {
        path_proof! { $unwind, fn $name() {
            assert!(CanonicalPath::parse($attack).is_err());
            kani::cover!(true, "the attack alone");
            let two = rejected_after::<2, { $attack.len() + 2 }>($attack);
            kani::cover!(canonical(&two), "the attack after a valid 2-byte prefix");
            let three = rejected_after::<3, { $attack.len() + 3 }>($attack);
            kani::cover!(canonical(&three), "the attack after a valid 3-byte prefix");
        } }
    };
}

attack!(law4_dotdot, 7, "/..");
attack!(law4_dot, 6, "/.");
attack!(law4_inner_dot, 10, "/a/./b");
attack!(law4_inner_dotdot, 11, "/a/../b");
attack!(law4_encoded_dotdot, 18, "/%2e%2e/secret");
attack!(law4_encoded_dot, 15, "/%2E/secret");
attack!(law4_encoded_slash, 10, "/a%2fb");
attack!(law4_encoded_backslash, 10, "/a%5cb");
attack!(law4_double_encoded_dot, 12, "/a%252eb");
attack!(law4_backslash, 8, "/a\\b");
attack!(law4_empty_segment, 9, "/a//b");
attack!(law4_query, 10, "/a?x=1");
attack!(law4_fragment, 11, "/a#frag");
attack!(law4_encoded_nul, 10, "/a%00b");
attack!(law4_space, 8, "/a b");

// The longest attack takes a whole runner for its two prefix lengths
// together, so each has its own harness.
path_proof! { 18, fn law4_dotdot_etc() {
    assert!(CanonicalPath::parse("/../etc/passwd").is_err());
    kani::cover!(true, "the attack alone");
    let two = rejected_after::<2, 16>("/../etc/passwd");
    kani::cover!(canonical(&two), "the attack after a valid 2-byte prefix");
} }

path_proof! { 18, fn law4_dotdot_etc_after_3() {
    let three = rejected_after::<3, 17>("/../etc/passwd");
    kani::cover!(canonical(&three), "the attack after a valid 3-byte prefix");
} }
