//! Law 4, traversal is rejected: a valid path followed by any of the sixteen
//! attack strings from the proptest never parses.
//!
//! Bounds: the prefix is any ASCII string of 1 to 3 bytes that parses (`/`
//! alone is replaced, not prefixed). Each attack has its own harness, so
//! string lengths stay concrete apart from the prefix. Law 3 covers the
//! general case: no accepted input of up to 5 bytes yields a `.` or `..`
//! segment.

use latch_kernel::CanonicalPath;

use crate::sym::ascii;

fn rejected(attack: &str) {
    let prefix = ascii::<3>(1);
    kani::assume(CanonicalPath::parse(&prefix).is_ok());
    kani::cover!(prefix == "/", "the attack alone");
    kani::cover!(prefix != "/", "the attack after a non-root prefix");
    let combined = if prefix == "/" {
        attack.to_owned()
    } else {
        let mut combined = prefix;
        combined.push_str(attack);
        combined
    };
    assert!(CanonicalPath::parse(&combined).is_err());
}

macro_rules! attack {
    ($name:ident, $unwind:literal, $attack:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        fn $name() {
            rejected($attack);
        }
    };
}

attack!(law4_dotdot, 8, "/..");
attack!(law4_dot, 7, "/.");
attack!(law4_dotdot_etc, 19, "/../etc/passwd");
attack!(law4_inner_dot, 11, "/a/./b");
attack!(law4_inner_dotdot, 12, "/a/../b");
attack!(law4_encoded_dotdot, 19, "/%2e%2e/secret");
attack!(law4_encoded_dot, 16, "/%2E/secret");
attack!(law4_encoded_slash, 11, "/a%2fb");
attack!(law4_encoded_backslash, 11, "/a%5cb");
attack!(law4_double_encoded_dot, 13, "/a%252eb");
attack!(law4_backslash, 9, "/a\\b");
attack!(law4_empty_segment, 10, "/a//b");
attack!(law4_query, 11, "/a?x=1");
attack!(law4_fragment, 12, "/a#frag");
attack!(law4_encoded_nul, 11, "/a%00b");
attack!(law4_space, 9, "/a b");
