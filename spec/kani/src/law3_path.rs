//! Law 3, canonical paths are idempotent and segment-safe: reparsing a parsed
//! path gives the same path; `/seg` never prefix-matches `/seg_x` and always
//! prefix-matches `/seg/c`.
//!
//! Stronger than the proptest, which starts from valid paths only: here the
//! input is any ASCII string of 1 to 5 bytes. Every input in the proptest's
//! valid grammar must parse to itself, and every accepted path is also shown
//! to hold no empty, `.` or `..` segment, no `\`, `?`, `#`, control byte or
//! space.

use latch_kernel::CanonicalPath;

use crate::sym::ascii;

#[kani::proof]
#[kani::unwind(9)]
fn law3_canonical_path_idempotent_and_safe() {
    let raw = ascii::<5>(1);
    let result = CanonicalPath::parse(&raw);
    // Every path the proptest generates (`/`, or `/` and segments of
    // `[A-Za-z0-9_-]` joined by `/`) is accepted unchanged.
    if in_valid_grammar(&raw) {
        kani::cover!(raw != "/", "a valid path other than `/`");
        assert_eq!(result.as_ref().map(CanonicalPath::as_str), Ok(raw.as_str()));
    }
    let Ok(parsed) = result else {
        return;
    };
    let text = parsed.as_str();
    kani::cover!(text != raw, "a path accepted in another form");
    assert_eq!(CanonicalPath::parse(text).as_ref(), Ok(&parsed));

    assert!(text.starts_with('/'));
    for b in text.bytes() {
        assert!(b > 0x20 && b < 0x7f && b != b'\\' && b != b'?' && b != b'#');
    }
    if text != "/" {
        for seg in text[1..].split('/') {
            assert!(!seg.is_empty() && seg != "." && seg != "..");
        }

        let mut suffixed = text.to_owned();
        suffixed.push_str("_x");
        let suffixed = CanonicalPath::parse(&suffixed).unwrap();
        assert!(!suffixed.matches_prefix(&parsed));

        let mut child = text.to_owned();
        child.push_str("/c");
        let child = CanonicalPath::parse(&child).unwrap();
        assert!(child.matches_prefix(&parsed));
        kani::cover!(true, "a non-root path is checked");
    }
}

/// The proptest's `arb_valid_path` grammar, written without the kernel.
fn in_valid_grammar(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('/') else {
        return false;
    };
    rest.is_empty()
        || rest.split('/').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}
