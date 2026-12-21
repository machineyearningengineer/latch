//! Law 3, canonical paths are idempotent and segment-safe: reparsing a parsed
//! path gives the same path; `/seg` never prefix-matches `/seg_x` and always
//! prefix-matches `/seg/c`.
//!
//! Stronger than the proptest, which starts from valid paths only: here the
//! input is any ASCII string of 1 to 5 bytes, and every accepted path is also
//! shown to hold no empty, `.` or `..` segment, no `\`, `?`, `#`, control
//! byte or space.

use latch_kernel::CanonicalPath;

use crate::sym::ascii;

#[kani::proof]
#[kani::unwind(9)]
fn law3_canonical_path_idempotent_and_safe() {
    let raw = ascii::<5>(1);
    let Ok(parsed) = CanonicalPath::parse(&raw) else {
        return;
    };
    let text = parsed.as_str();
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
    }
}
