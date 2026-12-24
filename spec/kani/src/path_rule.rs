//! What a canonical path is, written without the kernel, for laws 3 and 4.
//!
//! This file has no Kani dependency: `tests/exhaustive.rs` includes it and
//! checks the rule against the kernel on every path of up to 5 bytes.

const fn hex_upper(b: u8) -> bool {
    b.is_ascii_digit() | ((b >= b'A') & (b <= b'F'))
}

const fn nibble(b: u8) -> u8 {
    if b <= b'9' { b & 0x0f } else { (b & 0x0f) + 9 }
}

/// Whether `t` is a canonical path: it starts with `/`; every byte is
/// printable and none is a space, `\`, `?` or `#`; no segment is empty, `.`
/// or `..`; it ends with `/` only if it is `/`; and each `%` starts an
/// upper-case `%XX` that decodes to a printable byte other than a space,
/// `%`, `/`, `\`, `.`, `?` or `#`.
///
/// It returns only at the end and combines with `&` and `|`, so it adds no
/// paths to CBMC's search.
pub fn canonical<const N: usize>(t: &[u8; N]) -> bool {
    // Past the end reads as `/`, which ends the last segment.
    let at = |i: usize| if i < N { t[i] } else { b'/' };
    let mut good = t[0] == b'/';
    let mut i = 0;
    while i < N {
        let b = t[i];
        good &= (b > 0x20) & (b < 0x7f) & (b != b'\\') & (b != b'?') & (b != b'#');
        let (x, y, z) = (at(i + 1), at(i + 2), at(i + 3));
        if N > 1 {
            let empty = x == b'/';
            let dot = (x == b'.') & (y == b'/');
            let dots = (x == b'.') & (y == b'.') & (z == b'/');
            good &= (b != b'/') | !(empty | dot | dots);
        }
        let d = (nibble(x) << 4) | nibble(y);
        let plain = (d > 0x20)
            & (d < 0x7f)
            & (d != b'%')
            & (d != b'/')
            & (d != b'\\')
            & (d != b'.')
            & (d != b'?')
            & (d != b'#');
        good &= (b != b'%') | (hex_upper(x) & hex_upper(y) & plain);
        i += 1;
    }
    good
}

/// The proptest's `arb_valid_path` grammar: `/`, or `/` and non-empty
/// segments of `[A-Za-z0-9_-]` joined by `/`.
pub fn in_valid_grammar<const N: usize>(t: &[u8; N]) -> bool {
    let mut good = t[0] == b'/';
    let mut i = 1;
    while i < N {
        let b = t[i];
        let word = b.is_ascii_alphanumeric() | (b == b'_') | (b == b'-');
        good &= word | ((b == b'/') & (t[i - 1] != b'/') & (i + 1 < N));
        i += 1;
    }
    good
}

/// The first `N` bytes of `s`, which must hold that many.
pub fn copy<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i];
        i += 1;
    }
    out
}

/// Whether `s` is exactly the bytes of `t`.
pub fn same<const N: usize>(s: &[u8], t: &[u8; N]) -> bool {
    if s.len() != N {
        return false;
    }
    let mut good = true;
    let mut i = 0;
    while i < N {
        good &= s[i] == t[i];
        i += 1;
    }
    good
}

/// `head` then `tail`, as one array of `N` bytes; `N` must be their total.
pub fn join<const N: usize>(head: &[u8], tail: &[u8]) -> [u8; N] {
    assert!(head.len() + tail.len() == N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = if i < head.len() {
            head[i]
        } else {
            tail[i - head.len()]
        };
        i += 1;
    }
    out
}
