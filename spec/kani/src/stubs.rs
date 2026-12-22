//! Plain replacements for two core search functions, which CBMC otherwise
//! unrolls through their word-at-a-time and two-way-search code, and for two
//! `String` functions, whose reallocation it otherwise explores every time.
//!
//! Each gives the same answer as the function it replaces: `tests/stubs.rs`
//! checks that on every input over a small alphabet, and these are the loops
//! core itself uses (`memchr_naive`) for short slices. `spec/kani/README.md`
//! lists them under "What the proofs assume".
//!
//! This file has no Kani dependency, so the native test can include it.

/// `core::slice::memchr::memchr`: the first index of `x` in `text`.
pub fn memchr(x: u8, text: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < text.len() {
        if text[i] == x {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// `<&str as Pattern>::is_contained_in`, which `str::contains(&str)` calls:
/// whether `needle` occurs in `haystack`. The early-bound lifetime matches
/// the replaced method's one generic parameter.
pub fn str_contains<'b>(needle: &'b str, haystack: &str) -> bool
where
    'b: 'b,
{
    let (n, h) = (needle.as_bytes(), haystack.as_bytes());
    let mut i = 0;
    while i + n.len() <= h.len() {
        let mut j = 0;
        while j < n.len() && h[i + j] == n[j] {
            j += 1;
        }
        if j == n.len() {
            return true;
        }
        i += 1;
    }
    false
}

/// `String::push` for a string that has room for an ASCII `c`. Both
/// conditions are asserted, so a proof fails if the code under proof ever
/// pushes past its reserved capacity or pushes a non-ASCII character. With no
/// path that reallocates, CBMC keeps one heap object per string.
pub fn push(s: &mut String, c: char) {
    assert!(c.is_ascii(), "stubbed push: not ASCII");
    let len = s.len();
    assert!(len < s.capacity(), "stubbed push: would reallocate");
    // SAFETY: `len < capacity`, and an ASCII byte keeps the string UTF-8.
    unsafe {
        let v = s.as_mut_vec();
        v.as_mut_ptr().add(len).write(c as u8);
        v.set_len(len + 1);
    }
}

/// `String::push_str`, copying in one step into a string grown by hand when
/// it is full, so CBMC sees no allocation that could fail.
pub fn push_str(s: &mut String, t: &str) {
    let (len, add) = (s.len(), t.len());
    if s.capacity() - len < add {
        let mut grown = String::with_capacity((s.capacity() * 2).max(len + add));
        // SAFETY: `grown` has room for `len` bytes, copied from a string.
        unsafe {
            let v = grown.as_mut_vec();
            std::ptr::copy_nonoverlapping(s.as_ptr(), v.as_mut_ptr(), len);
            v.set_len(len);
        }
        *s = grown;
    }
    // SAFETY: there is room for `add` more bytes, and both parts are UTF-8.
    unsafe {
        let v = s.as_mut_vec();
        std::ptr::copy_nonoverlapping(t.as_ptr(), v.as_mut_ptr().add(len), add);
        v.set_len(len + add);
    }
}
