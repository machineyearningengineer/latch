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

/// `<[T]>::copy_from_slice`, one value at a time. CBMC forgets which bytes are
/// constants when `memcpy` moves more than one.
pub fn copy_from_slice<T: Copy>(to: &mut [T], from: &[T]) {
    assert!(to.len() == from.len(), "copy_from_slice: different lengths");
    let mut i = 0;
    while i < from.len() {
        to[i] = from[i];
        i += 1;
    }
}

/// `str::as_bytes` for a string of two bytes, which it asserts. CBMC does not
/// see the length of a string that a `BTreeSet` holds.
pub fn as_two_bytes(s: &str) -> &[u8] {
    // `str::len` calls `as_bytes`.
    let bytes = std::ptr::from_ref(s) as *const [u8];
    assert!(bytes.len() == 2, "stubbed as_bytes: not two bytes");
    // SAFETY: `s` has two bytes.
    unsafe { std::slice::from_raw_parts(bytes.cast(), 2) }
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

/// The capacity `push_str` and `push_growing` grow a full string to. One
/// constant, so CBMC knows the size of the memory whatever the length.
pub const GROWN: usize = 64;

/// `String::push_str`, copying byte by byte, into a string of `GROWN` bytes
/// when the first is full. A result longer than that fails the proof.
pub fn push_str(s: &mut String, t: &str) {
    if s.capacity() - s.len() < t.len() {
        assert!(
            s.len() + t.len() <= GROWN,
            "stubbed push_str: longer than any harness needs"
        );
        let mut grown = String::with_capacity(GROWN);
        append(&mut grown, s.as_bytes());
        *s = grown;
    }
    append(s, t.as_bytes());
}

/// `String::push`, for a string that may be full.
pub fn push_growing(s: &mut String, c: char) {
    assert!(c.is_ascii(), "stubbed push: not ASCII");
    let byte = [c as u8];
    // SAFETY: an ASCII byte is UTF-8.
    push_str(s, unsafe { std::str::from_utf8_unchecked(&byte) });
}

/// Appends `bytes`, a whole string's, to `s`, which has room for them.
fn append(s: &mut String, bytes: &[u8]) {
    let len = s.len();
    assert!(s.capacity() - len >= bytes.len());
    // SAFETY: there is room for every byte, all are written before the
    // length covers them, and both parts are UTF-8.
    unsafe {
        let v = s.as_mut_vec();
        let mut i = 0;
        while i < bytes.len() {
            v.as_mut_ptr().add(len + i).write(bytes[i]);
            i += 1;
        }
        v.set_len(len + bytes.len());
    }
}
