//! The Kani stubs do what the functions they replace do: every input over a small alphabet,
//! up to the lengths the harnesses search.

#[path = "../src/stubs.rs"]
mod stubs;

/// Every string of `0..=max` bytes from `alphabet`.
fn every(alphabet: &[u8], max: usize) -> Vec<Vec<u8>> {
    let mut all = vec![Vec::new()];
    let mut last = vec![Vec::new()];
    for _ in 0..max {
        let mut next = Vec::new();
        for s in &last {
            for &b in alphabet {
                let mut t = s.clone();
                t.push(b);
                next.push(t);
            }
        }
        all.extend(next.iter().cloned());
        last = next;
    }
    all
}

#[test]
fn memchr_matches_core() {
    // Three letters up to 12 bytes, and two up to 17, past the two words
    // where core's word-at-a-time loop starts.
    for text in every(b"/a.", 12).into_iter().chain(every(b"/a", 17)) {
        for x in [b'/', b'a', b'.', b'%'] {
            assert_eq!(stubs::memchr(x, &text), text.iter().position(|&b| b == x));
            let text = std::str::from_utf8(&text).unwrap();
            assert_eq!(stubs::memchr(x, text.as_bytes()), text.find(char::from(x)));
        }
    }
}

#[test]
fn str_contains_matches_core() {
    let strings: Vec<String> = every(b"/_a", 9)
        .into_iter()
        .map(|s| String::from_utf8(s).unwrap())
        .collect();
    for needle in strings.iter().filter(|s| s.len() <= 3) {
        for haystack in &strings {
            assert_eq!(
                stubs::str_contains(needle, haystack),
                haystack.contains(needle.as_str()),
                "{needle:?} in {haystack:?}"
            );
        }
    }
}

#[test]
fn push_and_push_str_match_string() {
    let strings: Vec<String> = every(b"/_a", 5)
        .into_iter()
        .map(|s| String::from_utf8(s).unwrap())
        .collect();
    for start in &strings {
        for spare in 0..4 {
            for added in &strings {
                let mut ours = String::with_capacity(start.len() + spare);
                ours.push_str(start);
                stubs::push_str(&mut ours, added);
                assert_eq!(ours, format!("{start}{added}"));
            }
        }
        for c in (0..128).map(|b| char::from(u8::try_from(b).unwrap())) {
            let mut ours = String::with_capacity(start.len() + 1);
            ours.push_str(start);
            stubs::push(&mut ours, c);
            assert_eq!(ours, format!("{start}{c}"));
            stubs::push_growing(&mut ours, c);
            assert_eq!(ours, format!("{start}{c}{c}"));
        }
    }
}
