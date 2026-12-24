//! Exhaustive native tests of laws 3 and 4 at the bounds the proptest names.
//!
//! These run every input, not a sample, but they are tests, not proofs: they
//! run the compiled kernel on concrete inputs, so they say nothing about
//! inputs past their bounds. The Kani harnesses prove the same laws over
//! symbolic bytes at the bounds `spec/kani/README.md` lists.
//!
//! They take minutes in release, so `cargo test` skips them; run them with
//! `cargo test --release -p latch-kani --test exhaustive -- --ignored`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use latch_kernel::CanonicalPath;

/// The rule the Kani harnesses split law 3 at; it has no Kani dependency.
#[allow(dead_code)]
#[path = "../src/path_rule.rs"]
mod path_rule;

/// The rule is the kernel's: a path of `N` bytes parses to itself exactly
/// when it is canonical.
fn rule_matches_kernel<const N: usize>() {
    let accepted = AtomicU64::new(0);
    every_ascii(N, |raw| {
        let bytes: &[u8; N] = raw.as_bytes().try_into().unwrap();
        let canonical = path_rule::canonical(bytes);
        let fixed = CanonicalPath::parse(raw).is_ok_and(|p| p.as_str() == raw);
        assert_eq!(canonical, fixed, "{raw:?}");
        // Few strings are canonical, so the threads rarely share this.
        if canonical {
            accepted.fetch_add(1, Ordering::Relaxed);
        }
    });
    assert!(accepted.into_inner() > 0);
}

#[test]
#[ignore = "exhaustive: minutes in release"]
fn law3_canonical_rule_matches_the_kernel_up_to_5_bytes() {
    rule_matches_kernel::<1>();
    rule_matches_kernel::<2>();
    rule_matches_kernel::<3>();
    rule_matches_kernel::<4>();
    rule_matches_kernel::<5>();
}

/// An escape cannot dodge a rule: over every pair of paths of 1 to 3 bytes
/// without escapes, writing one byte of either as `%XX`, or every byte `parse`
/// lets be escaped, changes no answer of `matches_prefix`.
#[test]
#[ignore = "exhaustive: minutes in release"]
fn law3_escapes_match_alike_up_to_3_bytes() {
    let mut paths = Vec::new();
    for len in 1..=3 {
        let found = std::sync::Mutex::new(Vec::new());
        every_ascii(len, |raw| {
            if !raw.contains('%') && CanonicalPath::parse(raw).is_ok_and(|p| p.as_str() == raw) {
                found.lock().unwrap().push(raw.to_owned());
            }
        });
        paths.extend(found.into_inner().unwrap());
    }
    let written: Vec<_> = paths.iter().map(|raw| (raw, spellings(raw))).collect();
    let (matched, refused) = (AtomicU64::new(0), AtomicU64::new(0));
    let threads = thread::available_parallelism().map_or(4, std::num::NonZero::get);
    thread::scope(|scope| {
        for part in written.chunks(written.len().div_ceil(threads)) {
            let (written, matched, refused) = (&written, &matched, &refused);
            scope.spawn(move || {
                let (mut yes, mut no) = (0, 0);
                for (path, path_spellings) in part {
                    for (prefix, prefix_spellings) in written {
                        let expected = *prefix == "/"
                            || path
                                .strip_prefix(prefix.as_str())
                                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
                        for a in path_spellings {
                            for b in prefix_spellings {
                                assert_eq!(a.matches_prefix(b), expected, "{a} under {b}");
                            }
                        }
                        if expected { yes += 1 } else { no += 1 }
                    }
                }
                matched.fetch_add(yes, Ordering::Relaxed);
                refused.fetch_add(no, Ordering::Relaxed);
            });
        }
    });
    assert!(matched.into_inner() > 0, "a pair that matches");
    assert!(refused.into_inner() > 0, "a pair that does not match");
}

/// `raw` as it is, with each byte escaped in turn, and with all of them
/// escaped, less the spellings `parse` refuses. The leading `/` stays.
fn spellings(raw: &str) -> Vec<CanonicalPath> {
    let escape = |escaped: &dyn Fn(usize) -> bool| {
        raw.bytes()
            .enumerate()
            .map(|(i, b)| {
                if escaped(i) {
                    format!("%{b:02X}")
                } else {
                    char::from(b).to_string()
                }
            })
            .collect::<String>()
    };
    let mut texts = vec![raw.to_owned()];
    texts.extend((1..raw.len()).map(|at| escape(&|i| i == at)));
    if raw.len() > 2 {
        texts.push(escape(&|i| i > 0));
    }
    texts
        .iter()
        .filter_map(|text| CanonicalPath::parse(text).ok())
        .collect()
}

/// Calls `check` on every ASCII string of exactly `len` bytes, split by first
/// byte across threads.
/// Asserts it checked all `128^len` of them.
fn every_ascii(len: usize, check: impl Fn(&str) + Sync) {
    let seen = AtomicU64::new(0);
    thread::scope(|scope| {
        let (check, seen) = (&check, &seen);
        for first in 0u8..128 {
            scope.spawn(move || {
                let mut bytes = vec![0u8; len];
                bytes[0] = first;
                let mut n = 0;
                loop {
                    // Every byte is below 0x80, so this is UTF-8.
                    check(std::str::from_utf8(&bytes).unwrap());
                    n += 1;
                    // The next string with the same first byte, or done.
                    let mut i = len;
                    loop {
                        if i == 1 {
                            seen.fetch_add(n, Ordering::Relaxed);
                            return;
                        }
                        i -= 1;
                        if bytes[i] < 127 {
                            bytes[i] += 1;
                            break;
                        }
                        bytes[i] = 0;
                    }
                }
            });
        }
    });
    let expected = 128u64.pow(u32::try_from(len).unwrap());
    assert_eq!(seen.into_inner(), expected, "every string of {len} bytes");
}

/// Law 4 at the proptest's bound: every ASCII prefix of 1 to 3 bytes that
/// parses, followed by each attack, never parses (`/` alone is replaced, not
/// prefixed), as the law states it.
#[test]
#[ignore = "exhaustive: minutes in release"]
fn law4_every_prefix_of_up_to_3_bytes() {
    const ATTACKS: [&str; 16] = [
        "/..",
        "/.",
        "/../etc/passwd",
        "/a/./b",
        "/a/../b",
        "/%2e%2e/secret",
        "/%2E/secret",
        "/a%2fb",
        "/a%5cb",
        "/a%252eb",
        "/a\\b",
        "/a//b",
        "/a?x=1",
        "/a#frag",
        "/a%00b",
        "/a b",
    ];
    let (root, other) = (AtomicU64::new(0), AtomicU64::new(0));
    for len in 1..=3 {
        every_ascii(len, |prefix| {
            if CanonicalPath::parse(prefix).is_err() {
                return;
            }
            if prefix == "/" { &root } else { &other }.fetch_add(1, Ordering::Relaxed);
            for attack in ATTACKS {
                let combined = if prefix == "/" {
                    attack.to_owned()
                } else {
                    format!("{prefix}{attack}")
                };
                assert!(
                    CanonicalPath::parse(&combined).is_err(),
                    "{combined:?} parsed"
                );
            }
        });
    }
    assert_eq!(root.into_inner(), 1, "the attack alone");
    assert!(other.into_inner() > 0, "the attack after a non-root prefix");
}

const LAW3_BYTES: usize = 5;

/// Law 3 on every ASCII string of 1 to 5 bytes, stated whole rather than in
/// the parts the Kani harnesses prove.
#[test]
#[ignore = "exhaustive: minutes in release"]
fn law3_every_string_of_up_to_5_bytes() {
    let (valid, other_form, non_root) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    for len in 1..=LAW3_BYTES {
        every_ascii(len, |raw| {
            let result = CanonicalPath::parse(raw);
            if in_valid_grammar(raw) {
                if raw != "/" {
                    valid.fetch_add(1, Ordering::Relaxed);
                }
                assert_eq!(
                    result.as_ref().map(CanonicalPath::as_str),
                    Ok(raw),
                    "{raw:?}"
                );
            }
            let Ok(parsed) = result else {
                return;
            };
            let text = parsed.as_str();
            if text != raw {
                other_form.fetch_add(1, Ordering::Relaxed);
            }
            assert_eq!(CanonicalPath::parse(text).as_ref(), Ok(&parsed), "{raw:?}");

            assert!(text.starts_with('/'), "{raw:?}");
            for b in text.bytes() {
                assert!(
                    b > 0x20 && b < 0x7f && b != b'\\' && b != b'?' && b != b'#',
                    "{raw:?}"
                );
            }
            if text != "/" {
                for seg in text[1..].split('/') {
                    assert!(!seg.is_empty() && seg != "." && seg != "..", "{raw:?}");
                }
                let suffixed = CanonicalPath::parse(&format!("{text}_x")).unwrap();
                assert!(!suffixed.matches_prefix(&parsed), "{raw:?}");
                let child = CanonicalPath::parse(&format!("{text}/c")).unwrap();
                assert!(child.matches_prefix(&parsed), "{raw:?}");
                non_root.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    assert!(valid.into_inner() > 0, "a valid path other than `/`");
    assert!(
        other_form.into_inner() > 0,
        "a path accepted in another form"
    );
    assert!(non_root.into_inner() > 0, "a non-root path is checked");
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
