//! The Kani stubs do what the functions they replace do: every input over a small alphabet,
//! up to the lengths the harnesses search.

use std::mem::ManuallyDrop;

use latch_kernel::{
    ArgumentCheck, ArgumentRule, ArgumentValue, PolicyLayer, PolicyRule, RouteKey, RouteMatcher,
    RuleMatcher, ToolId, ToolMatcher, ToolName, Verdict,
};

#[allow(dead_code)]
#[path = "../src/layer.rs"]
mod layer;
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
        for x in *b"/a.%" {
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

fn rule() -> PolicyRule {
    PolicyRule {
        matcher: RuleMatcher::McpTool {
            route: RouteMatcher::Any,
            tool: ToolMatcher::Any,
            require_read_only: false,
            reject_destructive: false,
            require_destructive: false,
        },
        verdict: Verdict::Allow,
    }
}

#[test]
fn a_cloned_layer_equals_the_original() {
    let layer = PolicyLayer {
        rules: vec![rule()],
        blocked_tools: [ToolId::new(
            RouteKey::parse("a").unwrap(),
            ToolName::parse("b").unwrap(),
        )]
        .into(),
        needs: ["n".to_owned()].into(),
        max_budget_micros: Some(5),
        allow_unpriced: true,
        argument_rules: [ArgumentRule {
            name: "r".to_owned(),
            matcher: rule().matcher,
            argument: vec!["x".to_owned()],
            check: ArgumentCheck::OneOf([ArgumentValue::Integer(1)].into()),
            optional: false,
        }]
        .into(),
    };
    // The copy shares the original's memory, so it must not be dropped.
    let copy = ManuallyDrop::new(layer::clone(&layer));
    assert_eq!(*copy, layer);
    assert_eq!(*copy, layer.clone());
}

#[test]
fn compare_matches_the_derived_order() {
    let mut layers = Vec::new();
    for rules in [vec![], vec![rule()]] {
        for max_budget_micros in [None, Some(0), Some(1), Some(u64::MAX)] {
            for allow_unpriced in [false, true] {
                layers.push(PolicyLayer {
                    rules: rules.clone(),
                    max_budget_micros,
                    allow_unpriced,
                    ..PolicyLayer::default()
                });
            }
        }
    }
    for a in &layers {
        // `compare` takes no two layers that both have a rule.
        for b in layers
            .iter()
            .filter(|b| a.rules.is_empty() || b.rules.is_empty())
        {
            assert_eq!(layer::compare(a, b), a.cmp(b));
            assert_eq!(layer::eq(a, b), a == b);
        }
    }
}

#[test]
fn compare_refuses_layers_it_does_not_read_in_full() {
    let plain = PolicyLayer::default();
    let ruled = PolicyLayer {
        rules: vec![rule()],
        ..PolicyLayer::default()
    };
    let needy = PolicyLayer {
        needs: ["n".to_owned()].into(),
        ..PolicyLayer::default()
    };
    for (a, b) in [(&ruled, &ruled), (&needy, &plain), (&plain, &needy)] {
        assert!(std::panic::catch_unwind(|| layer::compare(a, b)).is_err());
    }
}

#[test]
fn copy_from_slice_matches_core() {
    for from in every(b"/_a", 8) {
        let mut ours = vec![0; from.len()];
        stubs::copy_from_slice(&mut ours, &from);
        assert_eq!(ours, from);
    }
    for (to, from) in [(0, 1), (1, 0), (2, 3), (3, 2)] {
        let copied = std::panic::catch_unwind(|| {
            stubs::copy_from_slice(&mut vec![0u8; to], &vec![0; from]);
        });
        assert!(copied.is_err(), "{from} bytes into {to}");
    }
}

#[test]
fn stubs_for_valid_names_match_core() {
    for bytes in every(b"_a\x80", 5) {
        let ours = std::panic::catch_unwind(|| stubs::ascii_from_utf8(&bytes).unwrap());
        assert_eq!(ours.ok(), std::str::from_utf8(&bytes).ok());
    }
    for byte in 0..=u8::MAX {
        let ours = std::panic::catch_unwind(|| stubs::is_alphanumeric(&byte));
        assert_eq!(ours.unwrap_or(false), byte.is_ascii_alphanumeric());
    }
    for text in every(b"_a", 5) {
        let text = std::str::from_utf8(&text).unwrap();
        let ours = std::panic::catch_unwind(|| stubs::str_lacks("__", text));
        assert_eq!(ours.unwrap_or(true), text.contains("__"));
    }
}
