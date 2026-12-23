//! Law 1's algebra on every three policies over four layers. A test, not a
//! proof: the Kani harnesses prove it for two policies of one layer each, and
//! cannot reach associativity.

use std::collections::BTreeSet;

use latch_kernel::{
    Policy, PolicyLayer, PolicyRule, RouteMatcher, RuleMatcher, ToolMatcher, Verdict,
};

/// Four different layers: two that differ in their cap, one in its rules and
/// one in its needs.
fn layers() -> [PolicyLayer; 4] {
    let capped = |cap| PolicyLayer {
        max_budget_micros: Some(cap),
        ..PolicyLayer::default()
    };
    let rule = PolicyRule {
        matcher: RuleMatcher::McpTool {
            route: RouteMatcher::Any,
            tool: ToolMatcher::Any,
            require_read_only: false,
            reject_destructive: false,
            require_destructive: false,
        },
        verdict: Verdict::Allow,
    };
    [
        capped(1),
        capped(2),
        PolicyLayer {
            rules: vec![rule],
            allow_unpriced: true,
            ..PolicyLayer::default()
        },
        PolicyLayer {
            needs: BTreeSet::from(["a".to_owned()]),
            ..PolicyLayer::default()
        },
    ]
}

/// The policy of the layers in `bits`, added lowest bit first.
fn policy(layers: &[PolicyLayer; 4], bits: usize) -> Policy {
    layers
        .iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .fold(Policy::deny_all(), |policy, (_, layer)| {
            policy.intersect(&Policy::from_layer(layer.clone()))
        })
}

#[test]
fn law1_union_of_every_three_policies_over_four_layers() {
    let layers = layers();
    let policies: Vec<Policy> = (0..16).map(|bits| policy(&layers, bits)).collect();
    for (i, a) in policies.iter().enumerate() {
        assert_eq!(a.intersect(a), *a);
        for (j, b) in policies.iter().enumerate() {
            assert_eq!(i == j, a == b, "the 16 policies differ");
            let ab = a.intersect(b);
            assert_eq!(ab, policies[i | j]);
            assert_eq!(ab, b.intersect(a));
            assert_eq!(ab.intersect(b), ab);
            for (k, c) in policies.iter().enumerate() {
                assert_eq!(ab.intersect(c), policies[i | j | k]);
                assert_eq!(a.intersect(&b.intersect(c)), policies[i | j | k]);
            }
        }
    }
}
