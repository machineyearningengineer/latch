//! Law 1's algebra on every three policies over four layers, and what one HTTP
//! rule decides for every small request. Tests, not proofs: the Kani harnesses
//! prove the algebra for two policies of one layer each, and what one tool
//! rule decides, and run out of memory on these.

use std::collections::BTreeSet;

use latch_kernel::{
    CanonicalPath, EvalContext, HttpMethod, MethodMatcher, Policy, PolicyLayer, PolicyRule,
    RequestTarget, RouteKey, RouteMatcher, RuleMatcher, ToolMatcher, Verdict,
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

/// What one HTTP rule and one need or none decide in a context that satisfies
/// no need, as `src/law7_witness.rs` proves for a tool rule.
#[test]
fn law7_one_http_rule_decides_every_small_request() {
    let methods = [
        HttpMethod::Get,
        HttpMethod::Head,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
        HttpMethod::Options,
    ];
    let routes = ["a", "b"].map(|r| RouteKey::parse(r).unwrap());
    let paths = ["/", "/p", "/p/q", "/q"];
    // Whether a rule for `prefix` covers `path`.
    let covers = |prefix: &str, path: &str| {
        prefix == "/" || path == prefix || path.starts_with(&format!("{prefix}/"))
    };
    let allowed = [
        MethodMatcher::Any,
        MethodMatcher::OneOf(BTreeSet::from([HttpMethod::Get])),
    ];
    let mut requests = Vec::new();
    for route in &routes {
        for method in methods {
            for path in paths {
                requests.push((route.clone(), method, path));
            }
        }
    }
    let mut seen = BTreeSet::new();
    for (prefix, rule_methods) in paths
        .iter()
        .flat_map(|p| allowed.iter().map(move |m| (p, m)))
    {
        for verdict in [Verdict::Allow, Verdict::Gate, Verdict::Deny, Verdict::Hide] {
            for needs in [BTreeSet::new(), BTreeSet::from(["x".to_owned()])] {
                let layer = PolicyLayer {
                    rules: vec![PolicyRule {
                        matcher: RuleMatcher::Http {
                            route: RouteMatcher::Exact(routes[0].clone()),
                            methods: rule_methods.clone(),
                            path_prefix: CanonicalPath::parse(prefix).unwrap(),
                        },
                        verdict,
                    }],
                    needs: needs.clone(),
                    ..PolicyLayer::default()
                };
                for (route, method, path) in &requests {
                    let matched = *route == routes[0]
                        && (*rule_methods == MethodMatcher::Any || *method == HttpMethod::Get)
                        && covers(prefix, path);
                    let expected = if matched && verdict == Verdict::Hide {
                        Verdict::Hide
                    } else if !needs.is_empty() || !matched {
                        Verdict::Deny
                    } else {
                        verdict
                    };
                    let target = RequestTarget::Http {
                        route: route.clone(),
                        method: *method,
                        path: CanonicalPath::parse(path).unwrap(),
                    };
                    let decided = layer.evaluate(&target, &EvalContext::default()).verdict;
                    assert_eq!(decided, expected, "{layer:?} {target:?}");
                    seen.insert(decided);
                }
            }
        }
    }
    assert_eq!(seen.len(), 4, "every verdict");
}
