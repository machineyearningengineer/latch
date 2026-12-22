#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use latch_kernel::{
    ApprovalProof, AuthorizeError, CanonicalPath, CaveatSpec, CurrencyCode, DecisionReason,
    EvalContext, HttpMethod, LeaseChain, LeaseError, LeaseId, MethodMatcher, Policy, PolicyLayer,
    PolicyRule, PublicKeyBytes, RequestFrame, RequestTarget, RootGrant, RootGrantSpec, RouteKey,
    RouteMatcher, RouteScope, RuleMatcher, ToolAnnotations, ToolId, ToolMatcher, ToolName, Verdict,
    authorize_hop, decode_lease_chain, encode_lease_chain, ensure_currency_matches,
    format_money_micros, parse_money_micros,
};
use proptest::prelude::*;

/// Every route key the parser accepts, not just the fixed list (law 5, #52).
fn arb_any_route_key() -> impl Strategy<Value = RouteKey> {
    "[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
        .prop_filter_map("not a route key", |raw| RouteKey::parse(&raw).ok())
}

/// Every tool name the parser accepts, digits first and up to 128 bytes included.
fn arb_any_tool_name() -> impl Strategy<Value = ToolName> {
    "[A-Za-z0-9][A-Za-z0-9_-]{0,127}".prop_map(|raw| ToolName::parse(&raw).unwrap())
}

fn arb_route_key() -> impl Strategy<Value = RouteKey> {
    prop::sample::select(vec![
        "vertex",
        "openai",
        "anthropic",
        "porkbun",
        "executor-google",
        "systems-learning",
        "github",
        "stripe",
    ])
    .prop_map(|s| RouteKey::parse(s).unwrap())
}

fn arb_tool_name() -> impl Strategy<Value = ToolName> {
    "[a-zA-Z][a-zA-Z0-9_-]{0,24}".prop_map(|s| ToolName::parse(&s).unwrap())
}

fn arb_method() -> impl Strategy<Value = HttpMethod> {
    prop_oneof![
        Just(HttpMethod::Get),
        Just(HttpMethod::Head),
        Just(HttpMethod::Post),
        Just(HttpMethod::Put),
        Just(HttpMethod::Patch),
        Just(HttpMethod::Delete),
        Just(HttpMethod::Options),
    ]
}

fn arb_verdict() -> impl Strategy<Value = Verdict> {
    prop_oneof![
        Just(Verdict::Allow),
        Just(Verdict::Gate),
        Just(Verdict::Deny),
        Just(Verdict::Hide),
    ]
}

fn arb_valid_path() -> impl Strategy<Value = String> {
    prop::collection::vec("[a-zA-Z0-9_-]{1,12}", 0..6).prop_map(|segs| {
        if segs.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", segs.join("/"))
        }
    })
}

fn arb_target() -> impl Strategy<Value = RequestTarget> {
    prop_oneof![
        (arb_route_key(), arb_method(), arb_valid_path()).prop_map(|(route, method, path)| {
            RequestTarget::Http {
                route,
                method,
                path: CanonicalPath::parse(&path).unwrap(),
            }
        }),
        (
            arb_route_key(),
            arb_tool_name(),
            prop::option::of(any::<bool>()),
            prop::option::of(any::<bool>()),
        )
            .prop_map(|(route, tool, ro, dest)| RequestTarget::McpTool {
                route,
                tool,
                annotations: ToolAnnotations {
                    read_only_hint: ro,
                    destructive_hint: dest,
                },
            }),
    ]
}

fn arb_rule() -> impl Strategy<Value = PolicyRule> {
    let route_m = prop_oneof![
        Just(RouteMatcher::Any),
        arb_route_key().prop_map(RouteMatcher::Exact)
    ];
    let http_rule = (
        route_m.clone(),
        prop_oneof![
            Just(MethodMatcher::Any),
            prop::collection::btree_set(arb_method(), 0..4).prop_map(MethodMatcher::OneOf),
        ],
        arb_valid_path(),
        arb_verdict(),
    )
        .prop_map(|(route, methods, path, verdict)| PolicyRule {
            matcher: RuleMatcher::Http {
                route,
                methods,
                path_prefix: CanonicalPath::parse(&path).unwrap(),
            },
            verdict,
        });

    let mcp_rule = (
        route_m,
        prop_oneof![
            Just(ToolMatcher::Any),
            arb_tool_name().prop_map(ToolMatcher::Exact),
            "[a-z]{1,4}".prop_map(ToolMatcher::Prefix),
        ],
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        arb_verdict(),
    )
        .prop_map(
            |(route, tool, require_read_only, reject_destructive, require_destructive, verdict)| {
                PolicyRule {
                    matcher: RuleMatcher::McpTool {
                        route,
                        tool,
                        require_read_only,
                        reject_destructive,
                        require_destructive,
                    },
                    verdict,
                }
            },
        );

    prop_oneof![http_rule, mcp_rule]
}

fn arb_policy() -> impl Strategy<Value = Policy> {
    (
        prop::collection::vec(arb_rule(), 0..5),
        prop::collection::btree_set((arb_route_key(), arb_tool_name()), 0..3),
        prop::collection::btree_set(prop::sample::select(vec!["env_a", "env_b", "env_c"]), 0..2),
        prop::option::of(0u64..10_000_000),
        any::<bool>(),
    )
        .prop_map(
            |(rules, blocked, needs, max_budget_micros, allow_unpriced)| {
                let blocked_tools = blocked
                    .into_iter()
                    .map(|(r, t)| ToolId::new(r, t))
                    .collect();
                let needs = needs.into_iter().map(str::to_owned).collect();
                Policy::from_layer(PolicyLayer {
                    rules,
                    blocked_tools,
                    needs,
                    max_budget_micros,
                    allow_unpriced,
                    argument_rules: BTreeSet::new(),
                })
            },
        )
}

fn arb_route_scope() -> impl Strategy<Value = RouteScope> {
    prop_oneof![
        Just(RouteScope::All),
        prop::collection::btree_set(arb_route_key(), 0..4).prop_map(RouteScope::Only),
    ]
}

fn key_from_seed(seed: [u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&seed)
}

/// 10k cases by default; `PROPTEST_CASES` lowers it where every mutant reruns
/// the suite (the nightly mutation job).
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn law_obo_intersection_algebra(
        a in arb_policy(),
        b in arb_policy(),
        c in arb_policy(),
        target in arb_target(),
        satisfied in prop::collection::btree_set(prop::sample::select(vec!["env_a", "env_b", "env_c"]), 0..4),
    ) {
        let ctx = EvalContext {
            satisfied_needs: satisfied.into_iter().map(str::to_owned).collect(),
        };

        let ab = a.intersect(&b);
        let ba = b.intersect(&a);
        let abc_left = ab.intersect(&c);
        let abc_right = a.intersect(&b.intersect(&c));
        let aa = a.intersect(&a);

        let ev_a = a.evaluate(&target, &ctx);
        let ev_b = b.evaluate(&target, &ctx);
        let ev_ab = ab.evaluate(&target, &ctx);
        let ev_ba = ba.evaluate(&target, &ctx);

        // Commutativity
        prop_assert_eq!(ev_ab.verdict, ev_ba.verdict);
        prop_assert_eq!(ab.max_budget_micros(), ba.max_budget_micros());
        prop_assert_eq!(ab.allow_unpriced(), ba.allow_unpriced());
        prop_assert_eq!(ab.content_hash(), ba.content_hash());

        // Associativity
        prop_assert_eq!(
            abc_left.evaluate(&target, &ctx).verdict,
            abc_right.evaluate(&target, &ctx).verdict
        );
        prop_assert_eq!(abc_left.content_hash(), abc_right.content_hash());

        // Idempotence
        prop_assert_eq!(aa.evaluate(&target, &ctx).verdict, ev_a.verdict);
        prop_assert_eq!(aa.content_hash(), a.content_hash());

        // Monotonic narrowing: intersection is never more permissive than either input.
        prop_assert!(ev_ab.verdict >= ev_a.verdict);
        prop_assert!(ev_ab.verdict >= ev_b.verdict);
        if let Some(a_cap) = a.max_budget_micros() {
            prop_assert!(ab.max_budget_micros().is_some_and(|cap| cap <= a_cap));
        }
        if let Some(b_cap) = b.max_budget_micros() {
            prop_assert!(ab.max_budget_micros().is_some_and(|cap| cap <= b_cap));
        }
    }

    #[test]
    fn law_fail_closed_need(
        target in arb_target(),
        missing_need in "[a-z_]{3,12}",
    ) {
        let allow_all_layer = PolicyLayer {
            rules: vec![
                PolicyRule {
                    matcher: RuleMatcher::Http {
                        route: RouteMatcher::Any,
                        methods: MethodMatcher::Any,
                        path_prefix: CanonicalPath::parse("/").unwrap(),
                    },
                    verdict: Verdict::Allow,
                },
                PolicyRule {
                    matcher: RuleMatcher::McpTool {
                        route: RouteMatcher::Any,
                        tool: ToolMatcher::Any,
                        require_read_only: false,
                        reject_destructive: false,
                        require_destructive: false,
                    },
                    verdict: Verdict::Allow,
                },
            ],
            blocked_tools: BTreeSet::new(),
            needs: BTreeSet::from([missing_need]),
            max_budget_micros: Some(1_000_000),
            allow_unpriced: true,
            argument_rules: BTreeSet::new(),
        };
        let policy = Policy::from_layer(allow_all_layer);
        let empty_ctx = EvalContext::default();

        let eval = policy.evaluate(&target, &empty_ctx);
        prop_assert_eq!(eval.verdict, Verdict::Deny);
        prop_assert_eq!(eval.reason, DecisionReason::UnsatisfiedNeed);

        let issuer = key_from_seed([1u8; 32]);
        let holder = key_from_seed([2u8; 32]);
        let holder_pk = PublicKeyBytes(holder.verifying_key().to_bytes());
        let issuer_pk = PublicKeyBytes(issuer.verifying_key().to_bytes());
        let root = RootGrant::mint(
            &issuer,
            RootGrantSpec {
                root_lease_id: LeaseId([1u8; 16]),
                jti: LeaseId([1u8; 16]),
                holder_pk,
                expires_at_ms: 10_000,
                budget_micros: Some(1_000_000),
                routes: RouteScope::All,
                read_only_only: false,
                needs: BTreeSet::new(),
            },
        );
        let verified = LeaseChain::from_root(root)
            .verify(&issuer_pk, &holder_pk, 1_000, |_, _| false)
            .unwrap();
        let frame = RequestFrame::new(target, b"{}");
        let res = authorize_hop(&verified, &policy, None, &frame, &empty_ctx, None);
        prop_assert_eq!(res.unwrap_err(), AuthorizeError::UnsatisfiedNeed);
    }

    #[test]
    fn law_canonical_path_idempotent_and_safe(path in arb_valid_path()) {
        let parsed = CanonicalPath::parse(&path).unwrap();
        let reparsed = CanonicalPath::parse(parsed.as_str()).unwrap();
        prop_assert_eq!(parsed.clone(), reparsed);

        // Segment-boundary prefix safety: `/seg` never matches `/seg_extra`.
        if parsed.as_str() != "/" {
            let suffixed = CanonicalPath::parse(&format!("{}_extra", parsed.as_str())).unwrap();
            prop_assert!(!suffixed.matches_prefix(&parsed));
            let child = CanonicalPath::parse(&format!("{}/child", parsed.as_str())).unwrap();
            prop_assert!(child.matches_prefix(&parsed));
        }
    }

    #[test]
    fn law_path_traversal_rejected(
        prefix in arb_valid_path(),
        attack in prop::sample::select(vec![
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
        ]),
    ) {
        let combined = if prefix == "/" {
            attack.to_owned()
        } else {
            format!("{prefix}{attack}")
        };
        prop_assert!(CanonicalPath::parse(&combined).is_err());
    }

    #[test]
    fn law_tool_id_wire_bijective(route in arb_any_route_key(), tool in arb_any_tool_name()) {
        let id = ToolId::new(route, tool);
        let wire = id.wire_name();
        prop_assert!(!wire.contains('.'));
        let parsed = ToolId::parse_wire(&wire).unwrap();
        prop_assert_eq!(parsed, id);
    }

    #[test]
    fn law_tool_id_wire_parse_is_injective(
        route in "[A-Za-z0-9][A-Za-z0-9_-]{0,8}",
        gap in 0usize..5,
        tool in "[A-Za-z0-9_-]{0,8}",
    ) {
        let wire = format!("{route}{}{tool}", "_".repeat(gap));
        if let Ok(id) = ToolId::parse_wire(&wire) {
            prop_assert_eq!(id.wire_name(), wire);
        }
    }

    #[test]
    fn law_monotonic_attenuation_and_non_stripping(
        root_seed in any::<[u8; 32]>(),
        parent_seed in any::<[u8; 32]>(),
        child_seed in any::<[u8; 32]>(),
        root_exp in 2_000u64..100_000,
        child_exp in 2_000u64..100_000,
        root_budget in prop::option::of(1u64..10_000_000),
        child_budget in prop::option::of(1u64..10_000_000),
        root_routes in arb_route_scope(),
        child_routes in arb_route_scope(),
        root_ro in any::<bool>(),
        child_ro in any::<bool>(),
    ) {
        prop_assume!(parent_seed != child_seed);

        let issuer = key_from_seed(root_seed);
        let parent = key_from_seed(parent_seed);
        let child = key_from_seed(child_seed);
        let issuer_pk = PublicKeyBytes(issuer.verifying_key().to_bytes());
        let parent_pk = PublicKeyBytes(parent.verifying_key().to_bytes());
        let child_pk = PublicKeyBytes(child.verifying_key().to_bytes());

        let root = RootGrant::mint(
            &issuer,
            RootGrantSpec {
                root_lease_id: LeaseId([10u8; 16]),
                jti: LeaseId([11u8; 16]),
                holder_pk: parent_pk,
                expires_at_ms: root_exp,
                budget_micros: root_budget,
                routes: root_routes.clone(),
                read_only_only: root_ro,
                needs: BTreeSet::new(),
            },
        );
        let root_chain = LeaseChain::from_root(root);

        let spec = CaveatSpec {
            jti: LeaseId([12u8; 16]),
            next_holder_pk: child_pk,
            expires_at_ms: child_exp,
            budget_micros: child_budget,
            routes: child_routes.clone(),
            read_only_only: child_ro,
            extra_needs: BTreeSet::new(),
        };

        let is_widening = child_exp > root_exp
            || match (root_budget, child_budget) {
                (Some(pb), Some(cb)) => cb > pb,
                (Some(_), None) => true,
                _ => false,
            }
            || !child_routes.is_subset_of(&root_routes)
            || (root_ro && !child_ro);

        let attenuated = root_chain.attenuate(&parent, spec);
        if is_widening {
            prop_assert_eq!(attenuated.unwrap_err(), LeaseError::WideningAttempt);
        } else {
            let chain = attenuated.unwrap();
            // Wire codec roundtrip is bijective for every attenuated chain.
            let wire = encode_lease_chain(&chain);
            prop_assert_eq!(&decode_lease_chain(&wire).unwrap(), &chain);

            let verified = chain
                .verify(&issuer_pk, &child_pk, 1_000, |_, _| false)
                .unwrap();

            // Effective authority never exceeds root.
            prop_assert!(verified.expires_at_ms() <= root_exp);
            if let Some(rb) = root_budget {
                prop_assert!(verified.budget_micros().is_some_and(|cb| cb <= rb));
            }
            prop_assert!(verified.routes().is_subset_of(&root_routes));
            prop_assert!(!root_ro || verified.read_only_only());

            // Non-stripping: dropping the caveat and presenting as child fails.
            let stripped = LeaseChain {
                root: chain.root.clone(),
                caveats: Vec::new(),
            };
            prop_assert_eq!(
                stripped.verify(&issuer_pk, &child_pk, 1_000, |_, _| false).unwrap_err(),
                LeaseError::PresenterMismatch
            );

            // Tampering any caveat signature fails verification.
            let mut tampered = chain.clone();
            tampered.caveats[0].signature.0[0] ^= 0x01;
            prop_assert_eq!(
                tampered.verify(&issuer_pk, &child_pk, 1_000, |_, _| false).unwrap_err(),
                LeaseError::InvalidSignature
            );

            // Revocation on root_lease_id kills child immediately.
            prop_assert_eq!(
                chain.verify(&issuer_pk, &child_pk, 1_000, |root_id, _| root_id == LeaseId([10u8; 16])).unwrap_err(),
                LeaseError::Revoked
            );
        }
    }

    #[test]
    fn law_authorized_hop_witness_soundness(
        policy in arb_policy(),
        obo in prop::option::of(arb_policy()),
        target in arb_target(),
        payload in prop::collection::vec(any::<u8>(), 0..64),
        wrong_digest_byte in any::<u8>(),
    ) {
        let issuer = key_from_seed([7u8; 32]);
        let holder = key_from_seed([8u8; 32]);
        let issuer_pk = PublicKeyBytes(issuer.verifying_key().to_bytes());
        let holder_pk = PublicKeyBytes(holder.verifying_key().to_bytes());
        let root = RootGrant::mint(
            &issuer,
            RootGrantSpec {
                root_lease_id: LeaseId([20u8; 16]),
                jti: LeaseId([21u8; 16]),
                holder_pk,
                expires_at_ms: 50_000,
                budget_micros: Some(5_000_000),
                routes: RouteScope::All,
                read_only_only: false,
                needs: BTreeSet::new(),
            },
        );
        let verified = LeaseChain::from_root(root)
            .verify(&issuer_pk, &holder_pk, 1_000, |_, _| false)
            .unwrap();
        let ctx = EvalContext::default();
        let frame = RequestFrame::new(target.clone(), &payload);

        let effective = match &obo {
            Some(u) => policy.intersect(u),
            None => policy.clone(),
        };
        let expected_verdict = effective.evaluate(&target, &ctx).verdict;
        let res_no_approval = authorize_hop(&verified, &policy, obo.as_ref(), &frame, &ctx, None);

        match expected_verdict {
            Verdict::Allow => {
                let hop = res_no_approval.unwrap();
                prop_assert_eq!(hop.request_digest(), frame.canonical_digest());
            }
            Verdict::Gate => {
                let err = res_no_approval.unwrap_err();
                prop_assert_eq!(err, AuthorizeError::GateRequired { request_digest: frame.canonical_digest() });

                // Mismatched digest approval MUST fail.
                let mut bad_digest = frame.canonical_digest();
                bad_digest[0] ^= wrong_digest_byte | 1;
                let bad_proof = ApprovalProof {
                    gate_id: LeaseId([99u8; 16]),
                    lease_id: verified.jti(),
                    request_digest: bad_digest,
                };
                prop_assert_eq!(
                    authorize_hop(&verified, &policy, obo.as_ref(), &frame, &ctx, Some(&bad_proof)).unwrap_err(),
                    AuthorizeError::InvalidApprovalProof
                );

                // Matching digest approval succeeds.
                let good_proof = ApprovalProof {
                    gate_id: LeaseId([99u8; 16]),
                    lease_id: verified.jti(),
                    request_digest: frame.canonical_digest(),
                };
                let hop = authorize_hop(&verified, &policy, obo.as_ref(), &frame, &ctx, Some(&good_proof)).unwrap();
                prop_assert_eq!(hop.approved_gate_id(), Some(LeaseId([99u8; 16])));
            }
            Verdict::Deny => {
                prop_assert!(matches!(
                    res_no_approval,
                    Err(AuthorizeError::Denied(_) | AuthorizeError::UnsatisfiedNeed)
                ));
            }
            Verdict::Hide => {
                prop_assert_eq!(res_no_approval.unwrap_err(), AuthorizeError::Hidden);
            }
        }
    }

    #[test]
    fn law_money_decimal_parse_format_exact(
        micros in 0u64..10_000_000_000_000u64,
        cur in prop::sample::select(vec!["USD", "GBP", "EUR", "JPY", "CREDITS"]),
    ) {
        let formatted = format_money_micros(micros, cur);
        let reparsed = parse_money_micros(&formatted).unwrap();
        prop_assert_eq!(reparsed.micros, micros);
        prop_assert_eq!(reparsed.currency.as_ref().map(CurrencyCode::as_str), Some(cur));

        let expected = CurrencyCode::parse(cur).unwrap();
        prop_assert!(ensure_currency_matches(reparsed.currency.as_ref(), &expected).is_ok());
        let other = CurrencyCode::parse(if cur == "USD" { "GBP" } else { "USD" }).unwrap();
        prop_assert!(ensure_currency_matches(reparsed.currency.as_ref(), &other).is_err());
    }
}
