//! Argument rules only ever refuse (PLAN L9).

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use ed25519_dalek::SigningKey;
use latch_kernel::{
    AllowedHeaders, ApprovalProof, ArgumentCheck, ArgumentPattern, ArgumentRule, ArgumentValue,
    AuthorizeError, CanonicalPath, EvalContext, HttpMethod, LeaseChain, LeaseId, MethodMatcher,
    Policy, PolicyLayer, PolicyRule, PublicKeyBytes, RequestFrame, RequestTarget, RootGrant,
    RootGrantSpec, RouteKey, RouteMatcher, RouteScope, RuleMatcher, ToolAnnotations, ToolMatcher,
    ToolName, Verdict, VerifiedLease, authorize_hop, narrow_by_arguments,
};
use proptest::prelude::*;

const VERDICTS: [Verdict; 4] = [Verdict::Allow, Verdict::Gate, Verdict::Deny, Verdict::Hide];

/// Signed once: the laws ask for it thousands of times.
fn lease() -> &'static VerifiedLease {
    static LEASE: OnceLock<VerifiedLease> = OnceLock::new();
    LEASE.get_or_init(mint)
}

fn mint() -> VerifiedLease {
    let issuer = SigningKey::from_bytes(&[7; 32]);
    let holder = PublicKeyBytes(SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes());
    let root = RootGrant::mint(
        &issuer,
        RootGrantSpec {
            root_lease_id: LeaseId([20; 16]),
            jti: LeaseId([21; 16]),
            holder_pk: holder,
            expires_at_ms: 50_000,
            budget_micros: None,
            routes: RouteScope::All,
            read_only_only: false,
            needs: BTreeSet::new(),
        },
    );
    LeaseChain::from_root(root)
        .verify(
            &PublicKeyBytes(issuer.verifying_key().to_bytes()),
            &holder,
            1_000,
            |_, _| false,
        )
        .unwrap()
}

fn matcher(http: bool) -> RuleMatcher {
    if http {
        RuleMatcher::Http {
            route: RouteMatcher::Any,
            methods: MethodMatcher::Any,
            path_prefix: CanonicalPath::parse("/").unwrap(),
        }
    } else {
        RuleMatcher::McpTool {
            route: RouteMatcher::Any,
            tool: ToolMatcher::Any,
            require_read_only: false,
            reject_destructive: false,
            require_destructive: false,
        }
    }
}

fn target(http: bool) -> RequestTarget {
    let route = RouteKey::parse("ci").unwrap();
    if http {
        RequestTarget::Http {
            route,
            method: HttpMethod::Get,
            path: CanonicalPath::parse("/deploy").unwrap(),
        }
    } else {
        RequestTarget::McpTool {
            route,
            tool: ToolName::parse("deploy").unwrap(),
            annotations: ToolAnnotations::default(),
        }
    }
}

fn env(values: &[&str], http: bool) -> ArgumentRule {
    ArgumentRule {
        name: "deploy-env".to_owned(),
        matcher: matcher(http),
        argument: vec!["env".to_owned()],
        check: ArgumentCheck::OneOf(
            values
                .iter()
                .map(|v| ArgumentValue::Text((*v).to_owned()))
                .collect(),
        ),
        optional: false,
    }
}

fn policy(verdict: Verdict, rules: impl IntoIterator<Item = ArgumentRule>) -> Policy {
    Policy::from_layer(PolicyLayer {
        rules: [true, false]
            .map(|http| PolicyRule {
                matcher: matcher(http),
                verdict,
            })
            .to_vec(),
        argument_rules: rules.into_iter().collect(),
        ..PolicyLayer::default()
    })
}

/// What a caller gets, once an approval is there if one is needed.
fn outcome(policy: &Policy, frame: &RequestFrame<'_>, approved: bool) -> Verdict {
    let lease = lease();
    let proof = ApprovalProof {
        gate_id: LeaseId([42; 16]),
        lease_id: lease.jti(),
        request_digest: frame.canonical_digest(),
    };
    let proof = approved.then_some(&proof);
    match authorize_hop(lease, policy, None, frame, &EvalContext::default(), proof) {
        Ok(_) => Verdict::Allow,
        Err(AuthorizeError::GateRequired { .. }) => Verdict::Gate,
        Err(AuthorizeError::Hidden) => Verdict::Hide,
        Err(_) => Verdict::Deny,
    }
}

#[test]
fn a_refused_argument_names_its_rule_and_no_approval_carries_it() {
    let lease = lease();
    let bad = RequestFrame::new(target(false), br#"{"env":"prod"}"#);
    let good = RequestFrame::new(target(false), br#"{"env":"test"}"#);
    let proof = |f: &RequestFrame<'_>| ApprovalProof {
        gate_id: LeaseId([42; 16]),
        lease_id: lease.jti(),
        request_digest: f.canonical_digest(),
    };
    let ctx = EvalContext::default();
    let refused = AuthorizeError::ArgumentRefused {
        rule: "deploy-env".to_owned(),
        argument: "env".to_owned(),
    };
    for verdict in [Verdict::Allow, Verdict::Gate] {
        let p = policy(verdict, [env(&["test"], false)]);
        for approval in [None, Some(&proof(&bad))] {
            assert_eq!(
                authorize_hop(lease, &p, None, &bad, &ctx, approval).unwrap_err(),
                refused
            );
        }
        assert!(authorize_hop(lease, &p, None, &good, &ctx, Some(&proof(&good))).is_ok());
    }
    assert_eq!(
        refused.to_string(),
        "argument 'env' is refused by rule 'deploy-env'"
    );
    // An error naming the rule would tell the caller the tool exists.
    let hidden = policy(Verdict::Hide, [env(&["test"], false)]);
    assert_eq!(
        authorize_hop(lease, &hidden, None, &bad, &ctx, None).unwrap_err(),
        AuthorizeError::Hidden
    );
    // Nor does a call denied anyway learn which rule its arguments break.
    let denied = policy(Verdict::Deny, [env(&["test"], false)]);
    assert!(matches!(
        authorize_hop(lease, &denied, None, &bad, &ctx, None),
        Err(AuthorizeError::Denied(_))
    ));
}

#[test]
fn rules_of_both_sides_apply_even_under_one_name() {
    let bot = policy(Verdict::Allow, [env(&["test", "staging"], false)]);
    let user = policy(Verdict::Allow, [env(&["staging", "prod"], false)]);
    let call = |p: &Policy, obo, env: &str| {
        let payload = format!(r#"{{"env":"{env}"}}"#);
        let frame = RequestFrame::new(target(false), payload.as_bytes());
        authorize_hop(lease(), p, obo, &frame, &EvalContext::default(), None).is_ok()
    };
    assert!(call(&bot, None, "test") && call(&user, None, "prod"));
    for (p, obo) in [
        (&bot, Some(&user)),
        (&user, Some(&bot)),
        (&bot.intersect(&user), None),
    ] {
        assert!(call(p, obo, "staging"));
        assert!(!call(p, obo, "test") && !call(p, obo, "prod"));
    }
}

#[test]
fn a_payload_no_rule_covers_is_not_read() {
    let http_only = policy(Verdict::Allow, [env(&["test"], true)]);
    let frame = RequestFrame::new(target(false), b"not json");
    assert_eq!(outcome(&http_only, &frame, false), Verdict::Allow);
    // Tool lists ask about a target, before there are any arguments.
    let ruled = policy(Verdict::Allow, [env(&["test"], false)]);
    let listed = ruled.evaluate(&target(false), &EvalContext::default());
    assert_eq!(listed.verdict, Verdict::Allow);
}

#[test]
fn the_content_hash_covers_every_part_of_a_rule() {
    let base = env(&["test"], false);
    let with = |change: &dyn Fn(&mut ArgumentRule)| {
        let mut r = base.clone();
        change(&mut r);
        policy(Verdict::Allow, [r]).content_hash()
    };
    let one = |v| ArgumentCheck::OneOf(BTreeSet::from([v]));
    let hashes = [
        policy(Verdict::Allow, []).content_hash(),
        policy(Verdict::Allow, [base.clone(), env(&["prod"], false)]).content_hash(),
        with(&|_| ()),
        with(&|r| r.name = "other".to_owned()),
        with(&|r| r.matcher = matcher(true)),
        with(&|r| r.argument = vec!["e".to_owned(), "nv".to_owned()]),
        with(&|r| r.optional = true),
        with(&|r| r.check = one(ArgumentValue::Text("5".to_owned()))),
        with(&|r| r.check = one(ArgumentValue::Integer(5))),
        with(&|r| r.check = one(ArgumentValue::Integer(1))),
        with(&|r| r.check = one(ArgumentValue::Boolean(true))),
        with(&|r| r.check = one(ArgumentValue::Boolean(false))),
        with(&|r| {
            r.check =
                ArgumentCheck::Matches(BTreeSet::from([ArgumentPattern::parse("test").unwrap()]));
        }),
    ];
    assert_eq!(BTreeSet::from(hashes).len(), hashes.len());
}

/// Stored policies are found by hash: one without argument rules keeps it.
#[test]
fn a_policy_without_argument_rules_keeps_its_hash() {
    let hash = policy(Verdict::Gate, []).content_hash();
    assert_eq!(
        blake3_hex(&hash),
        "85ae973ea839f4ab86f6a5242c982cf7fa51cfb4eb0f62e263014669def76b34"
    );
}

fn blake3_hex(hash: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    hash.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn arb_rule() -> impl Strategy<Value = ArgumentRule> {
    let value = prop_oneof![
        prop::sample::select(vec!["test", "prod", "5", "true"])
            .prop_map(|v| ArgumentValue::Text(v.to_owned())),
        prop::sample::select(vec![1i64, 5]).prop_map(ArgumentValue::Integer),
        any::<bool>().prop_map(ArgumentValue::Boolean),
    ];
    let pattern = prop::sample::select(vec!["*", "**", "te*", "**d"])
        .prop_map(|p| ArgumentPattern::parse(p).unwrap());
    (
        any::<bool>(),
        prop::sample::select(vec![vec!["env"], vec!["input", "env"], vec!["n"], vec![]]),
        prop_oneof![
            prop::collection::btree_set(value, 0..3).prop_map(ArgumentCheck::OneOf),
            prop::collection::btree_set(pattern, 0..3).prop_map(ArgumentCheck::Matches),
        ],
        any::<bool>(),
        "[a-c]",
    )
        .prop_map(|(http, path, check, optional, name)| ArgumentRule {
            name,
            matcher: matcher(http),
            argument: path.into_iter().map(str::to_owned).collect(),
            check,
            optional,
        })
}

fn arb_payload() -> impl Strategy<Value = Vec<u8>> {
    let value = prop::sample::select(vec![
        "\"test\"",
        "\"prod\"",
        "5",
        "1.0",
        "true",
        "null",
        "[]",
        r#"{"env":"test"}"#,
    ]);
    let name = prop::sample::select(vec!["env", "ENV", "input", "n"]);
    prop_oneof![
        4 => prop::collection::vec((name, value), 0..4).prop_map(|fields| {
            let fields: Vec<_> = fields.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
            format!("{{{}}}", fields.join(",")).into_bytes()
        }),
        1 => prop::collection::vec(any::<u8>(), 0..32),
    ]
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    /// A call that passes its rules gets the outcome it had without them; one
    /// that does not gets at least `Deny`, and never less than without them.
    #[test]
    fn law_argument_rules_never_widen(
        verdict in prop::sample::select(VERDICTS.to_vec()),
        rules in prop::collection::vec(arb_rule(), 0..4),
        extra in arb_rule(),
        http in any::<bool>(),
        payload in arb_payload(),
        query in prop::option::of("(env|n|ENV|input)=(test|prod|5|true|%74est|a\\+b)(&(env|n)=(test|5))?"),
        approved in any::<bool>(),
    ) {
        let headers = AllowedHeaders::empty();
        let frame = if http {
            RequestFrame::http(target(true), query.as_deref(), &headers, &payload)
        } else {
            RequestFrame::new(target(false), &payload)
        };
        let bare = outcome(&policy(verdict, []), &frame, approved);
        let ruled = policy(verdict, rules.clone());
        let got = outcome(&ruled, &frame, approved);
        let pass = rules.iter().all(|r| r.permits(&frame));
        prop_assert_eq!(got, narrow_by_arguments(bare, pass));
        prop_assert!(got >= bare);

        // One more rule, in the same layer or another, only narrows.
        let more = policy(verdict, rules.into_iter().chain([extra.clone()]));
        let apart = ruled.intersect(&policy(verdict, [extra]));
        prop_assert!(outcome(&more, &frame, approved) >= got);
        prop_assert_eq!(outcome(&apart, &frame, approved), outcome(&more, &frame, approved));
    }

    /// No payload or pattern makes a rule panic.
    #[test]
    fn law_reading_arguments_is_total(
        payload in prop::collection::vec(any::<u8>(), 0..128),
        query in "\\PC{0,40}",
        rule in arb_rule(),
        value in any::<String>(),
        pattern in "[a*/.]{1,8}",
    ) {
        let headers = AllowedHeaders::empty();
        let _ = rule.permits(&RequestFrame::new(target(false), &payload));
        let _ = rule.permits(&RequestFrame::http(target(true), Some(&query), &headers, b""));
        if let Ok(p) = ArgumentPattern::parse(&pattern) {
            let _ = p.matches(&value);
        }
    }
}

#[test]
fn narrowing_keeps_the_stricter_verdict() {
    for v in VERDICTS {
        assert_eq!(narrow_by_arguments(v, true), v);
        assert_eq!(narrow_by_arguments(v, false), v.max(Verdict::Deny));
    }
}
