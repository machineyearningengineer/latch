//! Concrete authorization boundaries which random inputs rarely reach exactly.
#![allow(clippy::unwrap_used)]
use ed25519_dalek::SigningKey;
use latch_kernel::*;

fn route(s: &str) -> RouteKey {
    RouteKey::parse(s).unwrap()
}
fn http(r: &str, method: HttpMethod, path: &str) -> RequestTarget {
    RequestTarget::Http {
        route: route(r),
        method,
        path: CanonicalPath::parse(path).unwrap(),
    }
}
fn tool(r: &str, t: &str, read: Option<bool>, destructive: Option<bool>) -> RequestTarget {
    RequestTarget::McpTool {
        route: route(r),
        tool: ToolName::parse(t).unwrap(),
        annotations: ToolAnnotations {
            read_only_hint: read,
            destructive_hint: destructive,
        },
    }
}

#[test]
fn canonical_boundaries_and_wire_text() {
    for (s, read) in [
        ("GET", true),
        ("OPTIONS", true),
        ("HEAD", true),
        ("POST", false),
        ("PATCH", false),
        ("DELETE", false),
        ("PUT", false),
    ] {
        let m = HttpMethod::parse(s).unwrap();
        assert_eq!(m.as_str(), s);
        assert_eq!(http("api", m, "/").is_read_only(), read);
    }
    let path = format!("/{}", "x".repeat(4095));
    assert_eq!(CanonicalPath::parse(&path).unwrap().to_string(), path);
    assert!(CanonicalPath::parse(&(path + "x")).is_err());
    assert!(CanonicalPath::parse(&"/x".repeat(64)).is_ok());
    assert!(CanonicalPath::parse(&"/x".repeat(65)).is_err());
    assert_eq!(
        CanonicalPath::parse("/a%4b%4C%39/").unwrap().to_string(),
        "/a%4B%4C%39"
    );
    for path in [
        "/%7f", "/%FF", "/%20", "/%g1", "/%0", "/%25", "/%2f", "/%2E", "/%5C",
    ] {
        assert!(CanonicalPath::parse(path).is_err(), "{path}");
    }
    assert_eq!(route("a_b").to_string(), "a_b");
    assert!(RouteKey::parse("a-").is_ok());
    let trailing = ToolId::new(route("a_"), ToolName::parse("b").unwrap());
    assert_eq!(trailing.wire_name(), "a___b");
    assert_eq!(ToolId::parse_wire("a___b"), Ok(trailing));
    assert_eq!(
        ToolId::parse_wire("a____b"),
        Err(CanonicalError::InvalidCharacter)
    );
    assert_eq!(
        ToolId::parse_wire("a___b__c").unwrap().tool().as_str(),
        "b__c"
    );
    assert_eq!(ToolId::parse_wire("a___"), Err(CanonicalError::Empty));
    assert!(RouteKey::parse(&"a".repeat(64)).is_ok());
    assert!(RouteKey::parse(&"a".repeat(65)).is_err());
    assert!(ToolName::parse(&"a".repeat(128)).is_ok());
    assert!(ToolName::parse(&"a".repeat(129)).is_err());
    assert_eq!(ToolName::parse("list").unwrap().to_string(), "list");
    assert_eq!(
        ToolId::parse_wire("a_b__list").unwrap().to_string(),
        "a_b__list"
    );
}

#[test]
fn currency_and_budget_boundaries() {
    assert_eq!(CurrencyCode::parse(" eur ").unwrap().to_string(), "EUR");
    for currency in ["US", "US1", "USDTOOLONG"] {
        assert!(CurrencyCode::parse(currency).is_err());
    }
    assert_eq!(parse_money_micros("$1.23 USD").unwrap().micros, 1_230_000);
    assert!(parse_money_micros("$1.23 EUR").is_err());
    assert_eq!(format_money_micros(1_230_000, "USD"), "1.23 USD");
    for (a, b) in [(5, 8), (8, 5), (5, 5)] {
        assert_eq!(min_budget_opt(Some(a), Some(b)), Some(5));
    }
}

fn rule(r: &str) -> RuleMatcher {
    RuleMatcher::Http {
        route: RouteMatcher::Exact(route(r)),
        methods: MethodMatcher::OneOf([HttpMethod::Get].into()),
        path_prefix: CanonicalPath::parse("/v1").unwrap(),
    }
}
#[test]
fn matches_every_constraint_independently() {
    let m = rule("api");
    assert!(m.matches(&http("api", HttpMethod::Get, "/v1/a")));
    for other in [
        http("api", HttpMethod::Get, "/v11"),
        http("api", HttpMethod::Post, "/v1"),
        http("else", HttpMethod::Get, "/v1"),
        tool("api", "get", None, None),
    ] {
        assert!(!m.matches(&other));
    }
    let name = ToolName::parse("list").unwrap();
    assert!(ToolMatcher::Prefix("li".into()).matches(&name));
    assert!(!ToolMatcher::Prefix("".into()).matches(&name));
    assert!(!ToolMatcher::Prefix("get".into()).matches(&name));
    let matcher =
        |require_read_only, reject_destructive, require_destructive| RuleMatcher::McpTool {
            route: RouteMatcher::Exact(route("api")),
            tool: ToolMatcher::Exact(name.clone()),
            require_read_only,
            reject_destructive,
            require_destructive,
        };
    let read = matcher(true, true, false);
    assert!(!read.matches(&tool("api", "get", Some(true), None)));
    assert!(!read.matches(&tool("else", "list", Some(true), None)));
    for r in [None, Some(false), Some(true)] {
        for d in [None, Some(false), Some(true)] {
            let t = tool("api", "list", r, d);
            let safe = matches!((r, d), (Some(true), None | Some(false)));
            assert_eq!(t.is_read_only(), safe);
            assert_eq!(read.matches(&t), safe);
            assert_eq!(matcher(false, false, true).matches(&t), d == Some(true));
            assert!(matcher(false, false, false).matches(&t));
        }
    }
}

fn layer(r: &str, verdict: Verdict) -> PolicyLayer {
    PolicyLayer {
        rules: vec![PolicyRule {
            matcher: rule(r),
            verdict,
        }],
        allow_unpriced: true,
        max_budget_micros: Some(10),
        ..Default::default()
    }
}
#[test]
fn policy_identity_tightening_and_reason_precedence() {
    let allow = Policy::from_layer(layer("api", Verdict::Allow));
    let mut strict = layer("api", Verdict::Allow);
    strict.allow_unpriced = false;
    strict.max_budget_micros = Some(7);
    let both = allow.intersect(&Policy::from_layer(strict));
    assert_eq!(both.max_budget_micros(), Some(7));
    assert!(allow.allow_unpriced());
    assert!(!both.allow_unpriced());
    assert!(!Policy::deny_all().allow_unpriced());
    assert_ne!(
        allow.content_hash(),
        Policy::from_layer(layer("xyz", Verdict::Allow)).content_hash()
    );
    assert_eq!(Verdict::Allow.intersect(Verdict::Gate), Verdict::Gate);
    assert_eq!(Verdict::Hide.intersect(Verdict::Deny), Verdict::Hide);
    let t = http("api", HttpMethod::Get, "/v1");
    let deny = Policy::from_layer(layer("api", Verdict::Deny));
    for r in ["aaa", "zzz"] {
        let mut unmet = layer(r, Verdict::Allow);
        unmet.needs.insert("approval".into());
        let combined = deny.intersect(&Policy::from_layer(unmet));
        assert_eq!(
            combined.evaluate(&t, &EvalContext::default()).reason,
            DecisionReason::UnsatisfiedNeed
        );
    }
}
fn scope(r: &str) -> RouteScope {
    RouteScope::Only([route(r)].into())
}
fn holder() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}
fn chain() -> LeaseChain {
    LeaseChain::from_root(RootGrant::mint(
        &SigningKey::from_bytes(&[7; 32]),
        RootGrantSpec {
            root_lease_id: LeaseId([1; 16]),
            jti: LeaseId([1; 16]),
            holder_pk: PublicKeyBytes(holder().verifying_key().to_bytes()),
            expires_at_ms: 1000,
            budget_micros: Some(20),
            routes: scope("api"),
            read_only_only: false,
            needs: Default::default(),
        },
    ))
}
fn child(id: u8) -> CaveatSpec {
    CaveatSpec {
        jti: LeaseId([id; 16]),
        next_holder_pk: PublicKeyBytes(holder().verifying_key().to_bytes()),
        expires_at_ms: 1000,
        budget_micros: Some(15),
        routes: scope("api"),
        read_only_only: true,
        extra_needs: Default::default(),
    }
}
fn verified(c: &LeaseChain) -> Result<VerifiedLease, LeaseError> {
    c.verify(&c.root.issuer_pk, &c.root.holder_pk, 99, |_, _| false)
}

#[test]
fn delegated_authority_and_signed_fields() {
    assert!(!scope("api").contains(&route("else")));
    assert!(!scope("api").is_subset_of(&scope("else")));
    assert!(!RouteScope::All.is_subset_of(&scope("api")));
    let mut c = chain().attenuate(&holder(), child(2)).unwrap();
    assert!(c.effective_bounds().unwrap().3);
    let v = verified(&c).unwrap();
    assert!(v.read_only_only());
    assert_eq!(v.budget_micros(), Some(15));
    assert_eq!(v.expires_at_ms(), 1000);
    for id in [1, 2] {
        assert_eq!(
            c.attenuate(&holder(), child(id)),
            Err(LeaseError::DuplicateJti)
        );
    }
    for id in 3..=17 {
        c = c.attenuate(&holder(), child(id)).unwrap();
    }
    assert_eq!(verified(&c).unwrap().depth(), MAX_CHAIN_DEPTH);
    assert_eq!(decode_lease_chain(&encode_lease_chain(&c)).unwrap(), c);
    let extra = c.caveats.last().unwrap().clone();
    c.caveats.push(extra);
    assert!(matches!(verified(&c), Err(LeaseError::ChainTooDeep { .. })));
    assert!(matches!(
        decode_lease_chain(&encode_lease_chain(&c)),
        Err(WireCodecError::BoundExceeded(_))
    ));
    for field in ["budget", "route", "need", "expiry"] {
        let mut changed = chain();
        match field {
            "budget" => changed.root.budget_micros = Some(16),
            "route" => changed.root.routes = scope("new"),
            "need" => {
                changed.root.needs.insert("extra".into());
            }
            _ => changed.root.expires_at_ms = 998,
        }
        assert_eq!(verified(&changed), Err(LeaseError::InvalidSignature));
    }
    let mut changed = chain().attenuate(&holder(), child(2)).unwrap();
    changed.caveats.last_mut().unwrap().expires_at_ms = 998;
    assert_eq!(verified(&changed), Err(LeaseError::InvalidSignature));
}
#[test]
fn codec_accepts_exact_limits_and_rejects_one_more() {
    for (routes, needs, len, valid) in [
        (256, 64, 256, true),
        (257, 64, 256, false),
        (256, 65, 256, false),
        (256, 64, 257, false),
    ] {
        let mut c = chain();
        c.root.routes = RouteScope::Only((0..routes).map(|i| route(&format!("r{i}"))).collect());
        c.root.needs = (0..needs).map(|i| format!("{i:0len$}")).collect();
        let decoded = decode_lease_chain(&encode_lease_chain(&c));
        if valid {
            assert_eq!(decoded.unwrap(), c);
        } else {
            assert!(matches!(decoded, Err(WireCodecError::BoundExceeded(_))));
        }
    }
}
#[test]
fn approved_hop_binds_lease_payload_and_annotations() {
    let v = verified(&chain().attenuate(&holder(), child(2)).unwrap()).unwrap();
    let ctx = EvalContext::default();
    let gate = Policy::from_layer(layer("api", Verdict::Gate));
    let f = RequestFrame::new(http("api", HttpMethod::Get, "/v1"), b"first");
    let digest = f.canonical_digest();
    let changed = RequestFrame::new(f.target.clone(), b"other").canonical_digest();
    assert_ne!(digest, changed);
    let proof = ApprovalProof {
        gate_id: LeaseId([42; 16]),
        lease_id: v.jti(),
        request_digest: digest,
    };
    let ok = authorize_hop(&v, &gate, None, &f, &ctx, Some(&proof)).unwrap();
    assert_eq!(ok.approved_gate_id(), Some(proof.gate_id));
    // Audit rows name the lease that made the call, not the one it came from.
    assert_ne!(v.jti(), v.root_lease_id());
    assert_eq!(ok.lease_id(), v.jti());
    assert_eq!(ok.request_digest(), digest);
    assert_eq!(ok.effective_budget_micros(), Some(10));
    assert!(ok.allow_unpriced());
    let mut priced = layer("api", Verdict::Allow);
    priced.allow_unpriced = false;
    let allowed = authorize_hop(&v, &Policy::from_layer(priced), None, &f, &ctx, None).unwrap();
    assert!(!allowed.allow_unpriced());
    assert_eq!(allowed.lease_id(), v.jti());
    for bad in [
        ApprovalProof {
            lease_id: LeaseId([3; 16]),
            ..proof
        },
        ApprovalProof {
            request_digest: changed,
            ..proof
        },
    ] {
        assert_eq!(
            authorize_hop(&v, &gate, None, &f, &ctx, Some(&bad)).unwrap_err(),
            AuthorizeError::InvalidApprovalProof
        );
    }
    let write = RequestFrame::new(http("api", HttpMethod::Post, "/v1"), b"");
    assert_eq!(
        authorize_hop(&v, &gate, None, &write, &ctx, None).unwrap_err(),
        AuthorizeError::ReadOnlyViolation
    );
    let other = RequestFrame::new(http("other", HttpMethod::Get, "/v1"), b"");
    assert_eq!(
        authorize_hop(&v, &gate, None, &other, &ctx, None).unwrap_err(),
        AuthorizeError::RouteNotInLease
    );
    let digests = [None, Some(false), Some(true)]
        .map(|r| RequestFrame::new(tool("api", "get", r, None), b"").canonical_digest());
    assert_eq!(std::collections::BTreeSet::from(digests).len(), 3);
}

#[test]
fn delegated_needs_require_every_claim() {
    let mut spec = child(2);
    spec.extra_needs = ["read".into(), "audit".into()].into();
    let lease = verified(&chain().attenuate(&holder(), spec).unwrap()).unwrap();
    let frame = RequestFrame::new(http("api", HttpMethod::Get, "/v1"), b"");
    let policy = Policy::from_layer(layer("api", Verdict::Allow));
    let mut ctx = EvalContext::default();
    ctx.satisfied_needs.insert("audit".into());
    assert!(matches!(
        authorize_hop(&lease, &policy, None, &frame, &ctx, None),
        Err(AuthorizeError::UnsatisfiedNeed)
    ));
    ctx.satisfied_needs.insert("read".into());
    assert!(authorize_hop(&lease, &policy, None, &frame, &ctx, None).is_ok());
}

/// #62: an HTTP approval binds the query and the forwarded headers, so it
/// never covers a request that differs only in those.
#[test]
fn http_digest_binds_query_and_forwarded_headers() {
    let target = http("s3", HttpMethod::Get, "/reports/q1.csv");
    let none = latch_kernel::AllowedHeaders::empty();
    let range = latch_kernel::AllowedHeaders::from_caller([("Range", &b"bytes=0-9"[..])]).unwrap();
    let other = latch_kernel::AllowedHeaders::from_caller([("range", &b"bytes=0-99"[..])]).unwrap();
    let digest = |q: Option<&str>, h: &latch_kernel::AllowedHeaders| {
        RequestFrame::http(target.clone(), q, h, b"").canonical_digest()
    };
    let all = [
        digest(None, &none),
        digest(Some(""), &none),
        digest(Some("versionId=1"), &none),
        digest(Some("versionId=2"), &none),
        digest(Some("versionId=1"), &range),
        digest(Some("versionId=1"), &other),
    ];
    assert_eq!(std::collections::BTreeSet::from(all).len(), all.len());
    // `new` is the same request with no query and no forwarded header.
    assert_eq!(
        RequestFrame::new(target.clone(), b"").canonical_digest(),
        all[0]
    );
    // A stripped header (a credential) is never forwarded, so never bound.
    let cred = latch_kernel::AllowedHeaders::from_caller([("authorization", &b"x"[..])]).unwrap();
    assert_eq!(digest(None, &cred), all[0]);
}

/// Gate digests are stored. Pin them: HTTP moved to `v2` for #62 (a `v1`
/// approval never matches after an upgrade, so it fails closed); MCP stays
/// `v1`, so MCP approvals pending across the upgrade still match.
#[test]
fn every_digest_binds_the_user_acted_for() {
    for target in [
        http("s3", HttpMethod::Get, "/a"),
        tool("api", "get", None, None),
    ] {
        let digest = |user| {
            RequestFrame::new(target.clone(), b"alice")
                .acting_for(user)
                .canonical_digest()
        };
        assert_ne!(digest(None), digest(Some("alice")));
        assert_ne!(digest(None), digest(Some("")));
        assert_ne!(digest(Some("alice")), digest(Some("bob")));
    }
}

#[test]
fn request_digests_are_frozen() {
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let headers =
        latch_kernel::AllowedHeaders::from_caller([("accept", &b"text/csv"[..])]).unwrap();
    let http_frame = RequestFrame::http(
        http("s3", HttpMethod::Get, "/reports/q1.csv"),
        Some("versionId=1"),
        &headers,
        b"{}",
    );
    let mcp_frame = RequestFrame::new(tool("api", "get", Some(true), None), b"{}");
    assert_eq!(
        hex(http_frame.canonical_digest()),
        "200c024117cedd9f1665d23647d7d3ab6240c0acb8b8789db3566252ff2124bb"
    );
    let for_alice = http_frame.clone().acting_for(Some("alice"));
    assert_eq!(
        hex(for_alice.canonical_digest()),
        "247d1c32309ff6e152c2f91fbac68490c6d6afc98384cea7e7d779b00ed7a567"
    );
    assert_eq!(
        hex(mcp_frame.canonical_digest()),
        "6149d25752cd75dcc7a8d8c4482eb8eca295633284e04193cf05f4c364fdec21"
    );
}

/// An upstream reads `/b/%61dmin` as `/b/admin`, so a gate on one must cover
/// the other.
#[test]
fn a_gate_covers_every_spelling_of_its_path() {
    let policy = Policy::from_layer(PolicyLayer {
        rules: [("/", Verdict::Allow), ("/b/admin", Verdict::Gate)]
            .map(|(prefix, verdict)| PolicyRule {
                matcher: RuleMatcher::Http {
                    route: RouteMatcher::Any,
                    methods: MethodMatcher::Any,
                    path_prefix: CanonicalPath::parse(prefix).unwrap(),
                },
                verdict,
            })
            .to_vec(),
        ..Default::default()
    });
    let verdict = |path| {
        policy
            .evaluate(
                &http("api", HttpMethod::Delete, path),
                &EvalContext::default(),
            )
            .verdict
    };
    for gated in [
        "/b/admin",
        "/b/%61dmin",
        "/%62/admin/x",
        "/b/admi%6E/x",
        "/b/admi%6e",
    ] {
        assert_eq!(verdict(gated), Verdict::Gate, "{gated}");
    }
    for other in ["/b", "/b/admins", "/b/%61dmins"] {
        assert_eq!(verdict(other), Verdict::Allow, "{other}");
    }
    // The rule may be the escaped side.
    let path = |raw| CanonicalPath::parse(raw).unwrap();
    for (prefix, matches) in [("/b/%61dmin", true), ("/b/%61dm", false)] {
        assert_eq!(path("/b/admin").matches_prefix(&path(prefix)), matches);
        assert_eq!(path("/b/admin/x").matches_prefix(&path(prefix)), matches);
        assert_eq!(path("/b/%61dmin").matches_prefix(&path(prefix)), matches);
    }
}
