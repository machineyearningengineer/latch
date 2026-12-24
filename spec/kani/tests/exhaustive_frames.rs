//! Law 7 for whole frames, with the real BLAKE3: an approval of one frame
//! never authorises another. Tests, not proofs. The Kani harnesses in
//! `src/law7_frames.rs` prove that frames which differ feed BLAKE3 different
//! bytes, for any byte in shorter frames; these also run several headers, and
//! `authorize_hop` itself.

use std::collections::{BTreeSet, HashMap};

use ed25519_dalek::SigningKey;
use latch_kernel::{
    AllowedHeaders, ApprovalProof, AuthorizeError, CanonicalPath, EvalContext, HttpMethod,
    LeaseChain, LeaseId, MethodMatcher, Policy, PolicyLayer, PolicyRule, PublicKeyBytes,
    RequestFrame, RequestTarget, RootGrant, RootGrantSpec, RouteKey, RouteMatcher, RouteScope,
    RuleMatcher, ToolAnnotations, ToolMatcher, ToolName, Verdict, VerifiedLease, authorize_hop,
};

/// Reads as the length prefix of a one-byte field, and as that field with its
/// prefix: what a digest without lengths would confuse with a field.
const ONE: &str = "\u{1}\0\0\0\0\0\0\0";
const ONE_A: &str = "\u{1}\0\0\0\0\0\0\0a";

const TEXTS: [&str; 7] = ["", "a", "b", "aa", "ab", ONE, ONE_A];

/// No query, then each text as one. The same for the user.
fn maybe() -> impl Iterator<Item = Option<&'static str>> {
    std::iter::once(None).chain(TEXTS.map(Some))
}

/// Every list of up to two headers with these names and values, in every
/// order, and with duplicates.
fn header_lists() -> Vec<AllowedHeaders> {
    let one: Vec<(&str, &[u8])> = ["a", "b", "ab"]
        .into_iter()
        .flat_map(|name| [&b""[..], b"a", b"b", b"ba"].map(|value| (name, value)))
        .collect();
    let mut lists = vec![vec![]];
    lists.extend(one.iter().map(|h| vec![*h]));
    lists.extend(one.iter().flat_map(|h| one.iter().map(|i| vec![*h, *i])));
    lists
        .into_iter()
        .map(|list| AllowedHeaders::from_caller(list).unwrap())
        .collect()
}

fn http(route: &str, method: HttpMethod, path: &str) -> RequestTarget {
    RequestTarget::Http {
        route: RouteKey::parse(route).unwrap(),
        method,
        path: CanonicalPath::parse(path).unwrap(),
    }
}

fn http_targets() -> Vec<RequestTarget> {
    let mut targets = Vec::new();
    for route in ["a", "b", "aa"] {
        for method in [HttpMethod::Get, HttpMethod::Head, HttpMethod::Post] {
            for path in ["/", "/a", "/a/a"] {
                targets.push(http(route, method, path));
            }
        }
    }
    targets
}

fn tool_targets() -> Vec<RequestTarget> {
    let hints = [None, Some(false), Some(true)];
    let mut targets = Vec::new();
    for route in ["a", "b", "aa"] {
        for tool in ["a", "b", "aa"] {
            for read_only_hint in hints {
                for destructive_hint in hints {
                    targets.push(RequestTarget::McpTool {
                        route: RouteKey::parse(route).unwrap(),
                        tool: ToolName::parse(tool).unwrap(),
                        annotations: ToolAnnotations {
                            read_only_hint,
                            destructive_hint,
                        },
                    });
                }
            }
        }
    }
    targets
}

/// Digests every frame and fails if two share one.
fn all_differ<'a>(frames: impl Iterator<Item = RequestFrame<'a>>) -> usize {
    let mut seen: HashMap<[u8; 32], RequestFrame<'a>> = HashMap::new();
    for frame in frames {
        let digest = frame.canonical_digest();
        if let Some(other) = seen.insert(digest, frame.clone()) {
            panic!("one digest for two frames: {frame:?} and {other:?}");
        }
    }
    seen.len()
}

#[test]
fn law7_no_two_frames_share_a_digest() {
    let lists = header_lists();
    let targets = http_targets();
    let few = [&lists[0], &lists[1], &lists[2]];
    let one_target = lists.iter().flat_map(|headers| {
        maybe().flat_map(move |query| {
            TEXTS.into_iter().flat_map(move |payload| {
                maybe().map(move |user| {
                    RequestFrame::http(
                        http("a", HttpMethod::Get, "/"),
                        query,
                        headers,
                        payload.as_bytes(),
                    )
                    .acting_for(user)
                })
            })
        })
    });
    // The first target is `one_target`'s.
    let every_target = targets.iter().skip(1).flat_map(|target| {
        few.into_iter().flat_map(move |headers| {
            maybe().flat_map(move |query| {
                TEXTS.into_iter().flat_map(move |payload| {
                    maybe().map(move |user| {
                        RequestFrame::http(target.clone(), query, headers, payload.as_bytes())
                            .acting_for(user)
                    })
                })
            })
        })
    });
    let tools = tool_targets();
    let calls = tools.iter().flat_map(|target| {
        TEXTS.into_iter().flat_map(move |payload| {
            maybe().map(move |user| {
                RequestFrame::new(target.clone(), payload.as_bytes()).acting_for(user)
            })
        })
    });
    let frames = all_differ(one_target.chain(every_target).chain(calls));
    assert_eq!(
        frames,
        157 * 8 * 7 * 8 + 26 * 3 * 8 * 7 * 8 + 81 * 7 * 8,
        "every frame was digested"
    );
}

fn lease() -> VerifiedLease {
    let key = |seed| SigningKey::from_bytes(&[seed; 32]);
    let pk = |key: &SigningKey| PublicKeyBytes(key.verifying_key().to_bytes());
    let (issuer, holder) = (key(1), key(2));
    LeaseChain::from_root(RootGrant::mint(
        &issuer,
        RootGrantSpec {
            root_lease_id: LeaseId([1; 16]),
            jti: LeaseId([2; 16]),
            holder_pk: pk(&holder),
            expires_at_ms: 2,
            budget_micros: None,
            routes: RouteScope::All,
            read_only_only: false,
            needs: BTreeSet::new(),
        },
    ))
    .verify(&pk(&issuer), &pk(&holder), 1, |_, _| false)
    .unwrap()
}

/// Gates everything.
fn gated() -> Policy {
    let matchers = [
        RuleMatcher::Http {
            route: RouteMatcher::Any,
            methods: MethodMatcher::Any,
            path_prefix: CanonicalPath::parse("/").unwrap(),
        },
        RuleMatcher::McpTool {
            route: RouteMatcher::Any,
            tool: ToolMatcher::Any,
            require_read_only: false,
            reject_destructive: false,
            require_destructive: false,
        },
    ];
    Policy::from_layer(PolicyLayer {
        rules: matchers
            .map(|matcher| PolicyRule {
                matcher,
                verdict: Verdict::Gate,
            })
            .into(),
        ..PolicyLayer::default()
    })
}

/// Every pair of frames that differ in one or more of the target, query, one
/// header, payload and user: the approval of one authorises only itself.
#[test]
fn law7_an_approval_authorises_only_its_own_frame() {
    let (lease, policy, ctx) = (lease(), gated(), EvalContext::default());
    let lists = [
        &[][..],
        &[("a", &b"a"[..])],
        &[("a", b"b")],
        &[("b", b"a")],
        &[("a", b"a"), ("b", b"a")],
        &[("b", b"a"), ("a", b"a")],
    ]
    .map(|list| AllowedHeaders::from_caller(list.iter().copied()).unwrap());
    let few = [None, Some(""), Some("a"), Some("b")];
    let mut frames = Vec::new();
    for payload in [&b""[..], b"a"] {
        for user in few {
            for target in [
                http("a", HttpMethod::Get, "/"),
                http("a", HttpMethod::Post, "/a"),
            ] {
                for query in few {
                    for headers in &lists {
                        frames.push(
                            RequestFrame::http(target.clone(), query, headers, payload)
                                .acting_for(user),
                        );
                    }
                }
            }
            for target in &tool_targets()[..2] {
                frames.push(RequestFrame::new(target.clone(), payload).acting_for(user));
            }
        }
    }
    let run = |frame, proof| authorize_hop(&lease, &policy, None, frame, &ctx, proof).map(|_| ());
    let approvals: Vec<ApprovalProof> = frames
        .iter()
        .map(|frame| match run(frame, None) {
            Err(AuthorizeError::GateRequired { request_digest }) => ApprovalProof {
                gate_id: LeaseId([3; 16]),
                lease_id: lease.jti(),
                request_digest,
            },
            other => panic!("not gated: {other:?}"),
        })
        .collect();
    for (i, frame) in frames.iter().enumerate() {
        for (j, approval) in approvals.iter().enumerate() {
            let expected = if i == j {
                Ok(())
            } else {
                Err(AuthorizeError::InvalidApprovalProof)
            };
            assert_eq!(run(frame, Some(approval)), expected, "{frame:?} by {j}");
        }
    }
}
