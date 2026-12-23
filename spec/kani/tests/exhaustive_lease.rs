//! Law 6 whole, with real Ed25519 and BLAKE3, over every pair of scopes on
//! `{a, b}` and the edge values of the other terms. A test, not a proof: the
//! Kani harnesses prove the law in parts under ideal signatures, for any
//! expiry and budget.

use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;
use latch_kernel::{
    CaveatSpec, LeaseChain, LeaseError, LeaseId, PublicKeyBytes, RootGrant, RootGrantSpec,
    RouteKey, RouteScope, decode_lease_chain, encode_lease_chain,
};

const NOW: u64 = 1_000;
const EXPIRIES: [u64; 3] = [NOW + 1, NOW + 2, u64::MAX];
const BUDGETS: [Option<u64>; 5] = [None, Some(0), Some(1), Some(u64::MAX - 1), Some(u64::MAX)];

/// Every scope on `{a, b}`: all routes, or bit 0 for `a` and bit 1 for `b`.
const SCOPES: [Option<u8>; 5] = [None, Some(0), Some(1), Some(2), Some(3)];

fn scope(bits: Option<u8>) -> RouteScope {
    bits.map_or(RouteScope::All, |bits| {
        RouteScope::Only(
            [(1, "a"), (2, "b")]
                .into_iter()
                .filter(|(bit, _)| bits & bit != 0)
                .map(|(_, route)| RouteKey::parse(route).unwrap())
                .collect(),
        )
    })
}

fn scope_narrows(root: Option<u8>, child: Option<u8>) -> bool {
    match (root, child) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(root), Some(child)) => child & !root == 0,
    }
}

fn budget_narrows(root: Option<u64>, child: Option<u64>) -> bool {
    root.is_none_or(|root| child.is_some_and(|child| child <= root))
}

struct Keys {
    issuer: SigningKey,
    parent: SigningKey,
    child: PublicKeyBytes,
}

fn pk(key: &SigningKey) -> PublicKeyBytes {
    PublicKeyBytes(key.verifying_key().to_bytes())
}

fn keys() -> Keys {
    Keys {
        issuer: SigningKey::from_bytes(&[10; 32]),
        parent: SigningKey::from_bytes(&[11; 32]),
        child: pk(&SigningKey::from_bytes(&[12; 32])),
    }
}

type Terms = (Option<u8>, u64, Option<u64>, bool);

fn mint(keys: &Keys, (routes, expires_at_ms, budget_micros, read_only_only): Terms) -> LeaseChain {
    LeaseChain::from_root(RootGrant::mint(
        &keys.issuer,
        RootGrantSpec {
            root_lease_id: LeaseId([10; 16]),
            jti: LeaseId([11; 16]),
            holder_pk: pk(&keys.parent),
            expires_at_ms,
            budget_micros,
            routes: scope(routes),
            read_only_only,
            needs: BTreeSet::new(),
        },
    ))
}

fn attenuate(
    keys: &Keys,
    root: &LeaseChain,
    (routes, expires_at_ms, budget_micros, read_only_only): Terms,
) -> Result<LeaseChain, LeaseError> {
    root.attenuate(
        &keys.parent,
        CaveatSpec {
            jti: LeaseId([12; 16]),
            next_holder_pk: keys.child,
            expires_at_ms,
            budget_micros,
            routes: scope(routes),
            read_only_only,
            extra_needs: BTreeSet::new(),
        },
    )
}

fn every_terms() -> Vec<Terms> {
    let mut out = Vec::new();
    for routes in SCOPES {
        for expiry in EXPIRIES {
            for budget in BUDGETS {
                for read_only in [false, true] {
                    out.push((routes, expiry, budget, read_only));
                }
            }
        }
    }
    out
}

fn check(keys: &Keys, root_terms: Terms, root: &LeaseChain, child_terms: Terms) -> bool {
    let narrows = scope_narrows(root_terms.0, child_terms.0)
        && child_terms.1 <= root_terms.1
        && budget_narrows(root_terms.2, child_terms.2)
        && (!root_terms.3 || child_terms.3);
    let outcome = attenuate(keys, root, child_terms);
    if !narrows {
        assert_eq!(
            outcome,
            Err(LeaseError::WideningAttempt),
            "{root_terms:?} {child_terms:?}"
        );
        return false;
    }
    let chain = outcome.unwrap();
    let issuer = pk(&keys.issuer);
    let verify = |chain: &LeaseChain| chain.verify(&issuer, &keys.child, NOW, |_, _| false);

    let lease = verify(&chain).unwrap();
    assert_eq!(lease.expires_at_ms(), child_terms.1);
    assert_eq!(lease.budget_micros(), child_terms.2);
    assert_eq!(lease.read_only_only(), child_terms.3);
    assert_eq!(*lease.routes(), scope(child_terms.0));
    assert_eq!(
        decode_lease_chain(&encode_lease_chain(&chain)).as_ref(),
        Ok(&chain)
    );
    assert_eq!(verify(root).unwrap_err(), LeaseError::PresenterMismatch);
    assert_eq!(
        chain
            .verify(&issuer, &keys.child, NOW, |root, _| root
                == LeaseId([10; 16]))
            .unwrap_err(),
        LeaseError::Revoked
    );
    true
}

#[test]
#[ignore = "exhaustive: seconds in release"]
fn law6_every_scope_pair_with_real_signatures() {
    let keys = keys();
    let terms = every_terms();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let accepted: usize = std::thread::scope(|scope| {
        let parts: Vec<_> = terms
            .chunks(terms.len().div_ceil(threads))
            .map(|part| {
                let (keys, terms) = (&keys, &terms);
                scope.spawn(move || {
                    let mut accepted = 0;
                    for &root_terms in part {
                        let root = mint(keys, root_terms);
                        for &child_terms in terms {
                            accepted += usize::from(check(keys, root_terms, &root, child_terms));
                        }
                    }
                    accepted
                })
            })
            .collect();
        parts.into_iter().map(|part| part.join().unwrap()).sum()
    });
    // Scope pairs that narrow: 5 under all routes, 9 on `{a, b}`; expiry
    // pairs 6; budget pairs 5 under no budget, 10 under one; read-only 3.
    assert_eq!(accepted, 14 * 6 * 15 * 3);
}

#[test]
fn law6_every_flipped_signature_bit_is_refused() {
    let keys = keys();
    let terms = (Some(3), NOW + 2, Some(5), false);
    let chain = attenuate(&keys, &mint(&keys, terms), terms).unwrap();
    for bit in 0..512 {
        let mut tampered = chain.clone();
        tampered.caveats[0].signature.0[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            tampered
                .verify(&pk(&keys.issuer), &keys.child, NOW, |_, _| false)
                .unwrap_err(),
            LeaseError::InvalidSignature,
            "bit {bit}"
        );
    }
}

/// The Kani proof takes `BTreeSet::is_subset` as set inclusion; this checks
/// it, through `is_subset_of`, on every pair of sets of up to four routes.
/// Two of the names are a prefix of another.
#[test]
fn law6_is_subset_of_is_set_inclusion() {
    const ROUTES: [&str; 4] = ["a", "ab", "b", "bc"];
    let scope = |bits: u8| {
        RouteScope::Only(
            (0..4)
                .filter(|i| bits & (1 << i) != 0)
                .map(|i| RouteKey::parse(ROUTES[i]).unwrap())
                .collect(),
        )
    };
    assert!(RouteScope::All.is_subset_of(&RouteScope::All));
    for child in 0..16 {
        assert!(scope(child).is_subset_of(&RouteScope::All));
        assert!(!RouteScope::All.is_subset_of(&scope(child)));
        for parent in 0..16 {
            assert_eq!(
                scope(child).is_subset_of(&scope(parent)),
                child & !parent == 0,
                "{child:04b} within {parent:04b}"
            );
        }
    }
}
