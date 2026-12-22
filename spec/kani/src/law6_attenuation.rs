//! Law 6, monotonic attenuation and non-stripping. A caveat that widens
//! expiry, budget, routes or read-only is refused with `WideningAttempt`.
//! Any other caveat yields a chain that round-trips through the wire codec,
//! verifies for the child with authority no greater than the root's, fails
//! with `PresenterMismatch` when the caveat is stripped, fails with
//! `InvalidSignature` when the caveat signature is changed, and fails with
//! `Revoked` when the root is revoked.
//!
//! Bounds: root and caveat expiries are any `u64` after the 1000 ms check
//! time; budgets are any `Option<u64>`; read-only flags are either value.
//! Route scopes are fixed per harness, so signed payload lengths vary only
//! with the budgets: the widening proof covers nine root and caveat pairs (`All` and
//! subsets of `{a, b}`, widening and narrowing, disjoint, to empty), and the
//! other proofs delegate `{a, b}` to `{a}`; the issuer, parent and child
//! keys are fixed and distinct; the tamper is any non-zero change to any one
//! signature byte. Signatures are ideal: these proofs assume Ed25519 is
//! unforgeable and do not cover the curve arithmetic.

use std::collections::BTreeSet;

use latch_kernel::{
    CaveatSpec, LeaseChain, LeaseError, LeaseId, PublicKeyBytes, RootGrant, RootGrantSpec,
    RouteKey, RouteScope, decode_lease_chain, encode_lease_chain,
};

use crate::grant::pk;
use crate::ideal::{ideal_crypto, key};

const ISSUER: [u8; 32] = [10; 32];
const PARENT: [u8; 32] = [11; 32];
const CHILD: [u8; 32] = [12; 32];
const ROOT_ID: LeaseId = LeaseId([10; 16]);

struct Delegation {
    root_exp: u64,
    root_budget: Option<u64>,
    child_routes: RouteScope,
    root_ro: bool,
    widening: bool,
    /// The caveat widens expiry, budget or read-only, apart from routes.
    widens_beyond_routes: bool,
    attenuated: Result<LeaseChain, LeaseError>,
}

/// `narrows` states, independently of `RouteScope::is_subset_of`, whether
/// `child_routes` is within `root_routes`; each harness spells it out.
fn delegate(root_routes: RouteScope, child_routes: RouteScope, narrows: bool) -> Delegation {
    let root_exp: u64 = kani::any();
    let child_exp: u64 = kani::any();
    kani::assume(root_exp > 1_000 && child_exp > 1_000);
    let root_budget: Option<u64> = kani::any();
    let child_budget: Option<u64> = kani::any();
    let root_ro: bool = kani::any();
    let child_ro: bool = kani::any();

    let root = RootGrant::mint(
        &key(ISSUER),
        RootGrantSpec {
            root_lease_id: ROOT_ID,
            jti: LeaseId([11; 16]),
            holder_pk: pk(PARENT),
            expires_at_ms: root_exp,
            budget_micros: root_budget,
            routes: root_routes.clone(),
            read_only_only: root_ro,
            needs: BTreeSet::new(),
        },
    );
    let widens_beyond_routes = child_exp > root_exp
        || match (root_budget, child_budget) {
            (Some(root), Some(child)) => child > root,
            (Some(_), None) => true,
            _ => false,
        }
        || (root_ro && !child_ro);
    let widening = widens_beyond_routes || !narrows;
    let attenuated = LeaseChain::from_root(root).attenuate(
        &key(PARENT),
        CaveatSpec {
            jti: LeaseId([12; 16]),
            next_holder_pk: pk(CHILD),
            expires_at_ms: child_exp,
            budget_micros: child_budget,
            routes: child_routes.clone(),
            read_only_only: child_ro,
            extra_needs: BTreeSet::new(),
        },
    );
    Delegation {
        root_exp,
        root_budget,
        child_routes,
        root_ro,
        widening,
        widens_beyond_routes,
        attenuated,
    }
}

/// A non-widening delegation's chain, from routes `{a, b}` to `{a}`: the
/// longest signed payloads the scopes allow, with a real narrowing.
fn narrowed() -> LeaseChain {
    let delegation = delegate(only(&["a", "b"]), only(&["a"]), true);
    kani::assume(!delegation.widening);
    kani::cover!(true, "a narrowing delegation");
    delegation.attenuated.unwrap()
}

fn verify(chain: &LeaseChain, presenter: PublicKeyBytes) -> Result<(), LeaseError> {
    chain
        .verify(&pk(ISSUER), &presenter, 1_000, |_, _| false)
        .map(|_| ())
}

/// A scope pair whose caveat routes are within the root's: a caveat that
/// widens anything else is refused, and any other verifies with authority
/// no greater than the root's.
fn widening_refused_and_authority_bounded(root_routes: RouteScope, child_routes: RouteScope) {
    let d = delegate(root_routes, child_routes, true);
    kani::cover!(d.widening, "a widening caveat");
    kani::cover!(!d.widening, "a narrowing caveat");
    if d.widening {
        assert_eq!(d.attenuated.unwrap_err(), LeaseError::WideningAttempt);
        return;
    }
    let chain = d.attenuated.unwrap();
    let lease = chain
        .verify(&pk(ISSUER), &pk(CHILD), 1_000, |_, _| false)
        .unwrap();
    assert!(lease.expires_at_ms() <= d.root_exp);
    if let Some(root_budget) = d.root_budget {
        assert!(lease.budget_micros().is_some_and(|b| b <= root_budget));
    }
    // The verified routes are the caveat's, which `narrows` puts within the
    // root's.
    assert_eq!(lease.routes(), &d.child_routes);
    assert!(!d.root_ro || lease.read_only_only());
}

/// A scope pair whose caveat routes reach beyond the root's: every caveat
/// is refused, including one that widens nothing else.
fn route_widening_refused(root_routes: RouteScope, child_routes: RouteScope) {
    let d = delegate(root_routes, child_routes, false);
    kani::cover!(!d.widens_beyond_routes, "widening by routes alone");
    assert!(d.widening);
    assert_eq!(d.attenuated.unwrap_err(), LeaseError::WideningAttempt);
}

/// `All`, or `Only` the routes named.
fn only(routes: &[&str]) -> RouteScope {
    let mut set = BTreeSet::new();
    for route in routes {
        set.insert(RouteKey::parse(route).unwrap());
    }
    RouteScope::Only(set)
}

/// One harness per pair of root and caveat route scopes, so signed payload
/// lengths vary only with the budgets. The last argument is whether the
/// caveat's routes are within the root's, written out by hand.
macro_rules! widening {
    ($name:ident, $root:expr, $child:expr, true) => {
        ideal_crypto! {
            #[kani::unwind(4)]
            fn $name() {
                widening_refused_and_authority_bounded($root, $child);
            }
        }
    };
    ($name:ident, $root:expr, $child:expr, false) => {
        ideal_crypto! {
            #[kani::unwind(4)]
            fn $name() {
                route_widening_refused($root, $child);
            }
        }
    };
}

widening!(
    law6_widening_all_to_all,
    RouteScope::All,
    RouteScope::All,
    true
);
widening!(law6_widening_all_to_a, RouteScope::All, only(&["a"]), true);
widening!(law6_widening_a_to_all, only(&["a"]), RouteScope::All, false);
widening!(law6_widening_a_to_a, only(&["a"]), only(&["a"]), true);
widening!(law6_widening_ab_to_b, only(&["a", "b"]), only(&["b"]), true);
// The scope pair of `narrowed()`, so the chains the refusal proofs below
// tamper with are proven to verify untouched.
widening!(law6_widening_ab_to_a, only(&["a", "b"]), only(&["a"]), true);
widening!(
    law6_widening_a_to_ab,
    only(&["a"]),
    only(&["a", "b"]),
    false
);
widening!(law6_widening_a_to_b, only(&["a"]), only(&["b"]), false);
widening!(law6_widening_a_to_none, only(&["a"]), only(&[]), true);

ideal_crypto! {
    #[kani::unwind(4)]
    fn law6_codec_round_trip() {
        let chain = narrowed();
        assert_eq!(decode_lease_chain(&encode_lease_chain(&chain)).as_ref(), Ok(&chain));
    }
}

ideal_crypto! {
    #[kani::unwind(4)]
    fn law6_stripped_caveat_refused() {
        let chain = narrowed();
        let stripped = LeaseChain { root: chain.root.clone(), caveats: Vec::new() };
        assert_eq!(verify(&stripped, pk(CHILD)), Err(LeaseError::PresenterMismatch));
    }
}

ideal_crypto! {
    #[kani::unwind(4)]
    fn law6_tampered_signature_refused() {
        let mut chain = narrowed();
        let byte: usize = kani::any();
        let mask: u8 = kani::any();
        kani::assume(byte < 64 && mask != 0);
        kani::cover!(true, "a tampered signature");
        chain.caveats[0].signature.0[byte] ^= mask;
        assert_eq!(verify(&chain, pk(CHILD)), Err(LeaseError::InvalidSignature));
    }
}

ideal_crypto! {
    #[kani::unwind(4)]
    fn law6_revoked_root_refused() {
        let chain = narrowed();
        let refused = chain
            .verify(&pk(ISSUER), &pk(CHILD), 1_000, |root, _| root == ROOT_ID)
            .unwrap_err();
        assert_eq!(refused, LeaseError::Revoked);
    }
}
