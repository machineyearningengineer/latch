//! Law 6, monotonic attenuation and non-stripping. A caveat that widens
//! expiry, budget, routes or read-only is refused with `WideningAttempt`.
//! Any other caveat yields a chain that round-trips through the wire codec,
//! verifies for the child with authority no greater than the root's, fails
//! with `PresenterMismatch` when the caveat is stripped, fails with
//! `InvalidSignature` when the caveat signature is changed, and fails with
//! `Revoked` when the root is revoked.
//!
//! The kernel reads route scopes only through `RouteScope::is_subset_of`, and
//! copies, signs, encodes and returns them. That splits the law:
//!
//! 1. `law6_subset_*`: `is_subset_of` is set inclusion, for scopes of up to
//!    two routes whose names are any two letters;
//! 2. `law6_widening_refused_*`: a caveat that widens is refused, whatever
//!    `is_subset_of` answers and whenever it answers no;
//! 3. `law6_attenuates_as_written_*`: any other caveat gives exactly the
//!    chain written out field by field ([`Terms::chain`]), with the two
//!    signatures the signer made;
//! 4. `law6_verifies_*`, `law6_codec_round_trip_*`, `law6_stripped_*`,
//!    `law6_tampered_*`, `law6_revoked_*`: what that chain does.
//!
//! In 2 to 4 `is_subset_of` is replaced by one answer, any in 2 and yes in 3
//! and 4, which also asserts it was asked whether the caveat's scope is
//! within the root's. The root there grants all routes and the caveat none,
//! so the two cannot be mistaken for each other. `law6_verifies_a_route` and
//! `law6_codec_round_trip_a_route` carry a named route through the real
//! `is_subset_of`.
//!
//! Bounds: root and caveat expiries are any `u64` after the 1000 ms check
//! time; budgets are any `Option<u64>`; read-only flags are either value.
//! Which of the two budgets is present is fixed per harness, so signed
//! payload lengths are constants; the issuer, parent and child keys are fixed
//! and distinct; the tamper is any non-zero change to any one signature byte.
//! Signatures are ideal: these proofs assume Ed25519 is unforgeable and do
//! not cover the curve arithmetic.

use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    ALG_ED25519_V1, CaveatBlock, CaveatSpec, LeaseChain, LeaseError, LeaseId, PublicKeyBytes,
    RootGrant, RootGrantSpec, RouteKey, RouteScope, SignatureBytes, decode_lease_chain,
    encode_lease_chain,
};

use crate::alloc::allocating;
use crate::grant::pk;
use crate::ideal::{ideal_crypto, key};
use crate::sym::text;

const ISSUER: [u8; 32] = [10; 32];
const PARENT: [u8; 32] = [11; 32];
const CHILD: [u8; 32] = [12; 32];
const ROOT_ID: LeaseId = LeaseId([10; 16]);
const ROOT_JTI: LeaseId = LeaseId([11; 16]);
const CHILD_JTI: LeaseId = LeaseId([12; 16]);

/// A root's scope and a caveat's.
#[derive(Clone, Copy)]
struct Scopes {
    root: fn() -> RouteScope,
    child: fn() -> RouteScope,
}

/// What the stubbed `is_subset_of` answers.
static mut WITHIN: bool = true;

/// `RouteScope::is_subset_of` with a chosen answer, asked only whether
/// [`ALL_TO_NONE`]'s caveat is within its root.
#[allow(dead_code)] // Reached only through `#[kani::stub]`.
fn within(child: &RouteScope, parent: &RouteScope) -> bool {
    assert!(matches!(child, RouteScope::Only(_)), "the caveat's scope");
    assert!(matches!(parent, RouteScope::All), "the root's scope");
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { WITHIN }
}

/// What a root grant and a caveat on it say, apart from the fixed fields.
struct Terms {
    scopes: Scopes,
    root_exp: u64,
    child_exp: u64,
    root_budget: Option<u64>,
    child_budget: Option<u64>,
    root_ro: bool,
    child_ro: bool,
}

fn budget(present: bool) -> Option<u64> {
    if present { Some(kani::any()) } else { None }
}

impl Terms {
    fn any(scopes: Scopes, root_budget: bool, child_budget: bool) -> Self {
        let terms = Self {
            scopes,
            root_exp: kani::any(),
            child_exp: kani::any(),
            root_budget: budget(root_budget),
            child_budget: budget(child_budget),
            root_ro: kani::any(),
            child_ro: kani::any(),
        };
        kani::assume(terms.root_exp > 1_000 && terms.child_exp > 1_000);
        terms
    }

    /// The caveat widens expiry, budget or read-only.
    fn widens_beyond_routes(&self) -> bool {
        self.child_exp > self.root_exp
            || match (self.root_budget, self.child_budget) {
                (Some(root), Some(child)) => child > root,
                (Some(_), None) => true,
                _ => false,
            }
            || (self.root_ro && !self.child_ro)
    }

    /// Mints the root and attenuates it. Returns the root's signature and
    /// the outcome. Nothing is dropped: freeing sets proves nothing here.
    fn attenuate(&self) -> (SignatureBytes, ManuallyDrop<Result<LeaseChain, LeaseError>>) {
        let root = RootGrant::mint(
            &key(ISSUER),
            RootGrantSpec {
                root_lease_id: ROOT_ID,
                jti: ROOT_JTI,
                holder_pk: pk(PARENT),
                expires_at_ms: self.root_exp,
                budget_micros: self.root_budget,
                routes: (self.scopes.root)(),
                read_only_only: self.root_ro,
                needs: BTreeSet::new(),
            },
        );
        let signature = root.signature;
        let chain = ManuallyDrop::new(LeaseChain::from_root(root));
        let outcome = chain.attenuate(
            &key(PARENT),
            CaveatSpec {
                jti: CHILD_JTI,
                next_holder_pk: pk(CHILD),
                expires_at_ms: self.child_exp,
                budget_micros: self.child_budget,
                routes: (self.scopes.child)(),
                read_only_only: self.child_ro,
                extra_needs: BTreeSet::new(),
            },
        );
        (signature, ManuallyDrop::new(outcome))
    }

    fn root(&self, signature: SignatureBytes) -> RootGrant {
        RootGrant {
            alg_id: ALG_ED25519_V1,
            root_lease_id: ROOT_ID,
            jti: ROOT_JTI,
            issuer_pk: pk(ISSUER),
            holder_pk: pk(PARENT),
            expires_at_ms: self.root_exp,
            budget_micros: self.root_budget,
            routes: (self.scopes.root)(),
            read_only_only: self.root_ro,
            needs: BTreeSet::new(),
            signature,
        }
    }

    fn caveat(&self, signature: SignatureBytes) -> CaveatBlock {
        CaveatBlock {
            alg_id: ALG_ED25519_V1,
            parent_jti: ROOT_JTI,
            jti: CHILD_JTI,
            next_holder_pk: pk(CHILD),
            expires_at_ms: self.child_exp,
            budget_micros: self.child_budget,
            routes: (self.scopes.child)(),
            read_only_only: self.child_ro,
            extra_needs: BTreeSet::new(),
            signature,
        }
    }

    /// The chain these terms give, written out, with the signatures that
    /// `attenuate` made. Harness 2 proves `attenuate` returns this chain.
    fn chain(&self) -> ManuallyDrop<LeaseChain> {
        kani::assume(!self.widens_beyond_routes());
        let (root, outcome) = self.attenuate();
        let caveat = signature(&outcome);
        ManuallyDrop::new(LeaseChain {
            root: self.root(root),
            caveats: vec![self.caveat(caveat)],
        })
    }
}

/// The caveat signature of an attenuation that must have succeeded.
fn signature(outcome: &Result<LeaseChain, LeaseError>) -> SignatureBytes {
    let Ok(chain) = outcome else {
        panic!("a narrowing caveat is accepted");
    };
    chain.caveats[0].signature
}

fn verify(chain: &LeaseChain, presenter: PublicKeyBytes) -> Result<(), LeaseError> {
    let lease = ManuallyDrop::new(chain.verify(&pk(ISSUER), &presenter, 1_000, |_, _| false));
    match &*lease {
        Ok(_) => Ok(()),
        Err(e) => Err(e.clone()),
    }
}

fn widening_refused(terms: &Terms) {
    let beyond = terms.widens_beyond_routes();
    let narrows: bool = kani::any();
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { WITHIN = narrows };
    kani::assume(beyond || !narrows);
    kani::cover!(beyond && narrows, "widening beyond routes alone");
    let (_, outcome) = terms.attenuate();
    assert!(matches!(*outcome, Err(LeaseError::WideningAttempt)));
}

fn attenuates_as_written(terms: &Terms) {
    kani::assume(!terms.widens_beyond_routes());
    let (root, outcome) = terms.attenuate();
    let caveat = signature(&outcome);
    let Ok(chain) = &*outcome else {
        return;
    };
    kani::cover!(true, "a narrowing caveat");
    assert!(chain.caveats.len() == 1);
    assert!(chain.root == *ManuallyDrop::new(terms.root(root)));
    assert!(chain.caveats[0] == *ManuallyDrop::new(terms.caveat(caveat)));
}

fn verifies(terms: &Terms) {
    let chain = terms.chain();
    let lease = ManuallyDrop::new(chain.verify(&pk(ISSUER), &pk(CHILD), 1_000, |_, _| false));
    let Ok(lease) = &*lease else {
        panic!("a narrowed chain verifies");
    };
    kani::cover!(true, "a chain that verifies");
    assert!(lease.expires_at_ms() <= terms.root_exp);
    if let Some(root) = terms.root_budget {
        assert!(lease.budget_micros().is_some_and(|b| b <= root));
    }
    assert!(!terms.root_ro || lease.read_only_only());
    // Within the root's: `is_subset_of` said so.
    assert!(*lease.routes() == *ManuallyDrop::new((terms.scopes.child)()));
}

fn codec_round_trips(terms: &Terms) {
    let chain = terms.chain();
    kani::cover!(true, "a chain to encode");
    let decoded = ManuallyDrop::new(decode_lease_chain(&encode_lease_chain(&chain)));
    assert!(matches!(&*decoded, Ok(d) if *d == *chain));
}

fn stripped_refused(terms: &Terms) {
    let mut chain = terms.chain();
    chain.caveats = Vec::new();
    kani::cover!(true, "a stripped chain");
    assert!(verify(&chain, pk(CHILD)) == Err(LeaseError::PresenterMismatch));
}

fn tampered_refused(terms: &Terms) {
    let mut chain = terms.chain();
    let byte: usize = kani::any();
    let mask: u8 = kani::any();
    kani::assume(byte < 64 && mask != 0);
    chain.caveats[0].signature.0[byte] ^= mask;
    kani::cover!(true, "a tampered signature");
    assert!(verify(&chain, pk(CHILD)) == Err(LeaseError::InvalidSignature));
}

fn revoked_refused(terms: &Terms) {
    let chain = terms.chain();
    kani::cover!(true, "a chain to revoke");
    let refused =
        ManuallyDrop::new(chain.verify(&pk(ISSUER), &pk(CHILD), 1_000, |root, _| root == ROOT_ID));
    assert!(matches!(*refused, Err(LeaseError::Revoked)));
}

/// Any lower-case letter.
fn letter() -> u8 {
    let letter = kani::any();
    kani::assume(letter >= b'a' && letter <= b'z');
    letter
}

/// `Only` the routes with these one-letter names.
fn only<const N: usize>(names: [u8; N]) -> RouteScope {
    let mut set = BTreeSet::new();
    for name in names {
        set.insert(RouteKey::parse(text(&[name])).unwrap());
    }
    RouteScope::Only(set)
}

/// `is_subset_of` for `child` within `parent`, each a list of different
/// letters.
fn subset<const C: usize, const P: usize>(child: [u8; C], parent: [u8; P]) -> bool {
    let mut expected = true;
    for c in child {
        let mut found = false;
        for p in parent {
            found |= c == p;
        }
        expected &= found;
    }
    let (child, parent) = (
        ManuallyDrop::new(only(child)),
        ManuallyDrop::new(only(parent)),
    );
    assert!(child.is_subset_of(&parent) == expected);
    expected
}

fn two_letters() -> [u8; 2] {
    let pair = [letter(), letter()];
    kani::assume(pair[0] != pair[1]);
    pair
}

allocating! {
    #[kani::unwind(4)]
    fn law6_subset_of_all_and_none() {
        let (one, two) = (
            ManuallyDrop::new(only([letter()])),
            ManuallyDrop::new(only(two_letters())),
        );
        let none = RouteScope::Only(BTreeSet::new());
        assert!(RouteScope::All.is_subset_of(&RouteScope::All));
        assert!(one.is_subset_of(&RouteScope::All) && two.is_subset_of(&RouteScope::All));
        assert!(none.is_subset_of(&RouteScope::All) && none.is_subset_of(&none));
        assert!(none.is_subset_of(&one) && none.is_subset_of(&two));
        assert!(!RouteScope::All.is_subset_of(&one) && !RouteScope::All.is_subset_of(&two));
        assert!(!RouteScope::All.is_subset_of(&none));
        assert!(!one.is_subset_of(&none) && !two.is_subset_of(&none));
        kani::cover!(true, "every pair is checked");
    }
}

allocating! {
    #[kani::unwind(4)]
    fn law6_subset_of_one_route() {
        let within = subset([letter()], [letter()]);
        kani::cover!(within, "the same route");
        kani::cover!(!within, "another route");
        subset(two_letters(), [letter()]);
    }
}

allocating! {
    #[kani::unwind(4)]
    fn law6_subset_one_of_two_routes() {
        let within = subset([letter()], two_letters());
        kani::cover!(within, "one of the two");
        kani::cover!(!within, "neither");
    }
}

allocating! {
    #[kani::unwind(4)]
    fn law6_subset_two_of_two_routes() {
        let within = subset(two_letters(), two_letters());
        kani::cover!(within, "the same two");
        kani::cover!(!within, "at least one other");
    }
}

/// For the harnesses that replace `is_subset_of`.
const ALL_TO_NONE: Scopes = Scopes {
    root: || RouteScope::All,
    child: || RouteScope::Only(BTreeSet::new()),
};
/// One fixed route, so the terms can build the scope again to compare.
const A_TO_A: Scopes = Scopes {
    root: || only([b'a']),
    child: || only([b'a']),
};

macro_rules! terms {
    ($($name:ident: $check:ident($root:literal, $child:literal);)+) => {$(
        ideal_crypto! {
            #[kani::unwind(4)]
            #[kani::stub(std::string::String::push_str, crate::stubs::push_str)]
            #[kani::stub(latch_kernel::RouteScope::is_subset_of, within)]
            fn $name() {
                $check(&Terms::any(ALL_TO_NONE, $root, $child));
            }
        }
    )+};
}

// `_root_child`: whether the root and the caveat have a budget. A caveat
// without one on a root with one widens, so only the first list has `_1_0`.
terms! {
    law6_widening_refused_0_0: widening_refused(false, false);
    law6_widening_refused_0_1: widening_refused(false, true);
    law6_widening_refused_1_0: widening_refused(true, false);
    law6_widening_refused_1_1: widening_refused(true, true);
    law6_attenuates_as_written_0_0: attenuates_as_written(false, false);
    law6_attenuates_as_written_0_1: attenuates_as_written(false, true);
    law6_attenuates_as_written_1_1: attenuates_as_written(true, true);
    law6_verifies_0_0: verifies(false, false);
    law6_verifies_0_1: verifies(false, true);
    law6_verifies_1_1: verifies(true, true);
    law6_codec_round_trip_0_0: codec_round_trips(false, false);
    law6_codec_round_trip_0_1: codec_round_trips(false, true);
    law6_codec_round_trip_1_1: codec_round_trips(true, true);
    law6_stripped_0_0: stripped_refused(false, false);
    law6_stripped_0_1: stripped_refused(false, true);
    law6_stripped_1_1: stripped_refused(true, true);
    law6_tampered_0_0: tampered_refused(false, false);
    law6_tampered_0_1: tampered_refused(false, true);
    law6_tampered_1_1: tampered_refused(true, true);
    law6_revoked_0_0: revoked_refused(false, false);
    law6_revoked_0_1: revoked_refused(false, true);
    law6_revoked_1_1: revoked_refused(true, true);
}

ideal_crypto! {
    #[kani::unwind(4)]
    #[kani::stub(std::string::String::push_str, crate::stubs::push_str)]
    fn law6_verifies_a_route() {
        verifies(&Terms::any(A_TO_A, true, true));
    }
}

ideal_crypto! {
    #[kani::unwind(4)]
    #[kani::stub(std::string::String::push_str, crate::stubs::push_str)]
    fn law6_codec_round_trip_a_route() {
        codec_round_trips(&Terms::any(A_TO_A, true, true));
    }
}
