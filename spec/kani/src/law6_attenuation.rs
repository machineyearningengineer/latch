//! Law 6, monotonic attenuation and non-stripping. A caveat that widens
//! expiry, budget, routes or read-only is refused with `WideningAttempt`.
//! Any other caveat yields a chain that round-trips through the wire codec,
//! verifies for the child with authority no greater than the root's, fails
//! with `PresenterMismatch` when the caveat is stripped, fails with
//! `InvalidSignature` when the caveat signature is changed, and fails with
//! `Revoked` when the root is revoked.
//!
//! The law is split at the chain written out field by field
//! ([`Terms::chain`]):
//!
//! 1. `law6_widening_refused_*`: a widening caveat is refused;
//! 2. `law6_attenuates_as_written_*`: any other caveat gives exactly the
//!    chain written out, with the two signatures the signer made;
//! 3. `law6_verifies_*`, `law6_codec_round_trip_*`, `law6_stripped_*`,
//!    `law6_tampered_*`, `law6_revoked_*`: what that chain does.
//!
//! Bounds: root and caveat expiries are any `u64` after the 1000 ms check
//! time; budgets are any `Option<u64>`; read-only flags are either value.
//! Route scopes and which of the two budgets is present are fixed per
//! harness, so signed payload lengths are constants; the issuer, parent and
//! child keys are fixed and distinct; the tamper is any non-zero change to
//! any one signature byte. Signatures are ideal: these proofs assume Ed25519
//! is unforgeable and do not cover the curve arithmetic.

use std::collections::BTreeSet;
use std::mem::ManuallyDrop;

use latch_kernel::{
    ALG_ED25519_V1, CaveatBlock, CaveatSpec, LeaseChain, LeaseError, LeaseId, PublicKeyBytes,
    RootGrant, RootGrantSpec, RouteKey, RouteScope, SignatureBytes, decode_lease_chain,
    encode_lease_chain,
};

use crate::grant::pk;
use crate::ideal::{ideal_crypto, key};

const ISSUER: [u8; 32] = [10; 32];
const PARENT: [u8; 32] = [11; 32];
const CHILD: [u8; 32] = [12; 32];
const ROOT_ID: LeaseId = LeaseId([10; 16]);
const ROOT_JTI: LeaseId = LeaseId([11; 16]);
const CHILD_JTI: LeaseId = LeaseId([12; 16]);

/// A root and caveat scope, and whether the caveat's is within the root's,
/// written by hand rather than asked of `RouteScope::is_subset_of`.
struct Scopes {
    root: fn() -> RouteScope,
    child: fn() -> RouteScope,
    narrows: bool,
}

/// What a root grant and a caveat on it say, apart from the fixed fields.
struct Terms {
    scopes: &'static Scopes,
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
    fn any(scopes: &'static Scopes, root_budget: bool, child_budget: bool) -> Self {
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
    kani::assume(beyond || !terms.scopes.narrows);
    kani::cover!(
        beyond == terms.scopes.narrows,
        "widening by routes alone, or beyond routes where they narrow"
    );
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
    // `Scopes::narrows` puts the caveat's routes within the root's.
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
    let mut signature = chain.caveats[0].signature;
    let mut i = 0;
    while i < 64 {
        if i == byte {
            signature.0[i] ^= mask;
        }
        i += 1;
    }
    chain.caveats[0].signature = signature;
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

/// `Only` the routes named.
fn only(routes: &[&str]) -> RouteScope {
    let mut set = BTreeSet::new();
    for route in routes {
        set.insert(RouteKey::parse(route).unwrap());
    }
    RouteScope::Only(set)
}

const ALL_TO_ALL: Scopes = Scopes {
    root: || RouteScope::All,
    child: || RouteScope::All,
    narrows: true,
};
const AB_TO_A: Scopes = Scopes {
    root: || only(&["a", "b"]),
    child: || only(&["a"]),
    narrows: true,
};

macro_rules! terms {
    ($($name:ident: $check:ident($scopes:ident, $root:literal, $child:literal);)+) => {$(
        ideal_crypto! {
            #[kani::unwind(4)]
            #[kani::stub(std::string::String::push_str, crate::stubs::push_str)]
            fn $name() {
                $check(&Terms::any(&$scopes, $root, $child));
            }
        }
    )+};
}

terms! {
    law6_widening_refused_all: widening_refused(ALL_TO_ALL, true, true);
    law6_attenuates_as_written_all: attenuates_as_written(ALL_TO_ALL, true, true);
    law6_verifies_all: verifies(ALL_TO_ALL, true, true);
    law6_codec_round_trip_all: codec_round_trips(ALL_TO_ALL, true, true);
    law6_stripped_all: stripped_refused(ALL_TO_ALL, true, true);
    law6_tampered_all: tampered_refused(ALL_TO_ALL, true, true);
    law6_revoked_all: revoked_refused(ALL_TO_ALL, true, true);
    law6_widening_refused_ab_a: widening_refused(AB_TO_A, true, true);
    law6_attenuates_as_written_ab_a: attenuates_as_written(AB_TO_A, true, true);
    law6_verifies_ab_a: verifies(AB_TO_A, true, true);
    law6_stripped_ab_a: stripped_refused(AB_TO_A, true, true);
}
