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
//!    two routes with two-letter names. The first letter is fixed, so the
//!    order of a set is a constant; the second is any;
//! 2. `law6_widening_refused_*`: a caveat that widens is refused, whatever
//!    `is_subset_of` answers and whenever it answers no;
//! 3. `law6_attenuates_as_written_*`: any other caveat gives exactly the
//!    chain written out field by field ([`Terms::chain`]), with the two
//!    signatures the signer made;
//! 4. `law6_verifies_*`, `law6_stripped_*`, `law6_tampered_*` and
//!    `law6_revoked_*`: what that chain does;
//! 5. `law6_encodes_as_written_*` and `law6_written_decodes_*`: every chain of
//!    one caveat encodes as its wire bytes written out, and those decode to
//!    the chain. Every field is any value here, IDs, keys and signatures
//!    included, whether or not the caveat narrows.
//!
//! In 2 to 4 `is_subset_of` is replaced by one answer, any in 2 and yes in 3
//! and 4, which also asserts it was asked whether the caveat's scope is
//! within the root's. The root there grants all routes and the caveat none,
//! so the two cannot be mistaken for each other. `law6_verifies_a_route`
//! carries a named route through the real `is_subset_of`.
//!
//! Bounds: root and caveat expiries are any `u64` after the 1000 ms check
//! time; budgets are any `Option<u64>`; read-only flags are either value.
//! Which of the two budgets is present is fixed per harness, so signed
//! payload lengths are constants; the issuer, parent and child keys are fixed
//! and distinct; the tampered signature is any other 64 bytes.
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
use crate::sym::{letter, text};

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

fn stripped_refused(terms: &Terms) {
    let mut chain = terms.chain();
    chain.caveats = Vec::new();
    kani::cover!(true, "a stripped chain");
    assert!(verify(&chain, pk(CHILD)) == Err(LeaseError::PresenterMismatch));
}

fn tampered_refused(terms: &Terms) {
    let mut chain = terms.chain();
    let tampered = SignatureBytes(kani::any());
    kani::assume(tampered != chain.caveats[0].signature);
    chain.caveats[0].signature = tampered;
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

/// `Only` the routes with these names.
fn only<const N: usize>(names: [[u8; 2]; N]) -> RouteScope {
    let mut set = BTreeSet::new();
    for name in names {
        set.insert(RouteKey::parse(text(&name)).unwrap());
    }
    RouteScope::Only(set)
}

/// `is_subset_of` for `child` within `parent`, each a list of different
/// names.
fn subset<const C: usize, const P: usize>(child: [[u8; 2]; C], parent: [[u8; 2]; P]) -> bool {
    let mut expected = true;
    for c in child {
        let mut found = false;
        for p in parent {
            found |= c[0] == p[0] && c[1] == p[1];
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

fn a() -> [u8; 2] {
    [b'a', letter()]
}

fn b() -> [u8; 2] {
    [b'b', letter()]
}

fn c() -> [u8; 2] {
    [b'c', letter()]
}

macro_rules! subset_proof {
    ($($name:ident $body:block)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            #[kani::stub(
                <&str as core::str::pattern::Pattern>::is_contained_in,
                crate::stubs::str_contains
            )]
            fn $name() $body
        }
    )+};
}

subset_proof! {
    law6_subset_of_all_and_none {
        let one = ManuallyDrop::new(only([a()]));
        let two = ManuallyDrop::new(only([a(), b()]));
        let none = ManuallyDrop::new(RouteScope::Only(BTreeSet::new()));
        assert!(RouteScope::All.is_subset_of(&RouteScope::All));
        assert!(one.is_subset_of(&RouteScope::All) && two.is_subset_of(&RouteScope::All));
        assert!(none.is_subset_of(&RouteScope::All) && none.is_subset_of(&none));
        assert!(none.is_subset_of(&one) && none.is_subset_of(&two));
        assert!(!RouteScope::All.is_subset_of(&one) && !RouteScope::All.is_subset_of(&two));
        assert!(!RouteScope::All.is_subset_of(&none));
        assert!(!one.is_subset_of(&none) && !two.is_subset_of(&none));
        kani::cover!(true, "every pair is checked");
    }
    law6_subset_of_one_route {
        let within = subset([a()], [a()]);
        kani::cover!(within, "the same route");
        kani::cover!(!within, "another route");
        subset([a()], [b()]);
        subset([b()], [a()]);
        subset([a(), b()], [a()]);
        subset([a(), b()], [b()]);
        kani::cover!(true, "every order is checked");
    }
    law6_subset_one_of_two_routes {
        // Below both, the first, between, the second, above both.
        subset([a()], [b(), c()]);
        let first = subset([a()], [a(), b()]);
        kani::cover!(first, "the first of the two");
        subset([b()], [a(), c()]);
        let second = subset([b()], [a(), b()]);
        kani::cover!(second, "the second of the two");
        kani::cover!(!second, "neither");
        subset([c()], [a(), b()]);
        kani::cover!(true, "every order is checked");
    }
    law6_subset_two_of_two_routes {
        let within = subset([a(), b()], [a(), b()]);
        kani::cover!(within, "the same two");
        kani::cover!(!within, "at least one other");
        subset([a(), b()], [a(), c()]);
        subset([a(), b()], [b(), c()]);
        subset([a(), c()], [a(), b()]);
        subset([b(), c()], [a(), b()]);
        subset([a(), c()], [b(), c()]);
        subset([b(), c()], [a(), c()]);
        kani::cover!(true, "every order of three names is checked");
    }
}

/// A chain's wire bytes written out from the codec's format, `len` so far.
struct Wire {
    bytes: [u8; 400],
    len: usize,
}

impl Wire {
    fn put<const N: usize>(&mut self, bytes: [u8; N]) {
        self.bytes[self.len..self.len + N].copy_from_slice(&bytes);
        self.len += N;
    }

    fn budget(&mut self, budget: Option<u64>) {
        match budget {
            None => self.put([0]),
            Some(micros) => {
                self.put([1]);
                self.put(micros.to_le_bytes());
            }
        }
    }

    /// The tag; for named routes, how many, then each one's length and name.
    fn scope(&mut self, scope: Shape) {
        match scope {
            Shape::All => self.put([0]),
            Shape::NoRoute => self.put([1, 0, 0]),
            Shape::Route(name) => self.put([1, 1, 0, 2, 0, name[0], name[1]]),
        }
    }
}

/// What a route scope holds, for writing it out.
#[derive(Clone, Copy)]
enum Shape {
    All,
    NoRoute,
    Route([u8; 2]),
}

fn scope(shape: Shape) -> RouteScope {
    match shape {
        Shape::All => RouteScope::All,
        Shape::NoRoute => RouteScope::Only(BTreeSet::new()),
        Shape::Route(name) => only([name]),
    }
}

/// Any chain of one caveat with these scopes and budgets present, and its
/// wire bytes.
fn any_chain(
    root_scope: Shape,
    child_scope: Shape,
    root_budget: bool,
    child_budget: bool,
) -> (ManuallyDrop<LeaseChain>, Wire) {
    let root = RootGrant {
        alg_id: kani::any(),
        root_lease_id: LeaseId(kani::any()),
        jti: LeaseId(kani::any()),
        issuer_pk: PublicKeyBytes(kani::any()),
        holder_pk: PublicKeyBytes(kani::any()),
        expires_at_ms: kani::any(),
        budget_micros: budget(root_budget),
        routes: scope(root_scope),
        read_only_only: kani::any(),
        needs: BTreeSet::new(),
        signature: SignatureBytes(kani::any()),
    };
    let caveat = CaveatBlock {
        alg_id: kani::any(),
        parent_jti: LeaseId(kani::any()),
        jti: LeaseId(kani::any()),
        next_holder_pk: PublicKeyBytes(kani::any()),
        expires_at_ms: kani::any(),
        budget_micros: budget(child_budget),
        routes: scope(child_scope),
        read_only_only: kani::any(),
        extra_needs: BTreeSet::new(),
        signature: SignatureBytes(kani::any()),
    };

    let mut wire = Wire {
        bytes: [0; 400],
        len: 0,
    };
    wire.put(*b"LCH1");
    wire.put([root.alg_id]);
    wire.put(root.root_lease_id.0);
    wire.put(root.jti.0);
    wire.put(root.issuer_pk.0);
    wire.put(root.holder_pk.0);
    wire.put(root.expires_at_ms.to_le_bytes());
    wire.budget(root.budget_micros);
    wire.scope(root_scope);
    wire.put([u8::from(root.read_only_only)]);
    wire.put([0, 0]);
    wire.put(root.signature.0);
    wire.put([1]);
    wire.put([caveat.alg_id]);
    wire.put(caveat.parent_jti.0);
    wire.put(caveat.jti.0);
    wire.put(caveat.next_holder_pk.0);
    wire.put(caveat.expires_at_ms.to_le_bytes());
    wire.budget(caveat.budget_micros);
    wire.scope(child_scope);
    wire.put([u8::from(caveat.read_only_only)]);
    wire.put([0, 0]);
    wire.put(caveat.signature.0);
    let chain = ManuallyDrop::new(LeaseChain {
        root,
        caveats: vec![caveat],
    });
    (chain, wire)
}

fn encodes_as_written(chain: &LeaseChain, wire: &Wire) {
    let encoded = ManuallyDrop::new(encode_lease_chain(chain));
    assert!(encoded.as_slice() == &wire.bytes[..wire.len]);
}

fn written_decodes(chain: &LeaseChain, wire: &Wire) {
    let decoded = ManuallyDrop::new(decode_lease_chain(&wire.bytes[..wire.len]));
    assert!(matches!(&*decoded, Ok(decoded) if *decoded == *chain));
}

macro_rules! codec_proof {
    ($($name:ident: $check:ident($root:expr, $child:expr, $root_budget:literal, $child_budget:literal);)+) => {$(
        allocating! {
            #[kani::unwind(5)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            #[kani::stub(
                <&str as core::str::pattern::Pattern>::is_contained_in,
                crate::stubs::str_contains
            )]
            fn $name() {
                let (chain, wire) = any_chain($root, $child, $root_budget, $child_budget);
                $check(&chain, &wire);
                kani::cover!(true, "a chain is checked");
            }
        }
    )+};
}

codec_proof! {
    law6_encodes_as_written_0_0: encodes_as_written(Shape::All, Shape::NoRoute, false, false);
    law6_encodes_as_written_0_1: encodes_as_written(Shape::NoRoute, Shape::All, false, true);
    law6_encodes_as_written_1_0: encodes_as_written(Shape::All, Shape::NoRoute, true, false);
    law6_encodes_as_written_1_1: encodes_as_written(Shape::NoRoute, Shape::All, true, true);
    law6_encodes_as_written_a_route:
        encodes_as_written(Shape::Route(a()), Shape::Route(a()), true, true);
    law6_written_decodes_0_0: written_decodes(Shape::All, Shape::NoRoute, false, false);
    law6_written_decodes_0_1: written_decodes(Shape::NoRoute, Shape::All, false, true);
    law6_written_decodes_1_0: written_decodes(Shape::All, Shape::NoRoute, true, false);
    law6_written_decodes_1_1: written_decodes(Shape::NoRoute, Shape::All, true, true);
    law6_written_decodes_a_route:
        written_decodes(Shape::Route(a()), Shape::Route(a()), true, true);
}

/// For the harnesses that replace `is_subset_of`.
const ALL_TO_NONE: Scopes = Scopes {
    root: || RouteScope::All,
    child: || RouteScope::Only(BTreeSet::new()),
};
/// One fixed route, so the terms can build the scope again to compare.
const A_TO_A: Scopes = Scopes {
    root: || only([*b"ab"]),
    child: || only([*b"ab"]),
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
