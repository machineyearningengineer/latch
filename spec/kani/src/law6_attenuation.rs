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
//!    chain written out field by field ([`Terms::written`]), with the two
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
use crate::grant::{self, pk};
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

/// The chain of `root` and `caveat`. The `Vec` holds the caller's `caveat`
/// itself: CBMC sees which fields of a local are constants, but not of a heap
/// copy. Neither may be dropped, and no harness here frees or grows it.
fn chain_of(root: RootGrant, caveat: &mut ManuallyDrop<CaveatBlock>) -> ManuallyDrop<LeaseChain> {
    // SAFETY: one valid value at that address. The stubbed allocator frees
    // nothing, and the chain is not dropped.
    let caveats = unsafe { Vec::from_raw_parts(std::ptr::from_mut(&mut **caveat), 1, 1) };
    ManuallyDrop::new(LeaseChain { root, caveats })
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

    /// The two blocks of the chain these terms give, written out, with the
    /// signatures that `attenuate` made. `law6_attenuates_as_written_*`
    /// proves `attenuate` returns this chain.
    fn written(&self) -> (RootGrant, ManuallyDrop<CaveatBlock>) {
        kani::assume(!self.widens_beyond_routes());
        let (root, outcome) = self.attenuate();
        let caveat = signature(&outcome);
        (self.root(root), ManuallyDrop::new(self.caveat(caveat)))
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
    grant::answer_within(narrows);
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
    let (root, mut caveat) = terms.written();
    let chain = chain_of(root, &mut caveat);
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
    let (root, _) = terms.written();
    let chain = ManuallyDrop::new(LeaseChain {
        root,
        caveats: Vec::new(),
    });
    kani::cover!(true, "a stripped chain");
    assert!(verify(&chain, pk(CHILD)) == Err(LeaseError::PresenterMismatch));
}

fn tampered_refused(terms: &Terms) {
    let (root, mut caveat) = terms.written();
    let tampered = SignatureBytes(kani::any());
    kani::assume(tampered != caveat.signature);
    caveat.signature = tampered;
    let chain = chain_of(root, &mut caveat);
    kani::cover!(true, "a tampered signature");
    assert!(verify(&chain, pk(CHILD)) == Err(LeaseError::InvalidSignature));
}

fn revoked_refused(terms: &Terms) {
    let (root, mut caveat) = terms.written();
    let chain = chain_of(root, &mut caveat);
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

/// A budget that is there or not, and its wire bytes: a tag, then the micros.
trait AnyBudget {
    type Wire;
    fn any() -> (Option<u64>, Self::Wire);
}

struct NoBudget;
struct Budget;

impl AnyBudget for NoBudget {
    type Wire = [u8; 1];
    fn any() -> (Option<u64>, Self::Wire) {
        (None, [0])
    }
}

impl AnyBudget for Budget {
    type Wire = [u8; 9];
    fn any() -> (Option<u64>, Self::Wire) {
        let micros: u64 = kani::any();
        let [a, b, c, d, e, f, g, h] = micros.to_le_bytes();
        (Some(micros), [1, a, b, c, d, e, f, g, h])
    }
}

/// A route scope and its wire bytes: a tag; for named routes, how many, then
/// each one's length and name.
trait AnyScope {
    type Wire;
    fn any() -> (RouteScope, Self::Wire);
}

struct All;
struct NoRoute;
struct OneRoute;

impl AnyScope for All {
    type Wire = [u8; 1];
    fn any() -> (RouteScope, Self::Wire) {
        (RouteScope::All, [0])
    }
}

impl AnyScope for NoRoute {
    type Wire = [u8; 3];
    fn any() -> (RouteScope, Self::Wire) {
        (RouteScope::Only(BTreeSet::new()), [1, 0, 0])
    }
}

impl AnyScope for OneRoute {
    type Wire = [u8; 7];
    fn any() -> (RouteScope, Self::Wire) {
        let name = a();
        (only([name]), [1, 1, 0, 2, 0, name[0], name[1]])
    }
}

/// A chain's wire bytes, laid out from the codec's format. Every field is
/// bytes, so there is no padding. A struct, not one buffer, so that CBMC
/// still sees the constant ones as constants.
#[repr(C)]
struct Wire<RootBudget, RootScope, Budget, Scope> {
    magic: [u8; 4],
    root_alg: u8,
    root_lease_id: [u8; 16],
    root_jti: [u8; 16],
    issuer: [u8; 32],
    holder: [u8; 32],
    root_expiry: [u8; 8],
    root_budget: RootBudget,
    root_scope: RootScope,
    root_read_only: u8,
    needs: [u8; 2],
    root_signature: [u8; 64],
    caveats: u8,
    alg: u8,
    parent_jti: [u8; 16],
    jti: [u8; 16],
    next_holder: [u8; 32],
    expiry: [u8; 8],
    budget: Budget,
    scope: Scope,
    read_only: u8,
    extra_needs: [u8; 2],
    signature: [u8; 64],
}

impl<B, R, C, S> Wire<B, R, C, S> {
    fn bytes(&self) -> &[u8] {
        // SAFETY: every field is one or more bytes, all initialised.
        unsafe { std::slice::from_raw_parts(std::ptr::from_ref(self).cast(), size_of::<Self>()) }
    }
}

type ChainWire<RB, RS, CB, CS> = Wire<
    <RB as AnyBudget>::Wire,
    <RS as AnyScope>::Wire,
    <CB as AnyBudget>::Wire,
    <CS as AnyScope>::Wire,
>;

/// Any chain of one caveat with these budgets and scopes, and its wire bytes.
fn any_chain<RB: AnyBudget, RS: AnyScope, CB: AnyBudget, CS: AnyScope>() -> (
    RootGrant,
    ManuallyDrop<CaveatBlock>,
    ChainWire<RB, RS, CB, CS>,
) {
    let (root_budget, root_budget_wire) = RB::any();
    let (root_scope, root_scope_wire) = RS::any();
    let (budget, budget_wire) = CB::any();
    let (scope, scope_wire) = CS::any();
    let root = RootGrant {
        alg_id: kani::any(),
        root_lease_id: LeaseId(kani::any()),
        jti: LeaseId(kani::any()),
        issuer_pk: PublicKeyBytes(kani::any()),
        holder_pk: PublicKeyBytes(kani::any()),
        expires_at_ms: kani::any(),
        budget_micros: root_budget,
        routes: root_scope,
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
        budget_micros: budget,
        routes: scope,
        read_only_only: kani::any(),
        extra_needs: BTreeSet::new(),
        signature: SignatureBytes(kani::any()),
    };
    let wire = Wire {
        magic: *b"LCH1",
        root_alg: root.alg_id,
        root_lease_id: root.root_lease_id.0,
        root_jti: root.jti.0,
        issuer: root.issuer_pk.0,
        holder: root.holder_pk.0,
        root_expiry: root.expires_at_ms.to_le_bytes(),
        root_budget: root_budget_wire,
        root_scope: root_scope_wire,
        root_read_only: u8::from(root.read_only_only),
        needs: [0, 0],
        root_signature: root.signature.0,
        caveats: 1,
        alg: caveat.alg_id,
        parent_jti: caveat.parent_jti.0,
        jti: caveat.jti.0,
        next_holder: caveat.next_holder_pk.0,
        expiry: caveat.expires_at_ms.to_le_bytes(),
        budget: budget_wire,
        scope: scope_wire,
        read_only: u8::from(caveat.read_only_only),
        extra_needs: [0, 0],
        signature: caveat.signature.0,
    };
    (root, ManuallyDrop::new(caveat), wire)
}

fn encodes_as_written(chain: &LeaseChain, wire: &[u8]) {
    let encoded = ManuallyDrop::new(encode_lease_chain(chain));
    assert!(encoded.as_slice() == wire);
}

fn written_decodes(chain: &LeaseChain, wire: &[u8]) {
    let decoded = ManuallyDrop::new(decode_lease_chain(wire));
    let Ok(decoded) = &*decoded else {
        panic!("the written bytes decode");
    };
    assert!(decoded.root == chain.root);
    assert!(decoded.caveats.len() == 1);
    assert!(decoded.caveats[0] == chain.caveats[0]);
}

macro_rules! codec_proof {
    ($($name:ident: $(#[$stub:meta])? $check:ident($rb:ty, $rs:ty, $cb:ty, $cs:ty);)+) => {$(
        allocating! {
            $(#[$stub])?
            #[kani::unwind(5)]
            #[kani::stub(<[u8]>::copy_from_slice, crate::stubs::copy_from_slice)]
            #[kani::stub(core::slice::memchr::memchr, crate::stubs::memchr)]
            #[kani::stub(
                <&str as core::str::pattern::Pattern>::is_contained_in,
                crate::stubs::str_contains
            )]
            fn $name() {
                let (root, mut caveat, wire) = any_chain::<$rb, $rs, $cb, $cs>();
                let chain = chain_of(root, &mut caveat);
                $check(&chain, wire.bytes());
                kani::cover!(true, "a chain is checked");
            }
        }
    )+};
}

// The root's budget and scope, then the caveat's.
codec_proof! {
    law6_encodes_as_written_0_0: encodes_as_written(NoBudget, All, NoBudget, NoRoute);
    law6_encodes_as_written_0_1: encodes_as_written(NoBudget, NoRoute, Budget, All);
    law6_encodes_as_written_1_0: encodes_as_written(Budget, All, NoBudget, NoRoute);
    law6_encodes_as_written_1_1: encodes_as_written(Budget, NoRoute, Budget, All);
    law6_encodes_as_written_a_route:
        #[kani::stub(<str>::as_bytes, crate::stubs::as_two_bytes)] encodes_as_written(Budget, OneRoute, Budget, OneRoute);
    law6_written_decodes_0_0: written_decodes(NoBudget, All, NoBudget, NoRoute);
    law6_written_decodes_0_1: written_decodes(NoBudget, NoRoute, Budget, All);
    law6_written_decodes_1_0: written_decodes(Budget, All, NoBudget, NoRoute);
    law6_written_decodes_1_1: written_decodes(Budget, NoRoute, Budget, All);
    law6_written_decodes_a_route: written_decodes(Budget, OneRoute, Budget, OneRoute);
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
            #[kani::stub(latch_kernel::RouteScope::is_subset_of, crate::grant::within)]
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
