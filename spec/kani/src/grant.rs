//! A verified root lease for the harnesses that need one, and law 6's stub
//! for `RouteScope::is_subset_of`.

use std::collections::BTreeSet;

use latch_kernel::{
    LeaseChain, LeaseId, PublicKeyBytes, RootGrant, RootGrantSpec, RouteScope, VerifiedLease,
};

use crate::ideal::key;

/// The public key of the ideal key built from `seed`.
pub fn pk(seed: [u8; 32]) -> PublicKeyBytes {
    PublicKeyBytes(key(seed).verifying_key().to_bytes())
}

/// The lease every hop harness presents: a root grant from issuer `[7; 32]`
/// to holder `[8; 32]`, all routes, read/write, no needs, valid at 1000 ms.
pub fn verified() -> VerifiedLease {
    let issuer = key([7; 32]);
    let holder_pk = pk([8; 32]);
    let root = RootGrant::mint(
        &issuer,
        RootGrantSpec {
            root_lease_id: LeaseId([20; 16]),
            jti: LeaseId([21; 16]),
            holder_pk,
            expires_at_ms: 50_000,
            budget_micros: Some(5_000_000),
            routes: RouteScope::All,
            read_only_only: false,
            needs: BTreeSet::new(),
        },
    );
    LeaseChain::from_root(root)
        .verify(&pk([7; 32]), &holder_pk, 1_000, |_, _| false)
        .unwrap()
}

/// What [`within`] answers.
static mut WITHIN: bool = true;

/// Sets what [`within`] answers from now on.
pub fn answer_within(answer: bool) {
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { WITHIN = answer }
}

/// `RouteScope::is_subset_of` with a chosen answer, asked only whether a
/// caveat's scope that names routes is within a root's that grants all.
#[allow(dead_code)] // Reached only through `#[kani::stub]`.
pub fn within(child: &RouteScope, parent: &RouteScope) -> bool {
    assert!(matches!(child, RouteScope::Only(_)), "the caveat's scope");
    assert!(matches!(parent, RouteScope::All), "the root's scope");
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { WITHIN }
}
