//! Delegated Ed25519 caveat-chain leases (UCAN/Biscuit-style unstrippable attenuation).

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;

use crate::canonical::RouteKey;
use crate::policy::min_budget_opt;

/// Versioned wire algorithm tag for Ed25519 leases (leaves room for future `ML-DSA-65`).
pub const ALG_ED25519_V1: u8 = 1;

/// Maximum attenuation depth permitted in a lease chain (`TIGER_STYLE` explicit bound).
pub const MAX_CHAIN_DEPTH: usize = 16;

/// Opaque 16-byte UUIDv7 lease / token identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(pub [u8; 16]);

/// Raw 32-byte Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKeyBytes(pub [u8; 32]);

/// Raw 64-byte Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureBytes(pub [u8; 64]);

/// Allowed routes on a lease or caveat block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteScope {
    /// Permits any route granted by policy.
    All,
    /// Restricts execution to this explicit set of route keys.
    Only(BTreeSet<RouteKey>),
}

impl RouteScope {
    /// Returns `true` if `self` is no wider than `parent`.
    #[must_use]
    pub fn is_subset_of(&self, parent: &Self) -> bool {
        match (self, parent) {
            (_, Self::All) => true,
            (Self::All, Self::Only(_)) => false,
            (Self::Only(child), Self::Only(parent_set)) => child.is_subset(parent_set),
        }
    }

    /// Returns `true` if `route` is within this scope.
    #[must_use]
    pub fn contains(&self, route: &RouteKey) -> bool {
        match self {
            Self::All => true,
            Self::Only(set) => set.contains(route),
        }
    }
}

/// Errors produced when attenuating or verifying a delegated lease chain.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LeaseError {
    #[error("unsupported lease signature algorithm id: {0}")]
    UnsupportedAlgorithm(u8),
    #[error("lease chain exceeds maximum depth of {max}")]
    ChainTooDeep { max: usize },
    #[error("untrusted root issuer public key")]
    UntrustedIssuer,
    #[error("malformed Ed25519 public key")]
    MalformedPublicKey,
    #[error("invalid cryptographic signature")]
    InvalidSignature,
    #[error("caveat parent_jti does not match previous block")]
    BrokenChainLink,
    #[error("duplicate jti detected in lease chain")]
    DuplicateJti,
    #[error("caveat attempts to widen parent authority")]
    WideningAttempt,
    #[error("presenter public key does not match terminal lease holder")]
    PresenterMismatch,
    #[error("lease has been revoked")]
    Revoked,
    #[error("lease has expired")]
    Expired,
}

/// Root lease minted by the Hub or local operator daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrant {
    pub alg_id: u8,
    pub root_lease_id: LeaseId,
    pub jti: LeaseId,
    pub issuer_pk: PublicKeyBytes,
    pub holder_pk: PublicKeyBytes,
    pub expires_at_ms: u64,
    pub budget_micros: Option<u64>,
    pub routes: RouteScope,
    pub read_only_only: bool,
    pub needs: BTreeSet<String>,
    pub signature: SignatureBytes,
}

/// Specification for minting a new root grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrantSpec {
    pub root_lease_id: LeaseId,
    pub jti: LeaseId,
    pub holder_pk: PublicKeyBytes,
    pub expires_at_ms: u64,
    pub budget_micros: Option<u64>,
    pub routes: RouteScope,
    pub read_only_only: bool,
    pub needs: BTreeSet<String>,
}

impl RootGrant {
    /// Mints and signs a new Ed25519 root grant.
    #[must_use]
    pub fn mint(issuer_key: &SigningKey, spec: RootGrantSpec) -> Self {
        let issuer_pk = PublicKeyBytes(issuer_key.verifying_key().to_bytes());
        let mut grant = Self {
            alg_id: ALG_ED25519_V1,
            root_lease_id: spec.root_lease_id,
            jti: spec.jti,
            issuer_pk,
            holder_pk: spec.holder_pk,
            expires_at_ms: spec.expires_at_ms,
            budget_micros: spec.budget_micros,
            routes: spec.routes,
            read_only_only: spec.read_only_only,
            needs: spec.needs,
            signature: SignatureBytes([0u8; 64]),
        };
        let payload = grant.signing_payload();
        grant.signature = SignatureBytes(issuer_key.sign(&payload).to_bytes());
        grant
    }

    fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"latch-root-grant-v1\0");
        out.push(self.alg_id);
        out.extend_from_slice(&self.root_lease_id.0);
        out.extend_from_slice(&self.jti.0);
        out.extend_from_slice(&self.issuer_pk.0);
        out.extend_from_slice(&self.holder_pk.0);
        out.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        encode_opt_u64(&mut out, self.budget_micros);
        encode_route_scope(&mut out, &self.routes);
        out.push(u8::from(self.read_only_only));
        encode_str_set(&mut out, &self.needs);
        out
    }
}

/// Offline attenuation caveat appended to a parent lease and signed by the parent holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaveatBlock {
    pub alg_id: u8,
    pub parent_jti: LeaseId,
    pub jti: LeaseId,
    pub next_holder_pk: PublicKeyBytes,
    pub expires_at_ms: u64,
    pub budget_micros: Option<u64>,
    pub routes: RouteScope,
    pub read_only_only: bool,
    pub extra_needs: BTreeSet<String>,
    pub signature: SignatureBytes,
}

/// Specification for appending an offline attenuation caveat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaveatSpec {
    pub jti: LeaseId,
    pub next_holder_pk: PublicKeyBytes,
    pub expires_at_ms: u64,
    pub budget_micros: Option<u64>,
    pub routes: RouteScope,
    pub read_only_only: bool,
    pub extra_needs: BTreeSet<String>,
}

impl CaveatBlock {
    fn signing_payload(&self, prev_sig: &SignatureBytes) -> Vec<u8> {
        let prev_sig_digest = blake3::hash(&prev_sig.0);
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"latch-caveat-v1\0");
        out.push(self.alg_id);
        out.extend_from_slice(prev_sig_digest.as_bytes());
        out.extend_from_slice(&self.parent_jti.0);
        out.extend_from_slice(&self.jti.0);
        out.extend_from_slice(&self.next_holder_pk.0);
        out.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        encode_opt_u64(&mut out, self.budget_micros);
        encode_route_scope(&mut out, &self.routes);
        out.push(u8::from(self.read_only_only));
        encode_str_set(&mut out, &self.extra_needs);
        out
    }
}

/// Complete delegated lease chain (root grant + 0..=[`MAX_CHAIN_DEPTH`] caveats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseChain {
    pub root: RootGrant,
    pub caveats: Vec<CaveatBlock>,
}

impl LeaseChain {
    /// Creates a root-only lease chain.
    #[must_use]
    pub const fn from_root(root: RootGrant) -> Self {
        Self {
            root,
            caveats: Vec::new(),
        }
    }

    /// Returns the chain's terminal effective `(expires_at_ms, budget_micros, routes, read_only_only)`
    /// across the root grant and all appended attenuation caveats.
    pub fn effective_bounds(&self) -> Result<(u64, Option<u64>, RouteScope, bool), LeaseError> {
        let (_, _, _, exp, budget, routes, ro) = self.terminal_state()?;
        Ok((exp, budget, routes, ro))
    }

    /// Appends a signed attenuation caveat delegating to a fresh child holder key.
    ///
    /// Fails closed if the caveat attempts to widen expiry, budget, routes, or
    /// read-only restriction, or exceeds [`MAX_CHAIN_DEPTH`].
    pub fn attenuate(
        &self,
        parent_holder_key: &SigningKey,
        spec: CaveatSpec,
    ) -> Result<Self, LeaseError> {
        if self.caveats.len() >= MAX_CHAIN_DEPTH {
            return Err(LeaseError::ChainTooDeep {
                max: MAX_CHAIN_DEPTH,
            });
        }

        let (parent_jti, parent_holder_pk, parent_sig, eff_exp, eff_budget, eff_routes, eff_ro) =
            self.terminal_state()?;

        if PublicKeyBytes(parent_holder_key.verifying_key().to_bytes()) != parent_holder_pk {
            return Err(LeaseError::InvalidSignature);
        }
        if spec.jti == parent_jti
            || spec.jti == self.root.jti
            || self.caveats.iter().any(|c| c.jti == spec.jti)
        {
            return Err(LeaseError::DuplicateJti);
        }

        validate_narrowing(
            eff_exp,
            eff_budget,
            &eff_routes,
            eff_ro,
            spec.expires_at_ms,
            spec.budget_micros,
            &spec.routes,
            spec.read_only_only,
        )?;

        let mut caveat = CaveatBlock {
            alg_id: ALG_ED25519_V1,
            parent_jti,
            jti: spec.jti,
            next_holder_pk: spec.next_holder_pk,
            expires_at_ms: spec.expires_at_ms,
            budget_micros: spec.budget_micros,
            routes: spec.routes,
            read_only_only: spec.read_only_only,
            extra_needs: spec.extra_needs,
            signature: SignatureBytes([0u8; 64]),
        };
        let payload = caveat.signing_payload(&parent_sig);
        caveat.signature = SignatureBytes(parent_holder_key.sign(&payload).to_bytes());

        let mut next = self.clone();
        next.caveats.push(caveat);
        Ok(next)
    }

    /// Verifies every signature, chain link, non-widening bound, revocation
    /// status, expiry, and terminal presenter key.
    pub fn verify(
        &self,
        trusted_root_pk: &PublicKeyBytes,
        expected_presenter_pk: &PublicKeyBytes,
        now_ms: u64,
        is_revoked: impl Fn(LeaseId, LeaseId) -> bool,
    ) -> Result<VerifiedLease, LeaseError> {
        if self.caveats.len() > MAX_CHAIN_DEPTH {
            return Err(LeaseError::ChainTooDeep {
                max: MAX_CHAIN_DEPTH,
            });
        }
        if self.root.alg_id != ALG_ED25519_V1 {
            return Err(LeaseError::UnsupportedAlgorithm(self.root.alg_id));
        }
        if self.root.issuer_pk != *trusted_root_pk {
            return Err(LeaseError::UntrustedIssuer);
        }

        let root_vk = parse_verifying_key(&self.root.issuer_pk)?;
        let root_sig = Signature::from_bytes(&self.root.signature.0);
        root_vk
            .verify_strict(&self.root.signing_payload(), &root_sig)
            .map_err(|_| LeaseError::InvalidSignature)?;

        if is_revoked(self.root.root_lease_id, self.root.jti) {
            return Err(LeaseError::Revoked);
        }

        let mut seen_jtis = BTreeSet::new();
        seen_jtis.insert(self.root.jti);

        let mut cur_jti = self.root.jti;
        let mut cur_holder_pk = self.root.holder_pk;
        let mut prev_sig = self.root.signature;
        let mut eff_expires_at_ms = self.root.expires_at_ms;
        let mut eff_budget_micros = self.root.budget_micros;
        let mut eff_routes = self.root.routes.clone();
        let mut eff_read_only_only = self.root.read_only_only;
        let mut eff_needs = self.root.needs.clone();

        for caveat in &self.caveats {
            if caveat.alg_id != ALG_ED25519_V1 {
                return Err(LeaseError::UnsupportedAlgorithm(caveat.alg_id));
            }
            if caveat.parent_jti != cur_jti {
                return Err(LeaseError::BrokenChainLink);
            }
            if !seen_jtis.insert(caveat.jti) {
                return Err(LeaseError::DuplicateJti);
            }

            let holder_vk = parse_verifying_key(&cur_holder_pk)?;
            let sig = Signature::from_bytes(&caveat.signature.0);
            holder_vk
                .verify_strict(&caveat.signing_payload(&prev_sig), &sig)
                .map_err(|_| LeaseError::InvalidSignature)?;

            if is_revoked(self.root.root_lease_id, caveat.jti) {
                return Err(LeaseError::Revoked);
            }

            validate_narrowing(
                eff_expires_at_ms,
                eff_budget_micros,
                &eff_routes,
                eff_read_only_only,
                caveat.expires_at_ms,
                caveat.budget_micros,
                &caveat.routes,
                caveat.read_only_only,
            )?;

            eff_expires_at_ms = eff_expires_at_ms.min(caveat.expires_at_ms);
            eff_budget_micros = min_budget_opt(eff_budget_micros, caveat.budget_micros);
            eff_routes = caveat.routes.clone();
            eff_read_only_only = eff_read_only_only || caveat.read_only_only;
            for need in &caveat.extra_needs {
                eff_needs.insert(need.clone());
            }

            cur_jti = caveat.jti;
            cur_holder_pk = caveat.next_holder_pk;
            prev_sig = caveat.signature;
        }

        if cur_holder_pk != *expected_presenter_pk {
            return Err(LeaseError::PresenterMismatch);
        }
        if now_ms >= eff_expires_at_ms {
            return Err(LeaseError::Expired);
        }

        Ok(VerifiedLease {
            root_lease_id: self.root.root_lease_id,
            jti: cur_jti,
            holder_pk: cur_holder_pk,
            expires_at_ms: eff_expires_at_ms,
            budget_micros: eff_budget_micros,
            routes: eff_routes,
            read_only_only: eff_read_only_only,
            needs: eff_needs,
            depth: self.caveats.len(),
            _seal: (),
        })
    }

    #[allow(clippy::type_complexity)]
    fn terminal_state(
        &self,
    ) -> Result<
        (
            LeaseId,
            PublicKeyBytes,
            SignatureBytes,
            u64,
            Option<u64>,
            RouteScope,
            bool,
        ),
        LeaseError,
    > {
        let mut cur_jti = self.root.jti;
        let mut cur_holder_pk = self.root.holder_pk;
        let mut cur_sig = self.root.signature;
        let mut eff_exp = self.root.expires_at_ms;
        let mut eff_budget = self.root.budget_micros;
        let mut eff_routes = self.root.routes.clone();
        let mut eff_ro = self.root.read_only_only;

        for caveat in &self.caveats {
            validate_narrowing(
                eff_exp,
                eff_budget,
                &eff_routes,
                eff_ro,
                caveat.expires_at_ms,
                caveat.budget_micros,
                &caveat.routes,
                caveat.read_only_only,
            )?;
            cur_jti = caveat.jti;
            cur_holder_pk = caveat.next_holder_pk;
            cur_sig = caveat.signature;
            eff_exp = eff_exp.min(caveat.expires_at_ms);
            eff_budget = min_budget_opt(eff_budget, caveat.budget_micros);
            eff_routes = caveat.routes.clone();
            eff_ro = eff_ro || caveat.read_only_only;
        }

        Ok((
            cur_jti,
            cur_holder_pk,
            cur_sig,
            eff_exp,
            eff_budget,
            eff_routes,
            eff_ro,
        ))
    }
}

/// Cryptographically verified lease authority. Only constructed by [`LeaseChain::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLease {
    root_lease_id: LeaseId,
    jti: LeaseId,
    holder_pk: PublicKeyBytes,
    expires_at_ms: u64,
    budget_micros: Option<u64>,
    routes: RouteScope,
    read_only_only: bool,
    needs: BTreeSet<String>,
    depth: usize,
    _seal: (),
}

impl VerifiedLease {
    #[must_use]
    pub const fn root_lease_id(&self) -> LeaseId {
        self.root_lease_id
    }

    #[must_use]
    pub const fn jti(&self) -> LeaseId {
        self.jti
    }

    #[must_use]
    pub const fn holder_pk(&self) -> PublicKeyBytes {
        self.holder_pk
    }

    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    #[must_use]
    pub const fn budget_micros(&self) -> Option<u64> {
        self.budget_micros
    }

    #[must_use]
    pub const fn routes(&self) -> &RouteScope {
        &self.routes
    }

    #[must_use]
    pub const fn read_only_only(&self) -> bool {
        self.read_only_only
    }

    #[must_use]
    pub const fn needs(&self) -> &BTreeSet<String> {
        &self.needs
    }

    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_narrowing(
    parent_exp: u64,
    parent_budget: Option<u64>,
    parent_routes: &RouteScope,
    parent_ro: bool,
    child_exp: u64,
    child_budget: Option<u64>,
    child_routes: &RouteScope,
    child_ro: bool,
) -> Result<(), LeaseError> {
    if child_exp > parent_exp {
        return Err(LeaseError::WideningAttempt);
    }
    if let Some(p_budget) = parent_budget {
        match child_budget {
            Some(c_budget) if c_budget <= p_budget => {}
            _ => return Err(LeaseError::WideningAttempt),
        }
    }
    if !child_routes.is_subset_of(parent_routes) {
        return Err(LeaseError::WideningAttempt);
    }
    if parent_ro && !child_ro {
        return Err(LeaseError::WideningAttempt);
    }
    Ok(())
}

fn parse_verifying_key(pk: &PublicKeyBytes) -> Result<VerifyingKey, LeaseError> {
    VerifyingKey::from_bytes(&pk.0).map_err(|_| LeaseError::MalformedPublicKey)
}

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn encode_route_scope(out: &mut Vec<u8>, scope: &RouteScope) {
    match scope {
        RouteScope::All => out.push(0),
        RouteScope::Only(routes) => {
            out.push(1);
            out.extend_from_slice(&(routes.len() as u64).to_le_bytes());
            for route in routes {
                let bytes = route.as_str().as_bytes();
                out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
    }
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    out.extend_from_slice(&(set.len() as u64).to_le_bytes());
    for item in set {
        let bytes = item.as_bytes();
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    }
}
