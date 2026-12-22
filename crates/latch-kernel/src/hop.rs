//! Unforgeable `AuthorizedHop<'frame>` typestate witness.
//!
//! Every outbound request in `crates/latch` must present an [`AuthorizedHop`]
//! minted exclusively by [`authorize_hop`].

use thiserror::Error;

use crate::lease::{LeaseId, VerifiedLease};
use crate::policy::{
    DecisionReason, EvalContext, Policy, RequestTarget, Verdict, min_budget_opt,
    narrow_by_arguments,
};
use crate::request::AllowedHeaders;

/// No headers: what [`RequestFrame::new`] binds for an HTTP target.
static NO_HEADERS: AllowedHeaders = AllowedHeaders::empty();

/// Canonical request frame bound to an [`AuthorizedHop`] for its lifetime.
///
/// For an HTTP target the frame also carries the exact query and the caller
/// headers that will be forwarded, and the digest binds both: an approval of
/// `GET /a?v=1` is not an approval of `GET /a?v=2`. Dispatch reads them back
/// from the hop ([`AuthorizedHop::frame`]), so what is approved is what is
/// sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFrame<'a> {
    pub target: RequestTarget,
    pub canonical_payload: &'a [u8],
    /// HTTP only: the query exactly as forwarded, without the `?`. `None`
    /// sends no `?`; `Some("")` sends a bare `?`.
    pub query: Option<&'a str>,
    /// HTTP only: the caller headers forwarded upstream.
    pub headers: &'a AllowedHeaders,
    /// The user a Hub request acts for, whose account it uses. Bound for
    /// every target when set.
    pub acting_for: Option<&'a str>,
}

impl<'a> RequestFrame<'a> {
    /// Constructs a canonical request frame. An HTTP target sent this way has
    /// no query and forwards no caller header.
    #[must_use]
    pub const fn new(target: RequestTarget, canonical_payload: &'a [u8]) -> Self {
        Self {
            target,
            canonical_payload,
            query: None,
            headers: &NO_HEADERS,
            acting_for: None,
        }
    }

    /// An HTTP frame that forwards `query` and `headers` exactly.
    #[must_use]
    pub const fn http(
        target: RequestTarget,
        query: Option<&'a str>,
        headers: &'a AllowedHeaders,
        canonical_payload: &'a [u8],
    ) -> Self {
        Self {
            target,
            canonical_payload,
            query,
            headers,
            acting_for: None,
        }
    }

    /// The same frame, sent on behalf of `user`: an approval of a
    /// request for one user is not an approval of it for another.
    #[must_use]
    pub const fn acting_for(mut self, user: Option<&'a str>) -> Self {
        self.acting_for = user;
        self
    }

    /// Computes the deterministic 32-byte BLAKE3 digest bound to `gates.request_digest`.
    ///
    /// HTTP frames use `latch-request-frame-v2`, which adds the query and the
    /// forwarded headers; MCP frames keep `v1`. Either ends with `acting_for`
    /// when it is set, and is unchanged when it is not. A gate opened under
    /// `v1` for an HTTP request therefore never matches a request after an
    /// upgrade: it fails closed and a new gate is opened.
    #[must_use]
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        match &self.target {
            RequestTarget::Http {
                route,
                method,
                path,
            } => {
                h.update(b"latch-request-frame-v2\0");
                h.update(&[1u8]);
                write_len_bytes(&mut h, route.as_str().as_bytes());
                write_len_bytes(&mut h, method.as_str().as_bytes());
                write_len_bytes(&mut h, path.as_str().as_bytes());
                if let Some(q) = self.query {
                    h.update(&[1u8]);
                    write_len_bytes(&mut h, q.as_bytes());
                } else {
                    h.update(&[0u8]);
                }
                h.update(&(self.headers.len() as u64).to_le_bytes());
                for (name, value) in self.headers.iter() {
                    write_len_bytes(&mut h, name.as_bytes());
                    write_len_bytes(&mut h, value);
                }
            }
            RequestTarget::McpTool {
                route,
                tool,
                annotations,
            } => {
                h.update(b"latch-request-frame-v1\0");
                h.update(&[2u8]);
                write_len_bytes(&mut h, route.as_str().as_bytes());
                write_len_bytes(&mut h, tool.as_str().as_bytes());
                h.update(&[
                    encode_opt_bool(annotations.read_only_hint),
                    encode_opt_bool(annotations.destructive_hint),
                ]);
            }
        }
        write_len_bytes(&mut h, self.canonical_payload);
        if let Some(user) = self.acting_for {
            write_len_bytes(&mut h, user.as_bytes());
        }
        *h.finalize().as_bytes()
    }
}

/// Proof that a single-use digest-bound gate approval was atomically consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalProof {
    pub gate_id: LeaseId,
    pub lease_id: LeaseId,
    pub request_digest: [u8; 32],
}

/// Why a hop was refused before any secret injection or network I/O occurred.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthorizeError {
    #[error("route is not permitted by lease scope")]
    RouteNotInLease,
    #[error("lease is restricted to read-only operations")]
    ReadOnlyViolation,
    #[error("required capability/need is not satisfied")]
    UnsatisfiedNeed,
    #[error("request requires single-use operator gate approval")]
    GateRequired { request_digest: [u8; 32] },
    #[error("gate approval proof does not match lease or canonical request digest")]
    InvalidApprovalProof,
    #[error("request denied by policy ({0:?})")]
    Denied(DecisionReason),
    #[error("argument '{argument}' is refused by rule '{rule}'")]
    ArgumentRefused { rule: String, argument: String },
    #[error("tool is hidden and denied by policy")]
    Hidden,
}

/// Unforgeable typestate witness proving a request frame passed lease, OBO,
/// policy, and (when required) digest-bound gate verification.
#[derive(Debug)]
pub struct AuthorizedHop<'frame> {
    frame: &'frame RequestFrame<'frame>,
    root_lease_id: LeaseId,
    lease_id: LeaseId,
    request_digest: [u8; 32],
    effective_budget_micros: Option<u64>,
    allow_unpriced: bool,
    approved_gate_id: Option<LeaseId>,
    _seal: (),
}

impl<'frame> AuthorizedHop<'frame> {
    #[must_use]
    pub const fn frame(&self) -> &'frame RequestFrame<'frame> {
        self.frame
    }

    #[must_use]
    pub const fn root_lease_id(&self) -> LeaseId {
        self.root_lease_id
    }

    #[must_use]
    pub const fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    #[must_use]
    pub const fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }

    #[must_use]
    pub const fn effective_budget_micros(&self) -> Option<u64> {
        self.effective_budget_micros
    }

    #[must_use]
    pub const fn allow_unpriced(&self) -> bool {
        self.allow_unpriced
    }

    #[must_use]
    pub const fn approved_gate_id(&self) -> Option<LeaseId> {
        self.approved_gate_id
    }
}

/// Pure authorization entry point — the sole constructor of [`AuthorizedHop`].
pub fn authorize_hop<'frame>(
    lease: &VerifiedLease,
    policy: &Policy,
    obo_user_policy: Option<&Policy>,
    frame: &'frame RequestFrame<'frame>,
    ctx: &EvalContext,
    approval: Option<&ApprovalProof>,
) -> Result<AuthorizedHop<'frame>, AuthorizeError> {
    if !lease.routes().contains(frame.target.route()) {
        return Err(AuthorizeError::RouteNotInLease);
    }

    if lease.read_only_only() && !frame.target.is_read_only() {
        return Err(AuthorizeError::ReadOnlyViolation);
    }

    for need in lease.needs() {
        if !ctx.satisfied_needs.contains(need) {
            return Err(AuthorizeError::UnsatisfiedNeed);
        }
    }

    let effective_policy = match obo_user_policy {
        Some(user_policy) => policy.intersect(user_policy),
        None => policy.clone(),
    };

    let evaluation = effective_policy.evaluate(&frame.target, ctx);
    let request_digest = frame.canonical_digest();
    let effective_budget_micros =
        min_budget_opt(lease.budget_micros(), effective_policy.max_budget_micros());

    // Before a gate opens or a proof is read: an approval never carries a call
    // that a rule refuses. A call already denied or hidden is not read, so its
    // error never names a rule.
    let broken = if evaluation.verdict < Verdict::Deny {
        effective_policy.argument_violation(frame)
    } else {
        None
    };
    let verdict = narrow_by_arguments(evaluation.verdict, broken.is_none());

    match verdict {
        Verdict::Allow => Ok(AuthorizedHop {
            frame,
            root_lease_id: lease.root_lease_id(),
            lease_id: lease.jti(),
            request_digest,
            effective_budget_micros,
            allow_unpriced: effective_policy.allow_unpriced(),
            approved_gate_id: None,
            _seal: (),
        }),
        Verdict::Gate => match approval {
            None => Err(AuthorizeError::GateRequired { request_digest }),
            Some(proof)
                if proof.lease_id == lease.jti() && proof.request_digest == request_digest =>
            {
                Ok(AuthorizedHop {
                    frame,
                    root_lease_id: lease.root_lease_id(),
                    lease_id: lease.jti(),
                    request_digest,
                    effective_budget_micros,
                    allow_unpriced: effective_policy.allow_unpriced(),
                    approved_gate_id: Some(proof.gate_id),
                    _seal: (),
                })
            }
            Some(_) => Err(AuthorizeError::InvalidApprovalProof),
        },
        Verdict::Deny => {
            if let Some(broken) = broken {
                Err(AuthorizeError::ArgumentRefused {
                    rule: broken.rule,
                    argument: broken.argument,
                })
            } else if evaluation.reason == DecisionReason::UnsatisfiedNeed {
                Err(AuthorizeError::UnsatisfiedNeed)
            } else {
                Err(AuthorizeError::Denied(evaluation.reason))
            }
        }
        Verdict::Hide => Err(AuthorizeError::Hidden),
    }
}

fn write_len_bytes(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

const fn encode_opt_bool(v: Option<bool>) -> u8 {
    match v {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    }
}
