//! Pure functional policy, canonicalization, and lease-verification core.
//!
//! Zero network, filesystem, process, or async runtime code is permitted inside
//! this crate (mechanically enforced by `cargo xtask gate`).

#![deny(clippy::indexing_slicing)]

pub mod argument;
pub mod brand;
pub mod browser;
pub mod canonical;
pub mod hop;
pub mod lease;
pub mod lease_codec;
pub mod money;
pub mod policy;
pub mod request;

pub use argument::{
    ArgumentCheck, ArgumentPattern, ArgumentPatternError, ArgumentRule, ArgumentValue,
    ArgumentViolation, query_name_readings,
};
pub use canonical::{CanonicalError, CanonicalPath, HttpMethod, RouteKey, ToolId, ToolName};
pub use hop::{ApprovalProof, AuthorizeError, AuthorizedHop, RequestFrame, authorize_hop};
pub use lease::{
    ALG_ED25519_V1, CaveatBlock, CaveatSpec, LeaseChain, LeaseError, LeaseId, MAX_CHAIN_DEPTH,
    PublicKeyBytes, RootGrant, RootGrantSpec, RouteScope, SignatureBytes, VerifiedLease,
};
pub use lease_codec::{WireCodecError, decode_lease_chain, encode_lease_chain};
pub use money::{
    CurrencyCode, MICROS_PER_UNIT, MoneyAmount, MoneyError, ensure_currency_matches,
    format_money_micros, parse_money_micros,
};
pub use policy::{
    DecisionReason, EvalContext, Evaluation, MethodMatcher, Policy, PolicyLayer, PolicyRule,
    RequestTarget, RouteMatcher, RuleMatcher, ToolAnnotations, ToolMatcher, Verdict,
    min_budget_opt, narrow_by_arguments,
};
pub use request::{
    AllowedHeaders, QueryParam, RawPath, RawQuery, RequestError, UpstreamHost, UpstreamRequest,
    is_stripped_header,
};
