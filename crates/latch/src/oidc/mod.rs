//! Latch as an OIDC issuer for cloud workload identity federation.
//!
//! Latch signs short ES256 tokens that a cloud provider (AWS STS first)
//! exchanges for short-lived credentials, so no cloud key is stored anywhere.
//! Discovery and the JWKS are written as static files for a public HTTPS
//! host; they are never served from the Hub's private port. Tokens never
//! leave latch: there is no command or endpoint that exports one.

mod exchange;
mod issuer;
mod key;
#[cfg(test)]
pub(crate) mod mock_s3;
#[cfg(test)]
pub(crate) mod mock_sts;
mod route;
mod sigv4;
pub(crate) mod store;
mod sts_xml;
mod trust;

pub use exchange::{
    AWS_SESSION_SECS, AwsCredentials, Credentials, Exchanger, LeaseContext, Provider, Subject,
    Target, sts_endpoint, validate_region,
};
pub use issuer::{
    CLOCK_SKEW_SECS, GrantRecord, Issuer, KeyState, MAX_NAME_LEN, TOKEN_TTL_SECS, TokenRequest,
    validate_audience, validate_issuer_url, validate_name,
};
pub use key::{IssuerKey, KeyBackend, SIGNATURE_LEN};
pub use route::{AuthHeader, OidcRoute, OidcUpstreamConfig, lease_context, sign_aws};
pub use sigv4::{
    Destination, HeldErrorBody, SignedRequest, UnsignedRequest, keep_s3_response_header, prepare,
    s3_error_body, validate_destination,
};
pub use store::IssuerLock;
pub use trust::{REVOKE_POLICY_NAME, RoleArn, aws_revoke_sessions_policy, aws_trust_policy};

use thiserror::Error;

use crate::custody::CustodyError;

/// Why an issuer operation failed.
#[derive(Debug, Error)]
pub enum OidcError {
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("issuer state is corrupt: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Custody(#[from] CustodyError),
    #[error("{0}")]
    Key(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Rotation(String),
    #[error("no OIDC issuer here yet; run `oidc init` first")]
    NotInitialized,
    #[error("an OIDC issuer already exists here")]
    AlreadyInitialized,
    #[error("{0}")]
    Exchange(String),
    #[error("the lease was revoked")]
    Revoked,
}
