//! Upstream transport boundary requiring an unforgeable [`AuthorizedHop`].

use latch_kernel::{AuthorizedHop, LeaseId};
use thiserror::Error;

/// Receipt returned after an authorized hop is accepted by an upstream transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamReceipt {
    pub lease_id: LeaseId,
    pub request_digest: [u8; 32],
    pub route: String,
}

/// Upstream send errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpstreamError {
    #[error("upstream transport not connected yet (implemented in M1/M2)")]
    NotConnected,
}

/// Transport boundary enforcing that no outbound request can be dispatched
/// without a kernel-minted [`AuthorizedHop`].
pub trait UpstreamClient {
    fn send<'frame>(&self, hop: AuthorizedHop<'frame>) -> Result<UpstreamReceipt, UpstreamError>;
}

/// Deterministic in-memory dry-run client used for M0 boundary verification.
#[derive(Debug, Default)]
pub struct DryRunUpstreamClient;

impl UpstreamClient for DryRunUpstreamClient {
    fn send<'frame>(&self, hop: AuthorizedHop<'frame>) -> Result<UpstreamReceipt, UpstreamError> {
        Ok(UpstreamReceipt {
            lease_id: hop.lease_id(),
            request_digest: hop.request_digest(),
            route: hop.frame().target.route().as_str().to_owned(),
        })
    }
}
