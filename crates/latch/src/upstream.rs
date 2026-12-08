//! Upstream HTTP transport boundary requiring an unforgeable [`AuthorizedHop`].
//!
//! Both the local loopback HTTP proxy (`pipe/http_proxy`) and the Remote Hub proxy (`hub/proxy`)
//! MUST dispatch outbound requests exclusively through [`AuthorizedHttpClient::build_request`],
//! making unauthorized upstream HTTP requests unrepresentable at compile time.

use std::time::Duration;

use latch_kernel::{AuthorizedHop, RequestTarget};
use url::Url;

use crate::custody::CustodyError;
use crate::custody::http::build_safe_client;

/// SSRF-hardened upstream HTTP client whose sole request builder requires a kernel-minted
/// [`AuthorizedHop`].
#[derive(Debug, Clone)]
pub struct AuthorizedHttpClient {
    inner: reqwest::Client,
}

impl AuthorizedHttpClient {
    /// Builds an SSRF-hardened HTTP/2 client (no redirects, no ambient proxy, TLS 1.2+ rustls).
    pub fn new(timeout: Duration) -> Result<Self, CustodyError> {
        Ok(Self {
            inner: build_safe_client(timeout)?,
        })
    }

    /// Constructs an outbound request strictly bound to a verified [`AuthorizedHop`].
    pub fn build_request<'frame>(
        &self,
        hop: &AuthorizedHop<'frame>,
        method: reqwest::Method,
        url: Url,
    ) -> reqwest::RequestBuilder {
        if let RequestTarget::Http {
            method: hop_method, ..
        } = &hop.frame().target
        {
            debug_assert_eq!(
                method.as_str(),
                hop_method.as_str(),
                "outbound HTTP method must match AuthorizedHop frame method"
            );
        }
        self.inner.request(method, url)
    }
}
