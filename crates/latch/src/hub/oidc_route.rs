//! Hub routes whose upstream credential comes from an OIDC exchange.
//!
//! A route either exchanges latch's own token (`grant`) or, for the older GCP
//! form, a workload token from the Hub's environment. Either way the result
//! is cached per lease and dropped on revoke, and the route never also
//! carries a stored secret: OIDC wins only when nothing else is configured.
//! The exchange and signing themselves live in [`crate::oidc::OidcRoute`].

use http::StatusCode;
use latch_kernel::HttpMethod;

use crate::hub::config::{HubRouteConfig, OidcUpstreamConfig};
use crate::hub::state::HubState;
use crate::oidc::{AuthHeader, Credentials, LeaseContext, OidcRoute, SignedRequest, sign_aws};
use crate::store::{AccountRow, Store};

fn oidc_route<'a>(route: &'a HubRouteConfig, cfg: &'a OidcUpstreamConfig) -> OidcRoute<'a> {
    OidcRoute {
        key: &route.key,
        url: &route.url,
        allow_loopback: route.allow_loopback,
        cfg,
    }
}

impl HubState {
    /// The auth header for a bearer (GCP) OIDC route, or why there is none.
    pub(super) async fn oidc_upstream_auth(
        &self,
        route: &HubRouteConfig,
        cfg: &OidcUpstreamConfig,
        account: Option<&AccountRow>,
        lease: &LeaseContext,
    ) -> Result<Option<AuthHeader>, String> {
        let oidc = oidc_route(route, cfg);
        oidc.refuse_header()?;
        let credentials = self.oidc_credentials(oidc, account, lease).await?;
        oidc.header(
            &credentials,
            route.auth_header.as_deref(),
            route.auth_prefix.as_deref(),
        )
        .map(Some)
    }

    /// For an AWS OIDC route, the request to send, signed with this lease's
    /// credentials; `None` for any other route. `Err` carries the status.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sign_aws_request(
        &self,
        route: &HubRouteConfig,
        account: Option<&AccountRow>,
        lease: &LeaseContext,
        method: HttpMethod,
        raw_path: &str,
        raw_query: Option<&str>,
        caller: &latch_kernel::AllowedHeaders,
        body: &[u8],
    ) -> Result<Option<SignedRequest>, (StatusCode, String)> {
        let Some(cfg) = route.oidc_exchange.as_ref() else {
            return Ok(None);
        };
        let oidc = oidc_route(route, cfg);
        let base = url::Url::parse(&route.url)
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("route url: {e}")))?;
        let Some(unsigned) = oidc.prepare_aws(&base, method, raw_path, raw_query, caller)? else {
            return Ok(None);
        };
        // Refused because the lease was revoked meanwhile: answered as every
        // other revoked request is, not as an upstream failure (#74).
        let credentials = self
            .oidc_credentials(oidc, account, lease)
            .await
            .map_err(|e| {
                if self.oidc_lease_revoked(lease) {
                    (StatusCode::FORBIDDEN, "lease revoked".to_owned())
                } else {
                    (StatusCode::BAD_GATEWAY, e)
                }
            })?;
        sign_aws(unsigned, &credentials, body).map(Some)
    }

    /// This lease's credentials for an OIDC route, exchanged or cached.
    async fn oidc_credentials(
        &self,
        oidc: OidcRoute<'_>,
        account: Option<&AccountRow>,
        lease: &LeaseContext,
    ) -> Result<std::sync::Arc<Credentials>, String> {
        if let Some(acct) = account
            && (acct.parsed_kind() == Some(crate::config::RouteKind::Oauth2)
                || Store::open(&self.db_path)
                    .and_then(|s| s.get_secret(acct.id))
                    .map_err(|e| e.to_string())?
                    .is_some())
        {
            return Err(format!(
                "route '{}' has both OIDC and a stored secret; remove one",
                oidc.key
            ));
        }
        let revoked = || self.oidc_lease_revoked(lease);
        oidc.credentials(&self.oidc, &self.master_key, lease, &revoked)
            .await
    }

    /// Whether `lease` or any lease above it is revoked.
    fn oidc_lease_revoked(&self, lease: &LeaseContext) -> bool {
        lease
            .lineage
            .iter()
            .chain([&lease.lease_id])
            .any(|id| self.is_lease_revoked(lease.root_id, *id))
    }
}

#[cfg(test)]
#[path = "oidc_route_tests.rs"]
mod tests;
