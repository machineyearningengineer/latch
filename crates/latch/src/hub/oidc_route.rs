//! Hub routes whose upstream credential comes from an OIDC exchange.
//!
//! A route either exchanges latch's own token (`grant`) or, for the older GCP
//! form, a workload token from the Hub's environment. Either way the result
//! is cached per lease and dropped on revoke, and the route never also
//! carries a stored secret: OIDC wins only when nothing else is configured.

use latch_kernel::{RouteScope, VerifiedLease};

use crate::custody::http::build_safe_client;
use crate::custody::oauth::now_unix_ms;
use crate::hub::config::{HubRouteConfig, OidcUpstreamConfig};
use crate::hub::state::HubState;
use crate::oidc::{Credentials, LeaseContext, OidcError, Provider, Subject, Target, sts_endpoint};
use crate::store::{AccountRow, Store};

type AuthHeader = (http::HeaderName, http::HeaderValue);

/// The lease an upstream request acts for, as the exchange needs it.
#[must_use]
pub fn lease_context(
    lease: &VerifiedLease,
    lineage: &[[u8; 16]],
    hop_lease: [u8; 16],
) -> LeaseContext {
    let scope = match lease.routes() {
        RouteScope::All => "*".to_owned(),
        RouteScope::Only(keys) => keys
            .iter()
            .map(latch_kernel::RouteKey::as_str)
            .collect::<Vec<_>>()
            .join(","),
    };
    LeaseContext {
        lease_id: hop_lease,
        root_id: lease.root_lease_id().0,
        lineage: lineage.to_vec(),
        expires_at_ms: lease.expires_at_ms(),
        scope,
    }
}

impl HubState {
    /// The auth header for an OIDC route, or why there is none.
    pub(super) async fn oidc_upstream_auth(
        &self,
        route: &HubRouteConfig,
        cfg: &OidcUpstreamConfig,
        account: Option<&AccountRow>,
        lease: &LeaseContext,
    ) -> Result<Option<AuthHeader>, String> {
        if let Some(acct) = account
            && (acct.parsed_kind() == Some(crate::config::RouteKind::Oauth2)
                || Store::open(&self.db_path)
                    .and_then(|s| s.get_secret(acct.id))
                    .map_err(|e| e.to_string())?
                    .is_some())
        {
            return Err(format!(
                "route '{}' has both OIDC and a stored secret; remove one",
                route.key
            ));
        }
        let header = route.auth_header.as_deref().unwrap_or("authorization");
        let name = http::HeaderName::from_bytes(header.as_bytes())
            .map_err(|_| "invalid auth_header".to_owned())?;
        let prefix = route.auth_prefix.as_deref().unwrap_or("Bearer ");

        let subject = match (cfg.grant.as_deref(), cfg.subject_token_env.as_deref()) {
            (Some(grant), None) => Subject::Grant(grant),
            (None, Some(env)) => Subject::Env(env),
            _ => {
                return Err(format!(
                    "route '{}': set grant or subject_token_env",
                    route.key
                ));
            }
        };
        let provider = Provider::parse(&cfg.provider).map_err(|e| e.to_string())?;
        if provider == Provider::Aws {
            return Err(format!(
                "route '{}' needs AWS request signing, which this build does not have yet",
                route.key
            ));
        }
        let endpoint = sts_endpoint(
            provider,
            cfg.region.as_deref(),
            cfg.token_endpoint.as_deref(),
            route.allow_loopback,
        )
        .map_err(|e| e.to_string())?;
        let target = Target {
            provider,
            subject,
            audience: &cfg.audience,
            role_arn: cfg.role_arn.as_deref(),
            endpoint,
            allow_loopback: route.allow_loopback,
        };
        let client =
            build_safe_client(std::time::Duration::from_secs(30)).map_err(|e| e.to_string())?;
        let revoked = || {
            lease
                .lineage
                .iter()
                .chain([&lease.lease_id])
                .any(|id| self.is_lease_revoked(lease.root_id, *id))
        };
        let now = u64::try_from(now_unix_ms()).unwrap_or(0);
        let credentials = self
            .oidc
            .credentials(&self.master_key, &client, lease, &target, &revoked, now)
            .await
            .map_err(|e: OidcError| e.to_string())?;
        match credentials.as_ref() {
            Credentials::Bearer(token) => bearer(name, prefix, token).map(Some),
            Credentials::Aws(_) => Err("AWS credentials need request signing".to_owned()),
        }
    }
}

fn bearer(name: http::HeaderName, prefix: &str, token: &str) -> Result<AuthHeader, String> {
    let mut value = http::HeaderValue::from_str(&format!("{prefix}{token}"))
        .map_err(|_| "invalid header value".to_owned())?;
    value.set_sensitive(true);
    Ok((name, value))
}

#[cfg(test)]
#[path = "oidc_route_tests.rs"]
mod tests;
