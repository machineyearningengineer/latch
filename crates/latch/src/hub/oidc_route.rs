//! Hub routes whose upstream credential comes from an OIDC exchange.
//!
//! A route either exchanges latch's own token (`grant`) or, for the older GCP
//! form, a workload token from the Hub's environment. Either way the result
//! is cached per lease and dropped on revoke, and the route never also
//! carries a stored secret: OIDC wins only when nothing else is configured.
//! AWS routes get no header: each request is signed (SigV4) with the lease's
//! credentials over the exact bytes sent.

use http::StatusCode;
use latch_kernel::{HttpMethod, RouteScope, VerifiedLease};

use crate::custody::http::build_safe_client;
use crate::custody::oauth::now_unix_ms;
use crate::hub::config::{HubRouteConfig, OidcUpstreamConfig};
use crate::hub::state::HubState;
use crate::oidc::{
    Credentials, Destination, LeaseContext, OidcError, Provider, SignedRequest, Subject, Target,
    prepare, sts_endpoint,
};
use crate::pipe::http_proxy::ProxyBody;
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
    /// The auth header for a bearer (GCP) OIDC route, or why there is none.
    pub(super) async fn oidc_upstream_auth(
        &self,
        route: &HubRouteConfig,
        cfg: &OidcUpstreamConfig,
        account: Option<&AccountRow>,
        lease: &LeaseContext,
    ) -> Result<Option<AuthHeader>, String> {
        let header = route.auth_header.as_deref().unwrap_or("authorization");
        let name = http::HeaderName::from_bytes(header.as_bytes())
            .map_err(|_| "invalid auth_header".to_owned())?;
        let prefix = route.auth_prefix.as_deref().unwrap_or("Bearer ");
        if Provider::parse(&cfg.provider).ok() == Some(Provider::Aws) {
            return Err(aws_header_refusal(route));
        }
        match self
            .oidc_credentials(route, cfg, account, lease)
            .await?
            .as_ref()
        {
            Credentials::Bearer(token) => bearer(name, prefix, token).map(Some),
            Credentials::Aws(_) => Err(aws_header_refusal(route)),
        }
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
        caller: &http::HeaderMap,
        body: &[u8],
    ) -> Result<Option<SignedRequest>, (StatusCode, String)> {
        let Some(cfg) = route.oidc_exchange.as_ref() else {
            return Ok(None);
        };
        if Provider::parse(&cfg.provider).ok() != Some(Provider::Aws) {
            return Ok(None);
        }
        let base = url::Url::parse(&route.url)
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("route url: {e}")))?;
        let region = cfg.region.as_deref().ok_or_else(|| {
            (
                StatusCode::BAD_GATEWAY,
                "aws routes need a region".to_owned(),
            )
        })?;
        // Check the request before exchanging, so a refusal never costs a
        // role session.
        let unsigned = prepare(
            Destination {
                base: &base,
                region,
            },
            method,
            raw_path,
            raw_query,
            caller.iter().map(|(k, v)| (k.as_str(), v.as_bytes())),
        )
        .map_err(|e| (StatusCode::FORBIDDEN, e))?;
        let credentials = self
            .oidc_credentials(route, cfg, account, lease)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
        let Credentials::Aws(aws) = credentials.as_ref() else {
            return Err((
                StatusCode::BAD_GATEWAY,
                "expected AWS credentials".to_owned(),
            ));
        };
        let now = u64::try_from(now_unix_ms()).unwrap_or(0) / 1_000;
        unsigned
            .sign(body, aws, now)
            .map(Some)
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))
    }

    /// This lease's credentials for an OIDC route, exchanged or cached.
    async fn oidc_credentials(
        &self,
        route: &HubRouteConfig,
        cfg: &OidcUpstreamConfig,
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
                route.key
            ));
        }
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
        self.oidc
            .credentials(&self.master_key, &client, lease, &target, &revoked, now)
            .await
            .map_err(|e: OidcError| e.to_string())
    }
}

fn bearer(name: http::HeaderName, prefix: &str, token: &str) -> Result<AuthHeader, String> {
    let mut value = http::HeaderValue::from_str(&format!("{prefix}{token}"))
        .map_err(|_| "invalid header value".to_owned())?;
    value.set_sensitive(true);
    Ok((name, value))
}

fn aws_header_refusal(route: &HubRouteConfig) -> String {
    format!(
        "route '{}' is an AWS route; its requests are signed, not given a header",
        route.key
    )
}

/// An S3 error with its status and code only; at most 64 KiB is read.
pub(super) async fn s3_error(
    status: StatusCode,
    mut resp: reqwest::Response,
) -> http::Response<ProxyBody> {
    let mut body = Vec::new();
    while body.len() < 64 * 1024 {
        match resp.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    http::Response::builder()
        .status(status)
        .header("content-type", "application/xml")
        .body(ProxyBody::full(bytes::Bytes::from(
            crate::oidc::s3_error_body(&body),
        )))
        .unwrap_or_else(|_| super::proxy::json_error(status, "S3 error"))
}

#[cfg(test)]
#[path = "oidc_route_tests.rs"]
mod tests;
