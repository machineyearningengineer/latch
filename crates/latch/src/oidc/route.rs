//! A route's OIDC settings and the exchange behind them, shared by the Hub
//! and a laptop-only latch so both forward the same way.
//!
//! A route exchanges latch's own token (`grant`) or, for the older GCP form,
//! a workload token from the environment. GCP routes get a bearer header.
//! AWS routes get no header: each request is signed (SigV4) with the lease's
//! credentials over the exact bytes sent, and checked before any exchange so
//! a refused request never costs a role session.

use std::sync::Arc;

use http::StatusCode;
use latch_kernel::{HttpMethod, RouteScope, VerifiedLease};
use serde::{Deserialize, Serialize};

use super::{
    Credentials, Destination, Exchanger, LeaseContext, OidcError, Provider, RoleArn, SignedRequest,
    Subject, Target, UnsignedRequest, prepare, sts_endpoint, validate_destination, validate_name,
};
use crate::clock::{Clock as _, SystemClock};
use crate::crypto::MasterKey;
use crate::safe_http::build_safe_client;

/// A header to set on the upstream request.
pub type AuthHeader = (http::HeaderName, http::HeaderValue);

/// Cloud credentials for a route from an OIDC exchange (`aws` or `gcp`).
///
/// With `grant`, latch signs the token itself as that grant. Without it (GCP
/// only, the older form) the token comes from `subject_token_env`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcUpstreamConfig {
    pub provider: String,
    /// Defaults to the provider's STS. Any other value must name the same
    /// endpoint, or a loopback mock on a route that allows loopback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    pub audience: String,
    #[serde(default)]
    pub role_arn: Option<String>,
    #[serde(default)]
    pub subject_token_env: Option<String>,
    /// Stable grant name for latch-signed tokens (`sub` is built from it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// AWS region for a regional STS endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl OidcUpstreamConfig {
    /// Whether requests are signed rather than given a header.
    pub(crate) fn signs_requests(&self) -> bool {
        Provider::parse(&self.provider).ok() == Some(Provider::Aws)
    }
}

/// One route's OIDC settings with the route fields they depend on.
#[derive(Debug, Clone, Copy)]
pub struct OidcRoute<'a> {
    pub key: &'a str,
    pub url: &'a str,
    pub allow_loopback: bool,
    pub cfg: &'a OidcUpstreamConfig,
}

impl OidcRoute<'_> {
    /// Checks the settings and the destination, on both GCP forms. Run at
    /// config load and again before each exchange, so a route url changed
    /// later never receives the credential. Loopback destinations must be
    /// numeric (`127.0.0.1`, `[::1]`): `localhost` is refused.
    pub fn validate(&self) -> Result<(), String> {
        let route = self.key;
        let cfg = self.cfg;
        let bad = |why: &str| Err(format!("route '{route}': {why}"));
        let provider =
            Provider::parse(&cfg.provider).map_err(|e| format!("route '{route}': {e}"))?;
        if cfg.audience.trim().is_empty() {
            return bad("oidc_exchange needs an audience");
        }
        match (
            provider,
            cfg.grant.as_deref(),
            cfg.subject_token_env.as_deref(),
        ) {
            (_, Some(_), Some(_)) => return bad("set grant or subject_token_env, not both"),
            (_, Some(grant), None) => {
                validate_name(grant).map_err(|e| format!("route '{route}': grant {e}"))?;
            }
            (Provider::Gcp, None, Some(_)) => {}
            (Provider::Aws, None, _) => {
                return bad("aws oidc_exchange needs a grant; latch signs the token");
            }
            (Provider::Gcp, None, None) => {
                return bad("gcp oidc_exchange needs a grant or subject_token_env");
            }
        }
        if provider == Provider::Aws {
            // The role is checked before any token is signed or a grant
            // name is reserved for it.
            let role = cfg.role_arn.as_deref().unwrap_or_default();
            let parsed =
                RoleArn::parse(role).map_err(|e| format!("route '{route}': role_arn: {e}"))?;
            if parsed.partition == "aws-cn" {
                return bad("aws-cn roles are not supported; latch signs only for amazonaws.com");
            }
            // STS in one partition never assumes a role in another.
            let region = cfg.region.as_deref().unwrap_or_default();
            if region.starts_with("cn-")
                || (parsed.partition == "aws-us-gov") != region.starts_with("us-gov-")
            {
                return bad(
                    "an aws-us-gov role needs a us-gov-* region, and an aws role any other",
                );
            }
        }
        sts_endpoint(
            provider,
            cfg.region.as_deref(),
            cfg.token_endpoint.as_deref(),
            self.allow_loopback,
        )
        .map_err(|e| format!("route '{route}': {e}"))?;
        match provider {
            Provider::Aws => {
                validate_destination(self.url, cfg.region.as_deref(), self.allow_loopback)
            }
            Provider::Gcp => validate_gcp_destination(self.url, self.allow_loopback),
        }
        .map_err(|e| format!("route '{route}': {e}"))
    }

    /// Whether requests on this route are signed rather than given a header.
    #[must_use]
    pub fn is_aws(&self) -> bool {
        self.cfg.signs_requests()
    }

    /// For an AWS route, the request checked and ready to sign; `None` for
    /// any other route. `raw_path` and `raw_query` are the caller's, as
    /// received. A refusal is a 403 and happens before any exchange.
    pub fn prepare_aws<'s>(
        &'s self,
        base: &'s url::Url,
        method: HttpMethod,
        raw_path: &str,
        raw_query: Option<&str>,
        caller: &latch_kernel::AllowedHeaders,
    ) -> Result<Option<UnsignedRequest<'s>>, (StatusCode, String)> {
        if !self.is_aws() {
            return Ok(None);
        }
        let region = self.cfg.region.as_deref().ok_or_else(|| {
            (
                StatusCode::BAD_GATEWAY,
                "aws routes need a region".to_owned(),
            )
        })?;
        prepare(
            Destination { base, region },
            method,
            raw_path,
            raw_query,
            caller.iter(),
        )
        .map(Some)
        .map_err(|e| (StatusCode::FORBIDDEN, e))
    }

    /// This lease's credentials for the route, exchanged or cached.
    /// `revoked` is asked before a cached value is used and after an exchange.
    pub async fn credentials(
        &self,
        exchanger: &Exchanger,
        master: &MasterKey,
        lease: &LeaseContext,
        revoked: &(dyn Fn() -> bool + Sync),
    ) -> Result<Arc<Credentials>, String> {
        self.validate()?;
        let cfg = self.cfg;
        let subject = match (cfg.grant.as_deref(), cfg.subject_token_env.as_deref()) {
            (Some(grant), None) => Subject::Grant(grant),
            (None, Some(env)) => Subject::Env(env),
            _ => {
                return Err(format!(
                    "route '{}': set grant or subject_token_env",
                    self.key
                ));
            }
        };
        let provider = Provider::parse(&cfg.provider).map_err(|e| e.to_string())?;
        let endpoint = sts_endpoint(
            provider,
            cfg.region.as_deref(),
            cfg.token_endpoint.as_deref(),
            self.allow_loopback,
        )
        .map_err(|e| e.to_string())?;
        let target = Target {
            route: self.key,
            provider,
            subject,
            audience: &cfg.audience,
            role_arn: cfg.role_arn.as_deref(),
            endpoint,
            allow_loopback: self.allow_loopback,
        };
        let client =
            build_safe_client(std::time::Duration::from_secs(30)).map_err(|e| e.to_string())?;
        let now = u64::try_from(SystemClock.now_ms()).unwrap_or(0);
        exchanger
            .credentials(master, &client, lease, &target, revoked, now)
            .await
            .map_err(|e: OidcError| e.to_string())
    }

    /// Refuses a header for an AWS route, whose requests are signed instead.
    /// Checked before any exchange.
    pub fn refuse_header(&self) -> Result<(), String> {
        if self.is_aws() {
            return Err(format!(
                "route '{}' is an AWS route; its requests are signed, not given a header",
                self.key
            ));
        }
        Ok(())
    }

    /// The header for a bearer (GCP) route. AWS routes never get one.
    pub fn header(
        &self,
        credentials: &Credentials,
        header: Option<&str>,
        prefix: Option<&str>,
    ) -> Result<AuthHeader, String> {
        self.refuse_header()?;
        let Credentials::Bearer(token) = credentials else {
            return Err("expected a bearer token".to_owned());
        };
        let name = http::HeaderName::from_bytes(header.unwrap_or("authorization").as_bytes())
            .map_err(|_| "invalid auth_header".to_owned())?;
        let prefix = prefix.unwrap_or("Bearer ");
        let mut value = http::HeaderValue::from_str(&format!("{prefix}{}", token.as_str()))
            .map_err(|_| "invalid header value".to_owned())?;
        value.set_sensitive(true);
        Ok((name, value))
    }
}

/// Destination limits for a GCP route that latch signs for: a Google API
/// host over HTTPS on the default port, or a loopback mock on an
/// `allow_loopback` route. The bearer token goes nowhere else.
fn validate_gcp_destination(url: &str, allow_loopback: bool) -> Result<(), String> {
    let u = url::Url::parse(url).map_err(|e| format!("route url: {e}"))?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("route url must be a plain origin and path".to_owned());
    }
    let loopback = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    if allow_loopback && loopback && matches!(u.scheme(), "https" | "http") {
        return Ok(());
    }
    let google = u.host_str().and_then(|h| h.strip_suffix(".googleapis.com"));
    let google = google.is_some_and(|name| {
        !name.is_empty()
            && name
                .split('.')
                .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    });
    if u.scheme() != "https" || u.port().is_some() || !google {
        return Err("gcp route url must be https://<service>.googleapis.com".to_owned());
    }
    Ok(())
}

/// Signs a prepared AWS request with `credentials` over `body`, the exact
/// bytes that will be sent.
pub fn sign_aws(
    unsigned: UnsignedRequest<'_>,
    credentials: &Credentials,
    body: &[u8],
) -> Result<SignedRequest, (StatusCode, String)> {
    let Credentials::Aws(aws) = credentials else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "expected AWS credentials".to_owned(),
        ));
    };
    let now = u64::try_from(SystemClock.now_ms()).unwrap_or(0) / 1_000;
    unsigned
        .sign(body, aws, now)
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))
}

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
