//! OIDC routes on a laptop-only latch: the same exchange and signing as the
//! Hub (`crate::oidc::OidcRoute`), keyed to the local lease.

use http::StatusCode;
use latch_kernel::HttpMethod;

use super::HttpProxyState;
use super::leases::ActiveLease;
use crate::config::{RouteConfig, UserConfig};
use crate::oidc::{AuthHeader, OidcRoute, SignedRequest};
use crate::store::Store;

/// How an OIDC route authenticates one request.
pub(super) enum OidcAuth {
    /// Not an OIDC route.
    None,
    /// A GCP route: a bearer header.
    Header(AuthHeader),
    /// An AWS route: the signed request to send as is.
    Signed(SignedRequest),
}

/// The request in the form an OIDC route needs it.
pub(super) struct OidcRequest<'a> {
    pub method: HttpMethod,
    /// The caller's path and query, as received.
    pub raw_path: &'a str,
    pub raw_query: Option<&'a str>,
    /// The headers authorization bound, which are the ones signed.
    pub headers: &'a latch_kernel::AllowedHeaders,
    /// The exact bytes that will be sent.
    pub body: &'a [u8],
}

/// Authenticates `req` for `route` if the route has `[oidc_exchange.<route>]`.
/// AWS requests are checked before any exchange, so a refused one costs no
/// role session.
pub(super) async fn oidc_auth(
    state: &HttpProxyState,
    lease: &ActiveLease,
    cfg: &UserConfig,
    route: &str,
    route_cfg: &RouteConfig,
    req: &OidcRequest<'_>,
) -> Result<OidcAuth, (StatusCode, String)> {
    let Some(oidc) = cfg.oidc_exchange.get(route) else {
        return Ok(OidcAuth::None);
    };
    let bad_gateway = |e: String| (StatusCode::BAD_GATEWAY, e);
    let url = route_cfg.url.as_deref().unwrap_or_default();
    let oidc = OidcRoute {
        key: route,
        url,
        allow_loopback: route_cfg.allows_loopback(),
        cfg: oidc,
    };
    let base = url::Url::parse(url).map_err(|e| bad_gateway(format!("route url: {e}")))?;
    let unsigned = oidc.prepare_aws(&base, req.method, req.raw_path, req.raw_query, req.headers)?;

    // Precedence: OIDC, never alongside a stored secret.
    let store = Store::open(&state.paths.db_file).map_err(|e| bad_gateway(e.to_string()))?;
    let account = store
        .get_account(state.owner_id, route)
        .map_err(|e| bad_gateway(e.to_string()))?;
    if let Some(acct) = account
        && (acct.parsed_kind() == Some(crate::config::RouteKind::Oauth2)
            || store
                .get_secret(acct.id)
                .map_err(|e| bad_gateway(e.to_string()))?
                .is_some())
    {
        return Err(bad_gateway(format!(
            "route '{route}' has both OIDC and a stored secret; remove one"
        )));
    }

    let mut lineage = vec![lease.root_lease_id, lease.lease_id];
    lineage.dedup();
    let context = crate::oidc::lease_context(&lease.verified, &lineage, lease.lease_id);
    let revoke_rx = lease.revoke_rx.clone();
    let db = state.paths.db_file.clone();
    let ids = lineage.clone();
    let revoked = move || *revoke_rx.borrow() || revoked_in_store(&db, &ids);
    if revoked() {
        return Err((StatusCode::FORBIDDEN, "lease revoked".to_owned()));
    }
    // A refusal because the lease was revoked meanwhile answers as every
    // other revoked request does, not as an upstream failure (#74).
    // Raced against the lease's own signal, which `revoke_lease` sets as it
    // marks the lease: a revoke stops the exchange even before the purge.
    let mut signal = lease.revoke_rx.clone();
    let exchange = oidc.credentials(&state.oidc, &state.master_key, &context, &revoked);
    let credentials = tokio::select! {
        biased;
        () = super::helpers::wait_revoked(&mut signal) => {
            return Err((StatusCode::FORBIDDEN, "lease revoked".to_owned()));
        }
        c = exchange => c,
    }
    .map_err(|e| {
        if revoked() {
            (StatusCode::FORBIDDEN, "lease revoked".to_owned())
        } else {
            bad_gateway(e)
        }
    })?;
    match unsigned {
        Some(unsigned) => {
            crate::oidc::sign_aws(unsigned, &credentials, req.body).map(OidcAuth::Signed)
        }
        None => oidc
            .header(&credentials, None, None)
            .map(OidcAuth::Header)
            .map_err(bad_gateway),
    }
}

/// Whether any of `ids` is revoked in the store. `latch revoke` records it
/// there when no daemon runs, and a `latch run` without one serves its own
/// proxy that never hears the signal. A store error counts as revoked.
fn revoked_in_store(db: &std::path::Path, ids: &[[u8; 16]]) -> bool {
    let Ok(store) = Store::open(db) else {
        return true;
    };
    ids.iter().any(|id| match store.get_lease(*id) {
        Ok(row) => row.is_some_and(|r| r.revoked_at_ms.is_some()),
        Err(_) => true,
    })
}
