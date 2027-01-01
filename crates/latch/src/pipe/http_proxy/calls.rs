//! Tool calls a program sends through the laptop's proxy as plain requests.

use http::StatusCode;
use latch_kernel::{
    AllowedHeaders, AuthorizedHop, CanonicalPath, HttpMethod, RequestTarget, RouteKey,
};

use super::helpers::{load_route_auth_header, unless_ended};
use super::leases::{ActiveLease, HttpProxyState};
use super::oidc;
use crate::config::{RouteConfig, UserConfig};
use crate::pipe::tool_calls::{Caller, Care, Carrier, Refused, ToolCall, Upstream};
use crate::upstream::join_url;

pub(super) fn caller<'a>(lease: &'a ActiveLease, route: &'a RouteKey) -> Caller<'a> {
    Caller {
        lease: &lease.verified,
        policy: &lease.policy,
        obo: None,
        route,
        on_hub: false,
    }
}

/// The call in a request, if it is one. `cfg` is this laptop's, or none if the request goes to a
/// Hub: that one knows the route and its rules, so only the lease's hold here.
pub(super) fn read(
    lease: &ActiveLease,
    route: &RouteKey,
    cfg: Option<&UserConfig>,
    request: &Carrier<'_>,
) -> Result<Option<ToolCall>, Refused> {
    let caller = caller(lease, route);
    let named = lease.tool_routes.contains(route);
    let Some(cfg) = cfg else {
        let care = if named { Care::Strict } else { Care::Plain };
        return caller.read(request, None, care);
    };
    // Without the route nothing is sent, whatever this is.
    let Some(route_cfg) = cfg.routes.get(route.as_str()) else {
        return Ok(None);
    };
    let rules = route_cfg.tool_rules();
    let care = if named || rules.name_tools() || route_cfg.is_mcp() {
        Care::Strict
    } else {
        Care::Plain
    };
    caller.read(request, Some(&rules), care)
}

/// Judges the call that an authorized request to this laptop's own route carries.
pub(super) async fn judge(
    state: &HttpProxyState,
    lease: &ActiveLease,
    cfg: &UserConfig,
    hop: &AuthorizedHop<'_>,
    call: &ToolCall,
) -> Result<(), Refused> {
    let RequestTarget::Http { route, path, .. } = &hop.frame().target else {
        return Ok(());
    };
    let Some(route_cfg) = cfg.routes.get(route.as_str()) else {
        return Ok(());
    };
    let judged = async {
        let to = upstream(
            state,
            lease,
            cfg,
            route_cfg,
            (route, path, hop.frame().query),
        )
        .await?;
        let (rules, ungated) = (route_cfg.tool_rules(), &state.gates.ungated);
        let caller = caller(lease, route);
        caller
            .judge(call, &rules, ungated, &state.tool_lists, &to)
            .await
    };
    let expires = lease.verified.expires_at_ms();
    unless_ended(&mut lease.revoke_rx.clone(), expires, judged)
        .await
        .map_err(|why| (StatusCode::FORBIDDEN, why.to_owned()))?
}

async fn upstream<'s>(
    state: &'s HttpProxyState,
    lease: &ActiveLease,
    cfg: &UserConfig,
    route_cfg: &RouteConfig,
    (route, path, query): (&'s RouteKey, &CanonicalPath, Option<&str>),
) -> Result<Upstream<'s>, Refused> {
    let (route, path) = (route.as_str(), path.as_str());
    let base = route_cfg.url.as_deref().unwrap_or_default();
    let url = join_url(route, base, path, query).map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    if let Some(oidc) = cfg.oidc_exchange.get(route)
        && oidc.signs_requests()
    {
        return Err(Upstream::signed());
    }
    let listing = oidc::OidcRequest {
        method: HttpMethod::Post,
        raw_path: path,
        raw_query: query,
        headers: &AllowedHeaders::empty(),
        body: b"",
    };
    let auth = match oidc::oidc_auth(state, lease, cfg, route, route_cfg, &listing).await? {
        oidc::OidcAuth::Header(header) => Some(header),
        oidc::OidcAuth::Signed(_) => return Err(Upstream::signed()),
        oidc::OidcAuth::None => load_route_auth_header(state, route, route_cfg)
            .await
            .map_err(|e| (StatusCode::UNAUTHORIZED, e))?,
    };
    Ok(Upstream {
        route,
        client: &state.client,
        url,
        auth,
        allow_loopback: route_cfg.allows_loopback(),
    })
}
