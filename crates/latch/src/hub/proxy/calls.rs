//! Tool calls a device sends through the Hub as plain requests.

use http::StatusCode;
use latch_kernel::{AuthorizedHop, RequestTarget, RouteKey, VerifiedLease};
use tokio::sync::watch;

use super::revoke::wait_hub_revoked;
use crate::hub::config::HubRouteConfig;
use crate::hub::obo::{ResolvedIdentity, resolve_account_for_identity};
use crate::hub::state::HubState;
use crate::hub::{push_url, tool_rules};
use crate::pipe::http_proxy::helpers::wait_ended;
use crate::pipe::renewing::Rejected;
use crate::pipe::tool_calls::{Caller, Carrier, Refused, ToolCall, Upstream};
use crate::store::Store;
use crate::upstream::join_url;

/// Who sends a request through the Hub, and to which route.
pub(super) struct Sender<'a> {
    pub(super) state: &'a HubState,
    pub(super) lease: &'a VerifiedLease,
    pub(super) lineage: &'a [[u8; 16]],
    pub(super) who: &'a ResolvedIdentity,
    pub(super) route: &'a RouteKey,
    pub(super) route_cfg: &'a HubRouteConfig,
}

impl Sender<'_> {
    pub(super) fn caller(&self) -> Caller<'_> {
        Caller {
            lease: self.lease,
            policy: &self.who.principal_policy,
            obo: self.who.obo_policy.as_ref(),
            route: self.route,
            on_hub: true,
        }
    }

    /// The call in a request, if it is one.
    pub(super) fn read(&self, request: &Carrier<'_>) -> Result<Option<ToolCall>, Refused> {
        // What can't be sent is refused before anyone is asked to approve it.
        join_url(self.route.as_str(), &self.route_cfg.url, "/", request.query)?;
        let (rules, care) = (
            self.route_cfg.tool_rules(),
            tool_rules::care(self.route_cfg),
        );
        let call = self.caller().read(request, Some(&rules), care)?;
        if call.is_some() {
            tool_rules::check_known(self.route_cfg)?;
        }
        Ok(call)
    }

    /// Judges the call that an authorized request carries, unless the lease ends first, and says
    /// what to do if the server rejects it.
    pub(super) async fn judge(
        &self,
        hop: &AuthorizedHop<'_>,
        call: &ToolCall,
    ) -> Result<Rejected, Refused> {
        let state = self.state;
        let judged = async {
            let to = self.upstream(hop, None).await?;
            let renew = |login: Vec<u8>| async move { self.upstream(hop, Some(&login)).await };
            let (tools, renewed) = state.tool_lists.read(to, renew).await?;
            let (rules, ungated) = (self.route_cfg.tool_rules(), &state.gates.ungated);
            self.caller().judge(call, &rules, ungated, &tools)?;
            Ok(Rejected::for_call(renewed))
        };
        let mut epoch: watch::Receiver<u64> = state.revoke_epoch_tx.subscribe();
        let root = self.lease.root_lease_id().0;
        let revoked = wait_hub_revoked(state, &mut epoch, root, self.lineage);
        tokio::select! {
            biased;
            why = wait_ended(revoked, self.lease.expires_at_ms()) => {
                Err((StatusCode::FORBIDDEN, why.to_owned()))
            }
            out = judged => out,
        }
    }

    async fn upstream(
        &self,
        hop: &AuthorizedHop<'_>,
        rejected: Option<&[u8]>,
    ) -> Result<Upstream<'_>, Refused> {
        let (state, route_cfg, key) = (self.state, self.route_cfg, self.route.as_str());
        let path = match &hop.frame().target {
            RequestTarget::Http { path, .. } => path.as_str(),
            RequestTarget::McpTool { .. } => "/",
        };
        let url = join_url(key, &route_cfg.url, path, hop.frame().query)?;
        if let Some(oidc) = &route_cfg.oidc_exchange
            && oidc.signs_requests()
        {
            return Err(Upstream::signed());
        }
        let account = Store::open(&state.db_path)
            .and_then(|store| {
                resolve_account_for_identity(&store, self.who, state.hub_owner_id, key)
            })
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let lease = crate::oidc::lease_context(self.lease, self.lineage, self.lease.jti().0);
        let auth = state
            .resolve_upstream_auth(route_cfg, account.as_ref(), &lease, rejected)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
        push_url::check_unchanged(state, route_cfg)
            .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        Ok(Upstream {
            route: key,
            client: &state.client,
            url,
            auth,
            allow_loopback: route_cfg.allow_loopback,
        })
    }
}
