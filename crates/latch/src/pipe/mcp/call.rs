//! Authorizes one MCP `tools/call` under a local lease and dispatches it.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use latch_kernel::{
    ApprovalProof, AuthorizeError, EvalContext, LeaseChain, LeaseId, PublicKeyBytes, RequestFrame,
    RequestTarget, RootGrant, RootGrantSpec, RouteKey, RouteScope, ToolName, Verdict,
    authorize_hop,
};
use serde_json::{Value, json};

use super::session::SessionGrant;
use super::{McpError, McpRouter};
use crate::action_card::{ActionCard, McpActionInput};
use crate::config::RouteConfig;
use crate::custody::CustodyError;
use crate::custody::oauth::now_unix_ms;
use crate::gate::GATE_WAIT;
use crate::pipe::mcp::protocol::McpCallResult;
use crate::store::Store;
use crate::store::m2::NewLease;

/// How long an MCP call lease lives: the gate wait plus a minute to dispatch.
pub(crate) const MCP_LEASE_MS: u64 = 660_000;

/// Audit status of a call that reached the upstream and lost its reply.
pub(crate) const OUTCOME_UNKNOWN_STATUS: i64 = 504;

/// The lease of a durable task; a restarted daemon re-mints the same chain from it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TaskLease {
    pub id: [u8; 16],
    pub expires_at_ms: u64,
}

/// What a call does when its policy requires the operator's approval.
pub(crate) enum OnGate {
    /// Wait under a fresh lease, or the call's agent session's. Dropping the call abandons its
    /// gate.
    Wait,
    /// Open the gate under the task's lease and return `None` at once.
    Open(TaskLease),
    /// Wait under the task's lease. The gate outlives this call, so a restart can resume it.
    Resume(TaskLease),
}

impl McpRouter {
    pub(crate) async fn call_with_context(
        &self,
        route: &str,
        tool: &str,
        arguments: Value,
        acp_session: Option<&str>,
        selection: Option<&str>,
    ) -> Result<McpCallResult, McpError> {
        self.call_as(route, tool, arguments, acp_session, selection, None, None)
            .await
    }

    /// [`Self::call_with_context`] under an agent session's lease, if it has one; otherwise
    /// under a lease minted for this call alone. `listed_as` is the virtual tool the agent
    /// called, if `tool` is what it stands for: only the audit log uses it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_as(
        &self,
        route: &str,
        tool: &str,
        arguments: Value,
        acp_session: Option<&str>,
        selection: Option<&str>,
        listed_as: Option<&str>,
        session: Option<&SessionGrant>,
    ) -> Result<McpCallResult, McpError> {
        self.call_gated(
            route,
            tool,
            arguments,
            acp_session,
            selection,
            listed_as,
            session,
            OnGate::Wait,
        )
        .await?
        .ok_or_else(|| McpError::Upstream("gate left open".into()))
    }

    /// Authorizes and runs a call. `None` means the gate is open and the call has not run.
    ///
    /// A call from an agent `session` is refused once its lease is revoked, checked
    /// on arrival, after any gate and again just before the call is written. Waiting there, it
    /// runs under the session's lease; a task keeps its own lease.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call_gated(
        &self,
        route: &str,
        tool: &str,
        arguments: Value,
        acp_session: Option<&str>,
        selection: Option<&str>,
        listed_as: Option<&str>,
        session: Option<&SessionGrant>,
        on_gate: OnGate,
    ) -> Result<Option<McpCallResult>, McpError> {
        self.ensure_home(Some(route), session).await?;
        let start = Instant::now();
        // Only a valid ACP session tag is shown on an approval card or forwarded upstream.
        let acp_session = acp_session.and_then(super::caller_meta::caller_tag);
        let acp_session = acp_session.as_deref();
        let meta = super::caller_meta::UpstreamMeta::for_session(acp_session);
        let resumed_task = match &on_gate {
            OnGate::Resume(t) => Some(t.id),
            OnGate::Wait | OnGate::Open(_) => None,
        };
        let route_key =
            RouteKey::parse(route).map_err(|e| McpError::Config(format!("invalid route: {e}")))?;
        let tool_name =
            ToolName::parse(tool).map_err(|e| McpError::Config(format!("invalid tool: {e}")))?;
        let session_id = session.map(SessionGrant::lease_id);
        let (route_cfg, slot, revoked) = self.route_snapshot(route, session_id).await?;

        let now_ms = u64::try_from(now_unix_ms()).unwrap_or(0);
        let pk = PublicKeyBytes(self.local_root_key.verifying_key().to_bytes());
        let check = session.map(|s| self.session_check(s));
        // Checked first: it may renew the session's lease, which bounds the call's own.
        let arrived = check
            .as_ref()
            .map(super::session::SessionCheck::verify)
            .transpose();
        // Each waiting call in a session has its own lease row, under the session's lease, so
        // its gate is its own and `latch revoke <session lease>` reaches it.
        let session = session.filter(|_| matches!(on_gate, OnGate::Wait));
        let (lease_id, lease_expires_ms) = match (&on_gate, session) {
            (OnGate::Wait, None) => (
                LeaseId(*uuid::Uuid::now_v7().as_bytes()),
                now_ms.saturating_add(MCP_LEASE_MS),
            ),
            (OnGate::Wait, Some(s)) => (
                LeaseId(*uuid::Uuid::now_v7().as_bytes()),
                now_ms.saturating_add(MCP_LEASE_MS).min(s.expires_at_ms()),
            ),
            (OnGate::Open(t) | OnGate::Resume(t), _) => (LeaseId(t.id), t.expires_at_ms),
        };
        // A resumed task's names were recorded when it began.
        if resumed_task.is_none()
            && let Ok(store) = Store::open(&self.paths.db_file)
        {
            let listed_as = listed_as.filter(|name| ToolName::parse(name).is_ok());
            let _ = store.record_call(lease_id.0, tool, listed_as);
        }
        // A refused session call is audited under its own lease row, beneath the session's.
        if let Some(s) = session {
            self.store_call_lease(lease_id.0, s, lease_expires_ms);
        }
        let arrived = match arrived {
            Ok(lease) => lease,
            Err(e) => {
                self.record_audit(lease_id.0, route, Verdict::Deny as i64, 403, start);
                return Err(e);
            }
        };
        let root = RootGrant::mint(
            &self.local_root_key,
            RootGrantSpec {
                root_lease_id: lease_id,
                jti: lease_id,
                holder_pk: pk,
                expires_at_ms: lease_expires_ms,
                budget_micros: None,
                routes: RouteScope::Only(BTreeSet::from([route_key.clone()])),
                read_only_only: false,
                needs: BTreeSet::new(),
            },
        );
        let chain = LeaseChain::from_root(root);
        let verified_lease = match (session, arrived) {
            (Some(_), Some(lease)) => lease,
            _ => chain
                .verify(&pk, &pk, now_ms, |_, _| false)
                .map_err(|e| McpError::Config(format!("local lease verify failed: {e}")))?,
        };

        // Ensure upstream tool annotations (e.g. `destructiveHint`) are cached before authorizing.
        let refused = |why: McpError| async move {
            self.record_audit(lease_id.0, route, Verdict::Deny as i64, 403, start);
            Err(why)
        };
        let catalog = match self
            .catalog_tools(route, session_id, &route_cfg, &slot, &revoked)
            .await
        {
            Ok(catalog) => catalog,
            Err(why @ (McpError::CatalogRefused(_) | McpError::RouteRevoked)) => {
                return refused(why).await;
            }
            Err(e) => return Err(e),
        };
        // Approval reads the listed annotations. A tool the catalog lacks (never listed, or
        // withheld because its list echoed a credential) has none to read, and one listed twice
        // has two: neither runs.
        let changed = || McpError::Config(crate::pipe::mcp::definition::CHANGED.into());
        let mut listed = catalog.iter().filter(|t| t.name == tool);
        let def = match (listed.next(), listed.next()) {
            (Some(def), None) => def,
            // The agent chose it from an earlier list.
            (None, _) if selection.is_some() => return refused(changed()).await,
            _ => {
                return refused(McpError::Config(format!(
                    "tool '{tool}' is not listed exactly once by route '{route}'"
                )))
                .await;
            }
        };
        if selection.is_some_and(|s| !crate::pipe::mcp::definition::matches_selection(def, s)) {
            return refused(changed()).await;
        }
        let cached_annotations = def.kernel_annotations();

        let payload_bytes = serde_json::to_vec(&arguments).unwrap_or_default();
        let frame = RequestFrame::new(
            RequestTarget::McpTool {
                route: route_key.clone(),
                tool: tool_name,
                annotations: cached_annotations,
            },
            &payload_bytes,
        );
        // A resumed task was gated when it began: it never spends the ungated allowance, which a
        // restart resets, and it runs only on an operator's approval.
        let policy = if resumed_task.is_some() {
            route_cfg.compile_policy(&route_key, None)
        } else {
            let rules = route_cfg.tool_rules();
            (self.gates.ungated).policy(&rules, &route_key, route, tool, &arguments)
        };
        let mut approved = false;
        let ctx = current_env_context(&route_cfg);

        let hop = match authorize_hop(&verified_lease, &policy, None, &frame, &ctx, None) {
            Ok(h) => h,
            Err(AuthorizeError::GateRequired { request_digest }) => {
                // Ensure the MCP lease exists in `leases` so `gates.lease_id` FK holds. A session
                // call's row was stored when it arrived.
                if session.is_none()
                    && let Ok(store) = Store::open(&self.paths.db_file)
                {
                    let policy_hash = policy.content_hash();
                    let _ = store.put_policy(policy_hash, &policy_hash);
                    let _ = store.insert_lease(&NewLease {
                        id: lease_id.0,
                        root_lease_id: lease_id.0,
                        parent_id: None,
                        principal_id: self.owner_id,
                        policy_hash,
                        budget_micros: None,
                        expires_at_ms: i64::try_from(lease_expires_ms).unwrap_or(i64::MAX),
                    });
                }
                let card = ActionCard::from_mcp_tool(&McpActionInput {
                    route,
                    tool,
                    title: None,
                    arguments: &arguments,
                    actor: &approval_actor(acp_session),
                    annotations: cached_annotations,
                    route_actions: Some(&route_cfg.actions),
                    preset_actions: None,
                });
                let summary = card.encode_storage();
                let waited = match on_gate {
                    OnGate::Wait => {
                        let asked = self.gates.wait_for_mcp_approval(
                            lease_id.0,
                            route,
                            request_digest,
                            &summary,
                        );
                        // A revoke ends the wait, and its gate with it.
                        match super::unless_revoked(revoked.clone(), asked).await {
                            Some(waited) => waited,
                            None => return refused(McpError::RouteRevoked).await,
                        }
                    }
                    OnGate::Open(_) => {
                        return match self.gates.open_gate(
                            lease_id.0,
                            route,
                            request_digest,
                            &summary,
                        ) {
                            Ok(()) => Ok(None),
                            Err(e) => Err(McpError::Upstream(format!("gate approval failed: {e}"))),
                        };
                    }
                    OnGate::Resume(_) => {
                        let resumable = self
                            .gates
                            .may_resume(lease_id.0, request_digest)
                            .map_err(|e| McpError::Upstream(format!("gate check failed: {e}")))?;
                        if !resumable {
                            self.record_audit(lease_id.0, route, Verdict::Gate as i64, 403, start);
                            return Err(McpError::Upstream(
                                "the task's approval no longer matches this call; start the call again"
                                    .into(),
                            ));
                        }
                        let left = Duration::from_millis(lease_expires_ms.saturating_sub(now_ms));
                        self.gates
                            .wait_for_checked_approval(
                                lease_id.0,
                                route,
                                request_digest,
                                &summary,
                                left.min(GATE_WAIT),
                            )
                            .await
                    }
                };
                match waited {
                    Ok(proof) => {
                        approved = true;
                        self.ensure_home(Some(route), session).await?;
                        // The approval may have taken long: it stands only for the tool as it
                        // was when it was asked for.
                        let now = match self
                            .catalog_tools(route, session_id, &route_cfg, &slot, &revoked)
                            .await
                        {
                            Ok(now) => now,
                            Err(why) => return refused(why).await,
                        };
                        let mut listed = now.iter().filter(|t| t.name == tool);
                        let same = listed.next().is_some_and(|d| d.defines_as(def));
                        if !same || listed.next().is_some() {
                            return refused(changed()).await;
                        }
                        let fresh = match (session, &check) {
                            (Some(_), Some(check)) => match check.verify() {
                                Ok(lease) => lease,
                                Err(e) => {
                                    self.record_audit(
                                        lease_id.0,
                                        route,
                                        Verdict::Deny as i64,
                                        403,
                                        start,
                                    );
                                    return Err(e);
                                }
                            },
                            _ => {
                                let current =
                                    Store::open(&self.paths.db_file)?.get_lease(lease_id.0)?;
                                chain
                                    .verify(
                                        &pk,
                                        &pk,
                                        u64::try_from(now_unix_ms()).unwrap_or(u64::MAX),
                                        |_, _| {
                                            current
                                                .as_ref()
                                                .is_none_or(|row| row.revoked_at_ms.is_some())
                                        },
                                    )
                                    .map_err(|e| {
                                        McpError::Config(format!("lease no longer valid: {e}"))
                                    })?
                            }
                        };
                        // A session call's gate is on the call's own lease, beneath the session's:
                        // its approval stands for the session lease on this call alone.
                        let proof = match session {
                            Some(_) if proof.lease_id == lease_id => ApprovalProof {
                                lease_id: fresh.jti(),
                                ..proof
                            },
                            _ => proof,
                        };
                        match authorize_hop(&fresh, &policy, None, &frame, &ctx, Some(&proof)) {
                            Ok(h) => h,
                            Err(err) => {
                                self.record_audit(
                                    lease_id.0,
                                    route,
                                    Verdict::Deny as i64,
                                    403,
                                    start,
                                );
                                return Err(McpError::Authorize(err));
                            }
                        }
                    }
                    Err(e) => {
                        self.record_audit(lease_id.0, route, Verdict::Gate as i64, 403, start);
                        return Err(McpError::Upstream(format!("gate approval failed: {e}")));
                    }
                }
            }
            Err(err) => {
                let decision = if matches!(err, AuthorizeError::Hidden) {
                    Verdict::Hide as i64
                } else {
                    Verdict::Deny as i64
                };
                self.record_audit(lease_id.0, route, decision, 403, start);
                return Err(McpError::Authorize(err));
            }
        };

        // A revoke from here on cuts the call.
        if !self
            .catalog
            .lock()
            .await
            .get(&(route.to_owned(), route_cfg.listed_for(session_id)))
            .is_some_and(|current| std::sync::Arc::ptr_eq(current, &slot))
        {
            return refused(McpError::RouteRevoked).await;
        }
        if resumed_task.is_some() && !approved {
            self.record_audit(lease_id.0, route, Verdict::Deny as i64, 403, start);
            return Err(McpError::Upstream(
                "the task was not approved; the call did not run".into(),
            ));
        }
        // A task dispatches once, even if a restart finds it again with its gate still live.
        if let Some(id) = resumed_task
            && !self.claim_task(id)?
        {
            return Err(McpError::Upstream(
                "task already settled or dispatched".into(),
            ));
        }
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut unanswered = Unanswered {
            router: self,
            lease_id: lease_id.0,
            route,
            start,
            sent: std::sync::Arc::clone(&sent),
            settled: false,
        };
        let owner = check.as_ref().map(super::session::SessionCheck::lease_id);
        let dispatch = self.dispatch_authorized(hop, &route_cfg, arguments, meta.as_ref(), owner);
        let dispatch = super::SESSION.scope(check.clone(), dispatch);
        let dispatch = super::SENT.scope(std::sync::Arc::clone(&sent), dispatch);
        let result = match super::unless_revoked(revoked, dispatch).await {
            Some(result) => result,
            // Cut on its way out or while it ran: it may have acted.
            None if sent.load(std::sync::atomic::Ordering::SeqCst) => Err(
                McpError::OutcomeUnknown("the route was revoked while the call ran".to_owned()),
            ),
            None => Err(McpError::RouteRevoked),
        };
        unanswered.settled = true;
        // The session or the route was revoked while the call waited: nothing was sent.
        let session_refused = check
            .as_ref()
            .is_some_and(|c| c.refused.load(std::sync::atomic::Ordering::SeqCst));
        if matches!(result, Err(McpError::RouteRevoked))
            || session_refused && !matches!(result, Err(McpError::OutcomeUnknown(_)))
        {
            self.record_audit(lease_id.0, route, Verdict::Deny as i64, 403, start);
            return result.map(Some);
        }
        let status_code = match &result {
            Ok(r) if !r.is_error => 200,
            Ok(_) => 500,
            Err(McpError::Unauthorized | McpError::Custody(CustodyError::AuthRequired { .. })) => {
                401
            }
            Err(McpError::Custody(CustodyError::Renewed { .. })) => 401,
            Err(McpError::OutcomeUnknown(_)) => OUTCOME_UNKNOWN_STATUS,
            Err(_) => 502,
        };
        // The agent learns the call may have run, as a tool result it can act on.
        let result = match result {
            Err(McpError::OutcomeUnknown(reason)) => Ok(McpCallResult::outcome_unknown(&reason)),
            other => other,
        };
        self.record_audit(lease_id.0, route, Verdict::Allow as i64, status_code, start);
        let renewed = matches!(result, Err(McpError::Custody(CustodyError::Renewed { .. })));
        if status_code == 401 && !renewed {
            self.extensions
                .publish_event(
                    "auth/required",
                    Some(route),
                    json!({ "route": route, "command": format!("{} login {route}", latch_kernel::brand::APP_NAME) }),
                )
                .await;
        } else {
            self.extensions
                .publish_event(
                    "tools/call",
                    Some(route),
                    json!({ "tool": tool, "status": status_code }),
                )
                .await;
        }
        result.map(Some)
    }
}

/// A dispatch dropped before its reply (an eval deadline, a cancelled request) after the call
/// was written may have acted: it is audited as an unknown outcome.
struct Unanswered<'a> {
    router: &'a McpRouter,
    lease_id: [u8; 16],
    route: &'a str,
    start: Instant,
    sent: std::sync::Arc<std::sync::atomic::AtomicBool>,
    settled: bool,
}

impl Drop for Unanswered<'_> {
    fn drop(&mut self) {
        if !self.settled && self.sent.load(std::sync::atomic::Ordering::SeqCst) {
            // The caller is gone, and nothing can wait here.
            if let Ok(store) = Store::open(&self.router.paths.db_file) {
                let _ = super::audit_event(
                    &store,
                    self.router.owner_id,
                    self.lease_id,
                    self.route,
                    Verdict::Allow as i64,
                    OUTCOME_UNKNOWN_STATUS,
                    self.start,
                );
            }
        }
    }
}

pub(super) fn current_env_context(cfg: &RouteConfig) -> EvalContext {
    let mut satisfied_needs = BTreeSet::new();
    for env_name in &cfg.require_env {
        if std::env::var_os(env_name).is_some() {
            satisfied_needs.insert(env_name.clone());
        }
    }
    EvalContext { satisfied_needs }
}

// A client-supplied UUID is only a hint to the operator. Never render arbitrary text.
fn approval_actor(tag: Option<&str>) -> String {
    match tag.and_then(|s| uuid::Uuid::parse_str(s).ok()) {
        Some(id) => format!("agent (ACP {id})"),
        None => "agent".to_owned(),
    }
}

#[test]
fn acp_display_context_is_optional_and_separate_from_arguments() {
    use crate::daemon::ipc::DataRequest;
    let mut request =
        serde_json::json!({"op":"call_tool","route":"demo","tool":"write","arguments":{"id":42}});
    assert!(serde_json::from_value::<DataRequest>(request.clone()).is_ok());
    let id = "82e82a96-3f51-4c4d-af03-066261da6004";
    request["acp_session"] = id.into();
    let DataRequest::CallTool {
        arguments,
        acp_session,
        ..
    } = serde_json::from_value(request).unwrap()
    else {
        panic!()
    };
    assert_eq!(arguments, serde_json::json!({"id":42}));
    assert_eq!(
        approval_actor(acp_session.as_deref()),
        format!("agent (ACP {id})")
    );
    assert_eq!(approval_actor(Some("operator\nApproved")), "agent");
    assert_eq!(approval_actor(None), "agent");
}
