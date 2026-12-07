//! On-Behalf-Of (`bot ∩ user`) authority intersection and per-user credential resolution.

use latch_kernel::Policy;
use thiserror::Error;

use crate::hub::config::HubConfig;
use crate::store::m4::{PrincipalKind, PrincipalRow};
use crate::store::{AccountRow, Store, StoreError};

/// Errors returned while resolving OBO authority and per-user accounts.
#[derive(Debug, Error)]
pub enum OboError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("principal '{0}' is revoked or missing")]
    PrincipalUnavailable(String),
    #[error("bot '{0}' is not allowed to act on behalf of human users")]
    OboForbidden(String),
    #[error("OBO target '{0}' must be an active human principal")]
    InvalidOboTarget(String),
}

/// Resolved principal + optional OBO human principal, intersected policy, and credential owner.
#[derive(Debug, Clone)]
pub struct ResolvedIdentity {
    pub principal: PrincipalRow,
    pub obo_user: Option<PrincipalRow>,
    pub principal_policy: Policy,
    pub obo_policy: Option<Policy>,
    /// Owner ID whose `accounts(owner_id, route_key)` is consulted first for upstream secrets.
    pub credential_owner_id: [u8; 16],
}

/// Resolves effective authority for `principal`, optionally acting on behalf of `obo_subject`.
///
/// Enforces:
/// - Both `principal` and `obo_user` must be unrevoked.
/// - If `principal` is a bot, `hub.toml` must allow OBO (`obo_allowed = true`).
/// - Returns `principal_policy` and `obo_policy` so `latch_kernel::authorize_hop` enforces
///   exact `bot ∩ user` intersection (verdict lattice + `min()` budget).
/// - Resolves per-user credentials from `obo_user.id` when OBO is active.
pub fn resolve_obo_identity(
    store: &Store,
    cfg: &HubConfig,
    principal: PrincipalRow,
    obo_user_id: Option<[u8; 16]>,
    obo_subject_header: Option<&str>,
) -> Result<ResolvedIdentity, OboError> {
    if principal.revoked_at_ms.is_some() {
        return Err(OboError::PrincipalUnavailable(principal.subject));
    }

    let principal_policy = policy_for_principal(cfg, &principal);

    let obo_row =
        match (obo_user_id, obo_subject_header) {
            (Some(uid), _) => Some(store.get_principal_by_id(uid)?.ok_or_else(|| {
                OboError::InvalidOboTarget(uuid::Uuid::from_bytes(uid).to_string())
            })?),
            (None, Some(subj)) if !subj.trim().is_empty() => Some(
                store
                    .get_principal_by_subject(subj.trim())?
                    .ok_or_else(|| OboError::InvalidOboTarget(subj.trim().to_owned()))?,
            ),
            _ => None,
        };

    if let Some(user) = obo_row {
        if user.revoked_at_ms.is_some() || user.kind != PrincipalKind::Human {
            return Err(OboError::InvalidOboTarget(user.subject));
        }
        if principal.kind == PrincipalKind::Agent
            && let Some(bot_cfg) = cfg.bot(&principal.subject)
            && !bot_cfg.obo_allowed
        {
            return Err(OboError::OboForbidden(principal.subject));
        }
        let user_policy = policy_for_principal(cfg, &user);
        let cred_owner = user.id;
        return Ok(ResolvedIdentity {
            principal,
            obo_user: Some(user),
            principal_policy,
            obo_policy: Some(user_policy),
            credential_owner_id: cred_owner,
        });
    }

    let cred_owner = principal.id;
    Ok(ResolvedIdentity {
        principal,
        obo_user: None,
        principal_policy,
        obo_policy: None,
        credential_owner_id: cred_owner,
    })
}

/// Resolves an upstream account for `(resolved, route_key)`.
///
/// Under OBO (`bot ∩ user`), credentials MUST come from the human user's own
/// `accounts(owner_id = user.id, route_key)` row (never silently falling back to another user).
/// For non-OBO calls, checks the principal's account first, then the Hub shared owner account.
pub fn resolve_account_for_identity(
    store: &Store,
    resolved: &ResolvedIdentity,
    hub_owner_id: [u8; 16],
    route_key: &str,
) -> Result<Option<AccountRow>, StoreError> {
    if resolved.obo_user.is_some() {
        return store.get_account(resolved.credential_owner_id, route_key);
    }
    if let Some(acct) = store.get_account(resolved.credential_owner_id, route_key)? {
        return Ok(Some(acct));
    }
    store.get_account(hub_owner_id, route_key)
}

fn policy_for_principal(cfg: &HubConfig, p: &PrincipalRow) -> Policy {
    if let Some(m) = cfg.member(&p.subject) {
        return cfg.compile_policy(&m.routes, m.read_only, m.budget_micros);
    }
    if let Some(b) = cfg.bot(&p.subject) {
        return cfg.compile_policy(&b.routes, b.read_only, b.budget_micros);
    }
    // CI workload subjects are formatted as `workload:<name>`.
    if let Some(wl_name) = p.subject.strip_prefix("workload:")
        && let Some(wl) = cfg.workloads.iter().find(|w| w.name == wl_name)
    {
        return cfg.compile_policy(&wl.routes, false, wl.budget_micros);
    }
    // Paired device/human default: full configured routes unless narrowed by lease chain.
    cfg.compile_policy(&[], false, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::UpsertAccount;
    use crate::store::m4::{NewPrincipal, PrincipalRole};
    use latch_kernel::{CanonicalPath, EvalContext, HttpMethod, RequestTarget, RouteKey, Verdict};

    #[test]
    fn obo_intersects_bot_and_user_policies_and_isolates_user_credentials() {
        let cfg = HubConfig::parse_str(
            r#"
[[members]]
subject = "alice"
role = "member"
routes = ["github"]
read_only = true
budget_micros = 200000

[[bots]]
subject = "triage-bot"
owner = "alice"
routes = ["github", "stripe"]
read_only = false
budget_micros = 900000

[[routes]]
key = "github"
url = "https://api.github.com"

[[routes]]
key = "stripe"
url = "https://api.stripe.com"
"#,
        )
        .unwrap();

        let store = Store::open_in_memory().unwrap();
        let hub_owner = store.ensure_local_owner(1_000).unwrap();
        let alice_id = store
            .insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role: PrincipalRole::Member,
                subject: "alice",
                owner_id: None,
                invited_by: None,
                key_alg: None,
                public_key: None,
                now_ms: 1_000,
            })
            .unwrap();
        let bot_id = store
            .insert_principal(&NewPrincipal {
                kind: PrincipalKind::Agent,
                role: PrincipalRole::Member,
                subject: "triage-bot",
                owner_id: Some(alice_id),
                invited_by: None,
                key_alg: None,
                public_key: None,
                now_ms: 1_000,
            })
            .unwrap();

        store
            .upsert_account(&UpsertAccount {
                owner_id: alice_id,
                route_key: "github",
                kind: "api-key",
                destination_origin: "https://api.github.com",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1_000,
            })
            .unwrap();

        let bot = store.get_principal_by_id(bot_id).unwrap().unwrap();
        let resolved = resolve_obo_identity(&store, &cfg, bot, None, Some("alice")).unwrap();
        let combined = resolved
            .principal_policy
            .intersect(resolved.obo_policy.as_ref().unwrap());

        // Effective budget = min(900_000, 200_000) = 200_000.
        assert_eq!(combined.max_budget_micros(), Some(200_000));

        // Bot can call stripe alone, but alice cannot -> stripe is DENIED under OBO!
        let stripe_get = RequestTarget::Http {
            route: RouteKey::parse("stripe").unwrap(),
            method: HttpMethod::Get,
            path: CanonicalPath::parse("/v1/charges").unwrap(),
        };
        assert_eq!(
            combined
                .evaluate(&stripe_get, &EvalContext::default())
                .verdict,
            Verdict::Deny
        );

        // Alice is read_only on github -> POST is DENIED, GET is ALLOWED.
        let gh_post = RequestTarget::Http {
            route: RouteKey::parse("github").unwrap(),
            method: HttpMethod::Post,
            path: CanonicalPath::parse("/repos/a/b/issues").unwrap(),
        };
        let gh_get = RequestTarget::Http {
            route: RouteKey::parse("github").unwrap(),
            method: HttpMethod::Get,
            path: CanonicalPath::parse("/repos/a/b/issues").unwrap(),
        };
        assert_eq!(
            combined.evaluate(&gh_post, &EvalContext::default()).verdict,
            Verdict::Deny
        );
        assert_eq!(
            combined.evaluate(&gh_get, &EvalContext::default()).verdict,
            Verdict::Allow
        );

        // Per-user account lookup returns alice's github account and does NOT fall back to hub_owner.
        let acct = resolve_account_for_identity(&store, &resolved, hub_owner, "github")
            .unwrap()
            .unwrap();
        assert_eq!(acct.owner_id, alice_id);
        assert!(
            resolve_account_for_identity(&store, &resolved, hub_owner, "stripe")
                .unwrap()
                .is_none()
        );
    }
}
