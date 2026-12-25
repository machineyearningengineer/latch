//! 3-role membership governance (`owner` · `admin` · `member`), last-owner guard,
//! and cascading bot revocation with non-cascading `invited_by` for humans.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;

use crate::hub::config::HubConfig;
use crate::store::m4::{NewPrincipal, PrincipalKind, PrincipalRole, PrincipalRow};
use crate::store::{Store, StoreError};

/// Governance and membership enforcement errors.
#[derive(Debug, Error)]
pub enum RoleError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("principal '{0}' not found")]
    NotFound(String),
    #[error("insufficient role: '{actor}' ({actor_role}) cannot manage '{target_role}'")]
    Forbidden {
        actor: String,
        actor_role: &'static str,
        target_role: &'static str,
    },
    #[error("cannot revoke or demote the last active owner")]
    LastOwnerGuard,
    #[error("invalid role '{0}' (expected owner, admin, or member)")]
    InvalidRole(String),
}

/// Summary of principals and lease IDs revoked by a governance action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevokeReport {
    pub revoked_principals: Vec<String>,
    pub revoked_lease_ids: Vec<[u8; 16]>,
    pub revoked_root_lease_ids: Vec<[u8; 16]>,
}

/// Checks whether `actor` is authorized to invite, modify, or revoke a principal of `target_role`.
pub fn check_role_authority(
    actor: &PrincipalRow,
    target_role: PrincipalRole,
    target_owner_id: Option<[u8; 16]>,
) -> Result<(), RoleError> {
    if actor.revoked_at_ms.is_some() {
        return Err(RoleError::Forbidden {
            actor: actor.subject.clone(),
            actor_role: "revoked",
            target_role: target_role.as_str(),
        });
    }
    match actor.role {
        PrincipalRole::Owner => Ok(()),
        PrincipalRole::Admin => {
            if target_role == PrincipalRole::Member || target_owner_id == Some(actor.id) {
                Ok(())
            } else {
                Err(RoleError::Forbidden {
                    actor: actor.subject.clone(),
                    actor_role: actor.role.as_str(),
                    target_role: target_role.as_str(),
                })
            }
        }
        PrincipalRole::Member => Err(RoleError::Forbidden {
            actor: actor.subject.clone(),
            actor_role: actor.role.as_str(),
            target_role: target_role.as_str(),
        }),
    }
}

/// Revokes `target_subject` with last-owner protection and strict bot-only cascade.
///
/// Rules (ARCHITECTURE.md §1):
/// - Cannot revoke the last active `owner`.
/// - Revoking an `admin` or `owner` immediately cascades to all their leases AND all
///   bots/workloads with `owner_id == target.id` (+ those bots' leases).
/// - Human teammates with `invited_by == target.id` are **never** revoked (`invited_by` is audit-only).
pub fn revoke_principal_cascade(
    store: &Store,
    actor: Option<&PrincipalRow>,
    target_subject: &str,
    now_ms: i64,
) -> Result<RevokeReport, RoleError> {
    let target = store
        .get_principal_by_subject(target_subject)?
        .ok_or_else(|| RoleError::NotFound(target_subject.to_owned()))?;

    if let Some(act) = actor {
        check_role_authority(act, target.role, target.owner_id)?;
    }

    if target.role == PrincipalRole::Owner
        && target.revoked_at_ms.is_none()
        && store.count_active_owners()? <= 1
    {
        return Err(RoleError::LastOwnerGuard);
    }

    let mut report = RevokeReport::default();
    let mut visited = BTreeSet::new();
    let mut stack = vec![target];

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.id) {
            continue;
        }
        let active_leases = store.list_active_leases_by_principal(cur.id, 0)?;
        for l in &active_leases {
            report.revoked_lease_ids.push(l.id);
            report.revoked_root_lease_ids.push(l.root_lease_id);
        }

        let _ = store.revoke_principal_by_id(cur.id, now_ms)?;
        let _ = store.revoke_leases_by_principal(cur.id, now_ms)?;
        let _ = store.revoke_leases_by_obo(cur.id, now_ms)?;
        report.revoked_principals.push(cur.subject.clone());

        // Cascade ONLY to owned bots/workloads (`owner_id`), NEVER to `invited_by` humans.
        let owned = store.list_principals_by_owner(cur.id)?;
        for child in owned {
            if child.kind != PrincipalKind::Human && child.revoked_at_ms.is_none() {
                stack.push(child);
            }
        }
    }

    report.revoked_lease_ids.sort_unstable();
    report.revoked_lease_ids.dedup();
    report.revoked_root_lease_ids.sort_unstable();
    report.revoked_root_lease_ids.dedup();
    Ok(report)
}

/// The role `[[members]]` gives `subject`: the lowest, if they are listed more than once.
fn listed_role(cfg: &HubConfig, subject: &str) -> Result<Option<PrincipalRole>, RoleError> {
    let mut lowest = None;
    for member in cfg.members.iter().filter(|m| m.subject == subject) {
        let role = PrincipalRole::parse(&member.role)
            .ok_or_else(|| RoleError::InvalidRole(member.role.clone()))?;
        // Owner sorts first, so the lowest role is the maximum.
        lowest = lowest.max(Some(role));
    }
    Ok(lowest)
}

/// Synchronizes principals declared in `hub.toml` into SQLite and revokes any removed principals.
pub fn sync_config_principals(
    store: &Store,
    cfg: &HubConfig,
    now_ms: i64,
) -> Result<RevokeReport, RoleError> {
    let mut declared_subjects = BTreeSet::new();

    // 1. Ensure humans exist first so `owner_id` / `invited_by` foreign keys resolve.
    for member in &cfg.members {
        let role = listed_role(cfg, &member.subject)?.unwrap_or(PrincipalRole::Member);
        let pk_bytes = decode_opt_pk(member.public_key_b64.as_deref());
        let key_alg = pk_bytes.as_ref().map(|_| "ed25519");
        declared_subjects.insert(member.subject.clone());

        if let Some(existing) = store.get_principal_by_subject(&member.subject)? {
            // Preserve existing public key if hub.toml doesn't pin one (e.g. SPAKE2+ paired node).
            let effective_pk = pk_bytes.or(existing.public_key);
            let effective_alg = effective_pk.as_ref().map(|_| "ed25519");
            if existing.role == PrincipalRole::Owner
                && role != PrincipalRole::Owner
                && existing.revoked_at_ms.is_none()
                && store.count_active_owners()? <= 1
            {
                return Err(RoleError::LastOwnerGuard);
            }
            store.update_principal_role_and_key(
                existing.id,
                role,
                effective_alg,
                effective_pk.as_deref(),
            )?;
        } else {
            let invited_by = match member.invited_by.as_deref() {
                Some(inv) => store.get_principal_by_subject(inv)?.map(|p| p.id),
                None => None,
            };
            store.insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role,
                subject: &member.subject,
                owner_id: None,
                invited_by,
                key_alg,
                public_key: pk_bytes.as_deref(),
                now_ms,
            })?;
        }
    }

    // 2. Ensure bots exist and link `owner_id`.
    for bot in &cfg.bots {
        declared_subjects.insert(bot.subject.clone());
        let owner_id = store
            .get_principal_by_subject(&bot.owner)?
            .map(|p| p.id)
            .ok_or_else(|| RoleError::NotFound(bot.owner.clone()))?;
        let pk_bytes = decode_opt_pk(bot.public_key_b64.as_deref());

        if let Some(existing) = store.get_principal_by_subject(&bot.subject)? {
            let effective_pk = pk_bytes.or(existing.public_key);
            let effective_alg = effective_pk.as_ref().map(|_| "ed25519");
            store.update_principal_role_and_key(
                existing.id,
                PrincipalRole::Member,
                effective_alg,
                effective_pk.as_deref(),
            )?;
        } else {
            store.insert_principal(&NewPrincipal {
                kind: PrincipalKind::Agent,
                role: PrincipalRole::Member,
                subject: &bot.subject,
                owner_id: Some(owner_id),
                invited_by: None,
                key_alg: pk_bytes.as_ref().map(|_| "ed25519"),
                public_key: pk_bytes.as_deref(),
                now_ms,
            })?;
        }
    }

    // 3. If hub.toml explicitly declares members, revoke any previously-active GitOps-managed
    //    member/bot removed from hub.toml (respecting the last-owner guard).
    let mut combined = RevokeReport::default();
    if !cfg.members.is_empty() {
        for role in [
            PrincipalRole::Member,
            PrincipalRole::Admin,
            PrincipalRole::Owner,
        ] {
            for p in store.list_active_principals_by_role(role)? {
                if p.kind == PrincipalKind::Workload || p.kind == PrincipalKind::Node {
                    continue;
                }
                if p.subject == crate::store::LOCAL_OWNER_SUBJECT {
                    continue;
                }
                if !declared_subjects.contains(&p.subject) {
                    match revoke_principal_cascade(store, None, &p.subject, now_ms) {
                        Ok(rep) => {
                            combined.revoked_principals.extend(rep.revoked_principals);
                            combined.revoked_lease_ids.extend(rep.revoked_lease_ids);
                            combined
                                .revoked_root_lease_ids
                                .extend(rep.revoked_root_lease_ids);
                        }
                        Err(RoleError::LastOwnerGuard) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    combined.revoked_lease_ids.sort_unstable();
    combined.revoked_lease_ids.dedup();
    combined.revoked_root_lease_ids.sort_unstable();
    combined.revoked_root_lease_ids.dedup();
    Ok(combined)
}

/// The role `subject` pairs with. `from_config` prefers the one in `hub.toml` over `asked`:
/// see [`listed_role`]. A bot's is never used.
///
/// A Hub that lists its members pairs nobody else: they would have no routes, and
/// [`sync_config_principals`] would revoke them at the next change of `hub.toml`.
pub fn pairing_role(
    cfg: &HubConfig,
    subject: &str,
    asked: String,
    from_config: bool,
) -> Result<String, String> {
    if PrincipalRole::parse(&asked).is_none() {
        return Err(format!("invalid role '{asked}'"));
    }
    let is_bot = cfg.bot(subject).is_some();
    match listed_role(cfg, subject).map_err(|e| e.to_string())? {
        Some(role) if from_config && !is_bot => Ok(role.as_str().to_owned()),
        None if !cfg.members.is_empty() && !is_bot => Err(format!(
            "'{subject}' is not in hub.toml. Add these lines with the routes they may use, then pair again:\n\n\
             [[members]]\nsubject = {}\nrole = \"{asked}\"\nroutes = [\"<route>\"]",
            toml::Value::from(subject)
        )),
        _ => Ok(asked),
    }
}

fn decode_opt_pk(raw: Option<&str>) -> Option<Vec<u8>> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
        .ok()
        .filter(|b| b.len() == 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::m4::NewHubLease;
    use uuid::Uuid;

    #[test]
    fn last_owner_guard_and_non_cascading_human_revoke() {
        let store = Store::open_in_memory().unwrap();
        let policy_hash = [1u8; 32];
        store.put_policy(policy_hash, b"snap").unwrap();

        let owner_id = store
            .insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role: PrincipalRole::Owner,
                subject: "alice-owner",
                owner_id: None,
                invited_by: None,
                key_alg: None,
                public_key: None,
                now_ms: 1_000,
            })
            .unwrap();

        // Last owner cannot be revoked.
        assert!(matches!(
            revoke_principal_cascade(&store, None, "alice-owner", 2_000),
            Err(RoleError::LastOwnerGuard)
        ));

        let admin_id = store
            .insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role: PrincipalRole::Admin,
                subject: "bob-admin",
                owner_id: None,
                invited_by: Some(owner_id),
                key_alg: None,
                public_key: None,
                now_ms: 1_100,
            })
            .unwrap();

        // Human teammate invited by bob-admin.
        let teammate_id = store
            .insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role: PrincipalRole::Member,
                subject: "carol-human",
                owner_id: None,
                invited_by: Some(admin_id),
                key_alg: None,
                public_key: None,
                now_ms: 1_200,
            })
            .unwrap();

        // Bot owned by bob-admin.
        let bot_id = store
            .insert_principal(&NewPrincipal {
                kind: PrincipalKind::Agent,
                role: PrincipalRole::Member,
                subject: "bob-deploy-bot",
                owner_id: Some(admin_id),
                invited_by: None,
                key_alg: None,
                public_key: None,
                now_ms: 1_300,
            })
            .unwrap();

        let bot_lease = *Uuid::now_v7().as_bytes();
        store
            .insert_hub_lease(&NewHubLease {
                id: bot_lease,
                root_lease_id: bot_lease,
                parent_id: None,
                principal_id: bot_id,
                on_behalf_of_id: None,
                dpop_jkt: None,
                policy_hash,
                budget_micros: Some(100_000),
                expires_at_ms: 99_000,
            })
            .unwrap();

        let owner = store.get_principal_by_id(owner_id).unwrap().unwrap();
        let report = revoke_principal_cascade(&store, Some(&owner), "bob-admin", 3_000).unwrap();

        // Both bob-admin and his owned bot are revoked, along with the bot's lease.
        assert!(report.revoked_principals.contains(&"bob-admin".to_owned()));
        assert!(
            report
                .revoked_principals
                .contains(&"bob-deploy-bot".to_owned())
        );
        assert!(report.revoked_lease_ids.contains(&bot_lease));

        // Human teammate invited by bob-admin MUST remain active!
        let carol = store.get_principal_by_id(teammate_id).unwrap().unwrap();
        assert!(carol.revoked_at_ms.is_none());
        let bot_after = store.get_principal_by_id(bot_id).unwrap().unwrap();
        assert!(bot_after.revoked_at_ms.is_some());
    }

    /// The Hub applies `hub.toml` when it starts and when the file changes.
    #[test]
    fn someone_listed_twice_keeps_the_lower_role() {
        for (first, second) in [("admin", "member"), ("member", "admin")] {
            let store = Store::open_in_memory().unwrap();
            store.ensure_local_owner(1).unwrap();
            let cfg = HubConfig::parse_str(&format!(
                "[[members]]\nsubject = \"bob\"\nrole = \"{first}\"\n\
                 [[members]]\nsubject = \"bob\"\nrole = \"{second}\"\n"
            ))
            .unwrap();
            // The second time, bob is already in the store.
            for now in [2, 3] {
                sync_config_principals(&store, &cfg, now).unwrap();
                let bob = store.get_principal_by_subject("bob").unwrap().unwrap();
                assert_eq!(bob.role, PrincipalRole::Member, "{first}, {second}");
            }
        }
    }
}
