//! Accounting identities are derived exclusively from verified grants and DPoP.
use super::*;
use crate::store::{StoreError, m2::LeaseRow, m4::NewHubLease};
use latch_kernel::LeaseChain;

type Id = [u8; 16];
type Denial = (StatusCode, String);
pub(super) struct Accounting {
    pub scopes: Vec<ScopeCap>,
    pub agent: Id,
    pub transient: Option<NewHubLease<'static>>,
}

pub(super) fn remember(store: &Store, row: &NewHubLease<'_>) -> Result<(), Denial> {
    store.remember_child(row).map_err(|e| {
        let status = match e {
            StoreError::ChildLimit => StatusCode::TOO_MANY_REQUESTS,
            StoreError::LeaseConflict => StatusCode::FORBIDDEN,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
        (status, e.to_string())
    })
}

pub(super) fn register(
    store: &Store,
    chain: &LeaseChain,
    verified: &VerifiedLease,
    db_lease: &LeaseRow,
    stable: bool,
) -> Result<(Vec<Id>, Accounting), Denial> {
    // An older edge signs a fresh terminal caveat per request. Keep the old
    // root-wide minimum for these proofs, never trust a version HTTP header.
    let root = chain.root.root_lease_id.0;
    let cap = if stable {
        chain.root.budget_micros
    } else {
        verified.budget_micros()
    };
    let mut lineage = vec![root];
    let mut accounting = Accounting {
        scopes: vec![ScopeCap {
            scope_kind: BudgetScopeKind::Worktree,
            scope_id: root.to_vec(),
            cap_micros: cap.unwrap_or(u64::MAX),
        }],
        agent: root,
        transient: None,
    };
    for (i, c) in chain.caveats.iter().enumerate() {
        if lineage.contains(&c.jti.0) {
            return Err((StatusCode::FORBIDDEN, "duplicate lease ID".into()));
        }
        lineage.push(c.jti.0);
        let row = NewHubLease {
            id: c.jti.0,
            root_lease_id: root,
            parent_id: Some(accounting.agent),
            principal_id: db_lease.principal_id,
            on_behalf_of_id: db_lease.on_behalf_of_id,
            dpop_jkt: None,
            policy_hash: db_lease.policy_hash,
            budget_micros: c
                .budget_micros
                .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
            expires_at_ms: i64::try_from(c.expires_at_ms).unwrap_or(i64::MAX),
        };
        // Always count against the signed child, even if its holder switches
        // between new and old clients within a single accounting window.
        accounting.scopes.push(ScopeCap {
            scope_kind: BudgetScopeKind::Descendant,
            scope_id: row.id.to_vec(),
            cap_micros: c.budget_micros.unwrap_or(u64::MAX),
        });
        // Retain the terminal ID for revocation/audit. Only a gate needs a
        // persisted row for a one-shot ID. Attribute spend to its stable parent.
        if !stable
            && i + 1 == chain.caveats.len()
            && store
                .get_lease(row.id)
                .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?
                .is_none()
        {
            accounting.transient = Some(row);
            break;
        }
        remember(store, &row)?;
        accounting.agent = row.id;
    }
    Ok((lineage, accounting))
}
