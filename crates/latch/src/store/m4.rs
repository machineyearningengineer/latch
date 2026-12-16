//! M4 persistence methods for Hub principals, 3-role membership, OBO/DPoP leases, and paired hubs.

use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

use crate::store::m2::{LeaseRow, map_lease_row};
use crate::store::{Store, StoreError, decode_uuid, queries};

/// Principal kind (`principals.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum PrincipalKind {
    Human = 1,
    Agent = 2,
    Node = 3,
    Workload = 4,
}

impl PrincipalKind {
    #[must_use]
    pub const fn from_i64(v: i64) -> Option<Self> {
        match v {
            1 => Some(Self::Human),
            2 => Some(Self::Agent),
            3 => Some(Self::Node),
            4 => Some(Self::Workload),
            _ => None,
        }
    }
}

/// Hub membership role (`principals.role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i64)]
pub enum PrincipalRole {
    Owner = 1,
    Admin = 2,
    Member = 3,
}

impl PrincipalRole {
    #[must_use]
    pub const fn from_i64(v: i64) -> Option<Self> {
        match v {
            1 => Some(Self::Owner),
            2 => Some(Self::Admin),
            3 => Some(Self::Member),
            _ => None,
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }
}

/// Stored principal row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalRow {
    pub id: [u8; 16],
    pub kind: PrincipalKind,
    pub role: PrincipalRole,
    pub subject: String,
    pub owner_id: Option<[u8; 16]>,
    pub invited_by: Option<[u8; 16]>,
    pub key_alg: Option<String>,
    pub public_key: Option<Vec<u8>>,
    pub created_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

/// Input parameters for creating a principal.
#[derive(Debug, Clone)]
pub struct NewPrincipal<'a> {
    pub kind: PrincipalKind,
    pub role: PrincipalRole,
    pub subject: &'a str,
    pub owner_id: Option<[u8; 16]>,
    pub invited_by: Option<[u8; 16]>,
    pub key_alg: Option<&'a str>,
    pub public_key: Option<&'a [u8]>,
    pub now_ms: i64,
}

/// Parameters for inserting a full Hub lease (with optional OBO user & DPoP thumbprint).
#[derive(Debug, Clone)]
pub struct NewHubLease<'a> {
    pub id: [u8; 16],
    pub root_lease_id: [u8; 16],
    pub parent_id: Option<[u8; 16]>,
    pub principal_id: [u8; 16],
    pub on_behalf_of_id: Option<[u8; 16]>,
    pub dpop_jkt: Option<&'a [u8]>,
    pub policy_hash: [u8; 32],
    pub budget_micros: Option<i64>,
    pub expires_at_ms: i64,
}

/// Stored paired Hub row (`paired_hubs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedHubRow {
    pub alias: String,
    pub endpoint: String,
    pub host_pk: [u8; 32],
    pub created_at_ms: i64,
}

impl Store {
    /// Creates a new principal and returns its UUIDv7 ID.
    pub fn insert_principal(&self, input: &NewPrincipal<'_>) -> Result<[u8; 16], StoreError> {
        let id = *Uuid::now_v7().as_bytes();
        self.conn.execute(
            queries::INSERT_PRINCIPAL,
            params![
                id.as_slice(),
                input.kind as i64,
                input.role as i64,
                input.subject,
                input.owner_id.as_ref().map(<[u8; 16]>::as_slice),
                input.invited_by.as_ref().map(<[u8; 16]>::as_slice),
                input.key_alg,
                input.public_key,
                input.now_ms,
            ],
        )?;
        Ok(id)
    }

    /// Fetches a principal by unique `subject`.
    pub fn get_principal_by_subject(
        &self,
        subject: &str,
    ) -> Result<Option<PrincipalRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_PRINCIPAL_BY_SUBJECT,
                [subject],
                map_principal_row,
            )
            .optional()?
            .transpose()
    }

    /// Fetches a principal by 16-byte UUIDv7 ID.
    pub fn get_principal_by_id(&self, id: [u8; 16]) -> Result<Option<PrincipalRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_PRINCIPAL_BY_ID,
                [id.as_slice()],
                map_principal_row,
            )
            .optional()?
            .transpose()
    }

    /// Fetches a principal by unique Ed25519/P-256 public key bytes.
    pub fn get_principal_by_pk(&self, pk: &[u8]) -> Result<Option<PrincipalRow>, StoreError> {
        self.conn
            .query_row(queries::SELECT_PRINCIPAL_BY_PK, [pk], map_principal_row)
            .optional()?
            .transpose()
    }

    /// Lists all bots/workloads owned by `owner_id` (used for cascading revoke).
    pub fn list_principals_by_owner(
        &self,
        owner_id: [u8; 16],
    ) -> Result<Vec<PrincipalRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_PRINCIPALS_BY_OWNER)?;
        let rows = stmt.query_map([owner_id.as_slice()], map_principal_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists all active principals with `role`.
    pub fn list_active_principals_by_role(
        &self,
        role: PrincipalRole,
    ) -> Result<Vec<PrincipalRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_ACTIVE_PRINCIPALS_BY_ROLE)?;
        let rows = stmt.query_map([role as i64], map_principal_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Counts active (unrevoked) `owner` principals (for the last-owner guard).
    pub fn count_active_owners(&self) -> Result<i64, StoreError> {
        self.conn
            .query_row(queries::COUNT_ACTIVE_OWNERS, [], |r| r.get(0))
            .map_err(StoreError::from)
    }

    /// Updates a principal's role and key material (re-activating if revoked).
    pub fn update_principal_role_and_key(
        &self,
        id: [u8; 16],
        role: PrincipalRole,
        key_alg: Option<&str>,
        public_key: Option<&[u8]>,
    ) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::UPDATE_PRINCIPAL_ROLE_AND_KEY,
            params![id.as_slice(), role as i64, key_alg, public_key],
        )?;
        Ok(affected == 1)
    }

    /// Marks a principal revoked at `now_ms`.
    pub fn revoke_principal_by_id(&self, id: [u8; 16], now_ms: i64) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::REVOKE_PRINCIPAL_BY_ID,
            params![now_ms, id.as_slice()],
        )?;
        Ok(affected == 1)
    }

    /// Serialize admission of fresh offline IDs so simultaneous first uses
    /// cannot overflow the per-root bound. Existing IDs skip the count.
    fn insert_child(&self, lease: &NewHubLease<'_>, limit: i64) -> Result<(), StoreError> {
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let count: i64 =
            tx.query_row(queries::COUNT_ROOT_CHILDREN, [lease.root_lease_id], |row| {
                row.get(0)
            })?;
        if count >= limit {
            return Err(StoreError::ChildLimit);
        }
        self.insert_hub_lease(lease)?;
        tx.commit()?;
        Ok(())
    }

    /// Concurrent first uses may race. Never allow an offline ID to be
    /// reparented or to impersonate an already registered root.
    pub(crate) fn remember_child(&self, lease: &NewHubLease<'_>) -> Result<(), StoreError> {
        let Some(parent) = lease.parent_id else {
            return Err(StoreError::LeaseConflict);
        };
        let current = match self.get_lease(lease.id)? {
            Some(row) => row,
            None => match self.insert_child(lease, 4096) {
                Ok(()) => return Ok(()),
                Err(e) => self.get_lease(lease.id)?.ok_or(e)?,
            },
        };
        if current.root_lease_id != lease.root_lease_id
            || current.id == current.root_lease_id
            || current.principal_id != lease.principal_id
            || current.budget_micros != lease.budget_micros
            || current.expires_at_ms != lease.expires_at_ms
            || current.revoked_at_ms.is_some()
        {
            return Err(StoreError::LeaseConflict);
        }
        if current.parent_id.is_none() {
            self.conn
                .execute(queries::BIND_LEGACY_PARENT, params![lease.id, parent])?;
            let bound = self.get_lease(lease.id)?.ok_or(StoreError::LeaseConflict)?;
            if bound.parent_id != Some(parent) || bound.revoked_at_ms.is_some() {
                return Err(StoreError::LeaseConflict);
            }
        } else if current.parent_id != Some(parent) {
            return Err(StoreError::LeaseConflict);
        }
        Ok(())
    }

    /// Inserts a Hub lease with optional OBO human principal and RFC 9449 DPoP thumbprint.
    pub fn insert_hub_lease(&self, lease: &NewHubLease<'_>) -> Result<(), StoreError> {
        self.conn.execute(
            queries::INSERT_LEASE,
            params![
                lease.id.as_slice(),
                lease.root_lease_id.as_slice(),
                lease.parent_id.as_ref().map(<[u8; 16]>::as_slice),
                lease.principal_id.as_slice(),
                lease.on_behalf_of_id.as_ref().map(<[u8; 16]>::as_slice),
                lease.dpop_jkt,
                lease.policy_hash.as_slice(),
                lease.budget_micros,
                lease.expires_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Lists all currently active leases for `principal_id`.
    pub fn list_active_leases_by_principal(
        &self,
        principal_id: [u8; 16],
        now_ms: i64,
    ) -> Result<Vec<LeaseRow>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(queries::LIST_ACTIVE_LEASES_BY_PRINCIPAL)?;
        let rows = stmt.query_map(params![principal_id.as_slice(), now_ms], map_lease_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists active leases sharing `root_lease_id`.
    pub fn list_active_leases_by_root(
        &self,
        root_lease_id: [u8; 16],
    ) -> Result<Vec<LeaseRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_ACTIVE_LEASES_BY_ROOT)?;
        let rows = stmt.query_map([root_lease_id.as_slice()], map_lease_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Revokes all active leases held by `principal_id`.
    pub fn revoke_leases_by_principal(
        &self,
        principal_id: [u8; 16],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let count = self.conn.execute(
            queries::REVOKE_LEASES_BY_PRINCIPAL,
            params![now_ms, principal_id.as_slice()],
        )?;
        Ok(count)
    }

    /// Revokes all active OBO leases acting on behalf of `user_id`.
    pub fn revoke_leases_by_obo(
        &self,
        user_id: [u8; 16],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let count = self.conn.execute(
            queries::REVOKE_LEASES_BY_OBO,
            params![now_ms, user_id.as_slice()],
        )?;
        Ok(count)
    }

    /// Persists or updates a paired remote Hub record.
    pub fn upsert_paired_hub(
        &self,
        alias: &str,
        endpoint: &str,
        host_pk: [u8; 32],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            queries::UPSERT_PAIRED_HUB,
            params![alias, endpoint, host_pk.as_slice(), now_ms],
        )?;
        Ok(())
    }

    /// Fetches a paired Hub record by alias.
    pub fn get_paired_hub(&self, alias: &str) -> Result<Option<PairedHubRow>, StoreError> {
        let row: Option<(String, Vec<u8>, i64)> = self
            .conn
            .query_row(queries::SELECT_PAIRED_HUB, [alias], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        match row {
            Some((endpoint, pk_vec, created_at_ms)) => {
                let host_pk: [u8; 32] = pk_vec
                    .try_into()
                    .map_err(|_| StoreError::InvalidUuid("paired_hubs.host_pk"))?;
                Ok(Some(PairedHubRow {
                    alias: alias.to_owned(),
                    endpoint,
                    host_pk,
                    created_at_ms,
                }))
            }
            None => Ok(None),
        }
    }

    /// Lists paired Hubs using indexed primary-key keyset pagination.
    pub fn list_paired_hubs(&self, limit: i64) -> Result<Vec<PairedHubRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_PAIRED_HUBS)?;
        let rows = stmt.query_map(params!["", limit], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (alias, endpoint, pk_vec, created_at_ms) = row?;
            let host_pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| StoreError::InvalidUuid("paired_hubs.host_pk"))?;
            out.push(PairedHubRow {
                alias,
                endpoint,
                host_pk,
                created_at_ms,
            });
        }
        Ok(out)
    }

    /// Deletes a paired Hub record by alias.
    pub fn delete_paired_hub(&self, alias: &str) -> Result<bool, StoreError> {
        let affected = self.conn.execute(queries::DELETE_PAIRED_HUB, [alias])?;
        Ok(affected > 0)
    }

    /// Persists a revoked offline/child `jti` tombstone so revocations survive Hub restarts.
    pub fn insert_revoked_jti(&self, jti: [u8; 16], now_ms: i64) -> Result<bool, StoreError> {
        let affected = self
            .conn
            .execute(queries::INSERT_REVOKED_JTI, params![jti.as_slice(), now_ms])?;
        Ok(affected > 0)
    }

    /// Returns `true` if `jti` was durably tombstoned in `revoked_jtis`.
    pub fn is_jti_revoked(&self, jti: [u8; 16]) -> Result<bool, StoreError> {
        let found: Option<i64> = self
            .conn
            .query_row(queries::SELECT_REVOKED_JTI, [jti.as_slice()], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(found.is_some())
    }
}

fn map_principal_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PrincipalRow, StoreError>> {
    let id_vec: Vec<u8> = row.get(0)?;
    let kind_raw: i64 = row.get(1)?;
    let role_raw: i64 = row.get(2)?;
    let subject: String = row.get(3)?;
    let owner_vec: Option<Vec<u8>> = row.get(4)?;
    let invited_vec: Option<Vec<u8>> = row.get(5)?;
    let key_alg: Option<String> = row.get(6)?;
    let public_key: Option<Vec<u8>> = row.get(7)?;
    let created_at_ms: i64 = row.get(8)?;
    let revoked_at_ms: Option<i64> = row.get(9)?;

    let res = (|| -> Result<PrincipalRow, StoreError> {
        Ok(PrincipalRow {
            id: decode_uuid(&id_vec, "principals.id")?,
            kind: PrincipalKind::from_i64(kind_raw)
                .ok_or(StoreError::InvalidUuid("principals.kind"))?,
            role: PrincipalRole::from_i64(role_raw)
                .ok_or(StoreError::InvalidUuid("principals.role"))?,
            subject,
            owner_id: match owner_vec {
                Some(v) => Some(decode_uuid(&v, "principals.owner_id")?),
                None => None,
            },
            invited_by: match invited_vec {
                Some(v) => Some(decode_uuid(&v, "principals.invited_by")?),
                None => None,
            },
            key_alg,
            public_key,
            created_at_ms,
            revoked_at_ms,
        })
    })();
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_root_rejects_new_children_but_recognizes_existing_ones() -> Result<(), StoreError> {
        let store = Store::open_in_memory()?;
        let principal_id = store.ensure_local_owner(0)?;
        store.put_policy([0; 32], &[0])?;
        let mut lease = NewHubLease {
            id: [1; 16],
            root_lease_id: [1; 16],
            parent_id: None,
            principal_id,
            on_behalf_of_id: None,
            dpop_jkt: None,
            policy_hash: [0; 32],
            budget_micros: None,
            expires_at_ms: 100,
        };
        store.insert_hub_lease(&lease)?;
        lease.parent_id = Some(lease.id);
        lease.id = [2; 16];
        store.insert_child(&lease, 1)?;
        lease.id = [3; 16];
        assert!(matches!(
            store.insert_child(&lease, 1),
            Err(StoreError::ChildLimit)
        ));
        assert!(store.get_lease(lease.id)?.is_none());
        lease.id = [2; 16];
        store.remember_child(&lease)?;
        Ok(())
    }
}
