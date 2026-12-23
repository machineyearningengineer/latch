//! M2 persistence methods for policies, leases, single-use gates, repo trust, and budget counters.

use rusqlite::{OptionalExtension, params};
use uuid::Uuid;

use crate::store::{Store, StoreError, decode_uuid, queries};

/// Budget scope dimensions stored in `budget_counters.scope_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum BudgetScopeKind {
    Global = 1,
    Route = 2,
    Principal = 3,
    Repo = 4,
    Worktree = 5,
    Descendant = 6,
    Agent = 7,
}

/// Gate lifecycle states (`gates.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum GateStatus {
    Pending = 0,
    Approved = 1,
    Denied = 2,
    Consumed = 3,
}

/// Persisted lease row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRow {
    pub id: [u8; 16],
    pub root_lease_id: [u8; 16],
    pub parent_id: Option<[u8; 16]>,
    pub principal_id: [u8; 16],
    pub on_behalf_of_id: Option<[u8; 16]>,
    pub dpop_jkt: Option<Vec<u8>>,
    pub policy_hash: [u8; 32],
    pub budget_micros: Option<i64>,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

/// Parameters for inserting a new lease row.
#[derive(Debug, Clone)]
pub struct NewLease {
    pub id: [u8; 16],
    pub root_lease_id: [u8; 16],
    pub parent_id: Option<[u8; 16]>,
    pub principal_id: [u8; 16],
    pub policy_hash: [u8; 32],
    pub budget_micros: Option<i64>,
    pub expires_at_ms: i64,
}

/// Persisted single-use approval gate row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRow {
    pub id: [u8; 16],
    pub lease_id: [u8; 16],
    pub route: String,
    pub request_digest: [u8; 32],
    pub display_summary: String,
    pub status: i64,
    pub expires_at_ms: i64,
    pub decided_at_ms: Option<i64>,
    pub consumed_at_ms: Option<i64>,
}

/// Aggregated counters returned from a dimensional `budget_counters` window seek.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetWindowTotals {
    pub calls: i64,
    pub errors: i64,
    pub cost_micros: i64,
}

/// Stored repository TOFU trust record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoTrustRow {
    pub manifest_hash: [u8; 32],
    pub trusted_at_ms: i64,
}

impl Store {
    /// Stores a content-addressed policy snapshot if absent.
    pub fn put_policy(&self, hash: [u8; 32], snapshot: &[u8]) -> Result<(), StoreError> {
        self.conn.execute(
            queries::INSERT_POLICY_IF_ABSENT,
            params![hash.as_slice(), snapshot],
        )?;
        Ok(())
    }

    /// Reads a content-addressed policy snapshot by BLAKE3 hash.
    pub fn get_policy(&self, hash: [u8; 32]) -> Result<Option<Vec<u8>>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_POLICY_BY_HASH,
                params![hash.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Records a newly minted lease.
    pub fn insert_lease(&self, lease: &NewLease) -> Result<(), StoreError> {
        self.conn.execute(
            queries::INSERT_LEASE,
            params![
                lease.id.as_slice(),
                lease.root_lease_id.as_slice(),
                lease.parent_id.as_ref().map(<[u8; 16]>::as_slice),
                lease.principal_id.as_slice(),
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                lease.policy_hash.as_slice(),
                lease.budget_micros,
                lease.expires_at_ms,
            ],
        )?;
        Ok(())
    }

    /// Fetches a lease by ID.
    pub fn get_lease(&self, id: [u8; 16]) -> Result<Option<LeaseRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_LEASE_BY_ID,
                params![id.as_slice()],
                map_lease_row,
            )
            .optional()?
            .transpose()
    }

    /// Extends an agent session's lease, its `root` and the `link` under it, to `expires_at_ms`.
    /// False if either is revoked.
    pub fn renew_session_lease(
        &self,
        root: [u8; 16],
        link: [u8; 16],
        expires_at_ms: i64,
    ) -> Result<bool, StoreError> {
        let count = self.conn.execute(
            queries::RENEW_SESSION_LEASE,
            params![expires_at_ms, root.as_slice(), link.as_slice()],
        )?;
        Ok(count == 2)
    }

    /// Revokes a lease tree by `root_lease_id`, returning the number of revoked rows.
    pub fn revoke_lease_by_root(
        &self,
        root_lease_id: [u8; 16],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let count = self.conn.execute(
            queries::REVOKE_LEASE_BY_ROOT,
            params![now_ms, root_lease_id.as_slice()],
        )?;
        Ok(count)
    }

    /// Revokes a single lease by ID.
    pub fn revoke_lease_by_id(&self, id: [u8; 16], now_ms: i64) -> Result<bool, StoreError> {
        let count = self
            .conn
            .execute(queries::REVOKE_LEASE_BY_ID, params![now_ms, id.as_slice()])?;
        Ok(count > 0)
    }

    /// Creates a pending gate for `(lease_id, request_digest)` if absent, returning the row.
    /// Returns `None` when the gate is new and `route` already has `max_pending` live pending
    /// gates.
    #[allow(clippy::too_many_arguments)]
    pub fn create_or_get_gate(
        &self,
        lease_id: [u8; 16],
        route: &str,
        request_digest: [u8; 32],
        display_summary: &str,
        expires_at_ms: i64,
        now_ms: i64,
        max_pending: i64,
    ) -> Result<Option<GateRow>, StoreError> {
        let gate_id = *Uuid::now_v7().as_bytes();
        self.conn.execute(
            queries::INSERT_GATE_IF_ABSENT,
            params![
                gate_id.as_slice(),
                lease_id.as_slice(),
                route,
                request_digest.as_slice(),
                display_summary,
                expires_at_ms,
                now_ms,
                max_pending,
            ],
        )?;
        self.get_gate_by_lease_digest(lease_id, request_digest)
    }

    /// Fetches a gate by `(lease_id, request_digest)`.
    pub fn get_gate_by_lease_digest(
        &self,
        lease_id: [u8; 16],
        request_digest: [u8; 32],
    ) -> Result<Option<GateRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_GATE_BY_LEASE_DIGEST,
                params![lease_id.as_slice(), request_digest.as_slice()],
                map_gate_row,
            )
            .optional()?
            .transpose()
    }

    /// Fetches a gate by its UUIDv7 ID.
    pub fn get_gate_by_id(&self, gate_id: [u8; 16]) -> Result<Option<GateRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_GATE_BY_ID,
                params![gate_id.as_slice()],
                map_gate_row,
            )
            .optional()?
            .transpose()
    }

    /// Lists active unexpired pending gates ordered by soonest expiry.
    pub fn list_pending_gates(&self, now_ms: i64, limit: i64) -> Result<Vec<GateRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_PENDING_GATES)?;
        let rows = stmt.query_map(params![now_ms, limit], map_gate_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Only used for a unique, single-call MCP lease. HTTP callers can share a gate.
    pub(crate) fn expire_mcp_gate(
        &self,
        lease: [u8; 16],
        digest: [u8; 32],
        now: i64,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(queries::EXPIRE_MCP_GATE, params![lease, digest, now])?;
        Ok(())
    }

    /// Records an operator's approve/deny decision on a pending unexpired gate.
    pub fn decide_gate(
        &self,
        gate_id: [u8; 16],
        approved: bool,
        decided_by: [u8; 16],
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let next_status = if approved {
            GateStatus::Approved as i64
        } else {
            GateStatus::Denied as i64
        };
        let tx = self.conn.unchecked_transaction()?;
        let affected = tx.execute(
            queries::DECIDE_GATE,
            params![
                gate_id.as_slice(),
                next_status,
                decided_by.as_slice(),
                now_ms
            ],
        )?;
        if affected == 1 && approved {
            let gate = self.get_gate_by_id(gate_id)?.ok_or(StoreError::Presence)?;
            crate::presence::check(self.path.as_deref(), &gate, false)?;
        }
        tx.commit()?;
        Ok(affected == 1)
    }

    /// Atomically transitions an approved, unexpired gate from `1=approved` to `3=consumed`.
    ///
    /// Returns `Some(gate_id)` on the single winning consumption, or `None` on replay/unapproved.
    pub fn consume_approved_gate(
        &self,
        lease_id: [u8; 16],
        request_digest: [u8; 32],
        now_ms: i64,
    ) -> Result<Option<[u8; 16]>, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let affected = tx.execute(
            queries::CONSUME_APPROVED_GATE,
            params![lease_id.as_slice(), request_digest.as_slice(), now_ms],
        )?;
        if affected != 1 {
            return Ok(None);
        }
        let row = self
            .get_gate_by_lease_digest(lease_id, request_digest)?
            .ok_or(StoreError::Presence)?;
        crate::presence::check(self.path.as_deref(), &row, true)?;
        tx.commit()?;
        Ok(Some(row.id))
    }

    /// Reads the trusted TOFU digest for `canonical_repo_path`.
    pub fn get_repo_trust(
        &self,
        canonical_repo_path: &str,
    ) -> Result<Option<RepoTrustRow>, StoreError> {
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(queries::SELECT_REPO_TRUST, [canonical_repo_path], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        match row {
            Some((hash_vec, trusted_at_ms)) => Ok(Some(RepoTrustRow {
                manifest_hash: decode_hash32(&hash_vec, "repo_trust.manifest_hash")?,
                trusted_at_ms,
            })),
            None => Ok(None),
        }
    }

    /// Records or updates the TOFU digest for `canonical_repo_path`.
    pub fn upsert_repo_trust(
        &self,
        canonical_repo_path: &str,
        manifest_hash: [u8; 32],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            queries::UPSERT_REPO_TRUST,
            params![canonical_repo_path, manifest_hash.as_slice(), now_ms],
        )?;
        Ok(())
    }

    /// Removes the trusted TOFU record for `canonical_repo_path`.
    pub fn delete_repo_trust(&self, canonical_repo_path: &str) -> Result<bool, StoreError> {
        let changed = self
            .conn
            .execute(queries::DELETE_REPO_TRUST, [canonical_repo_path])?;
        Ok(changed > 0)
    }

    /// Adds settled call/error/cost deltas into an hourly `budget_counters` bucket.
    pub fn add_budget_counter_delta(
        &self,
        scope_kind: BudgetScopeKind,
        scope_id: &[u8],
        bucket_hour_ms: i64,
        calls: i64,
        errors: i64,
        cost_micros: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            queries::UPSERT_BUDGET_COUNTER,
            params![
                scope_kind as i64,
                scope_id,
                bucket_hour_ms,
                calls,
                errors,
                cost_micros,
            ],
        )?;
        Ok(())
    }

    /// Sums `budget_counters` over `[start_bucket_ms, end_bucket_ms]` (true <=24-row PK seek).
    pub fn sum_budget_window(
        &self,
        scope_kind: BudgetScopeKind,
        scope_id: &[u8],
        start_bucket_ms: i64,
        end_bucket_ms: i64,
    ) -> Result<BudgetWindowTotals, StoreError> {
        self.conn
            .query_row(
                queries::SUM_BUDGET_WINDOW,
                params![scope_kind as i64, scope_id, start_bucket_ms, end_bucket_ms],
                |r| {
                    Ok(BudgetWindowTotals {
                        calls: r.get(0)?,
                        errors: r.get(1)?,
                        cost_micros: r.get(2)?,
                    })
                },
            )
            .map_err(StoreError::from)
    }
}

pub(crate) fn map_lease_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<LeaseRow, StoreError>> {
    let id: Vec<u8> = row.get(0)?;
    let root_lease_id: Vec<u8> = row.get(1)?;
    let parent_id: Option<Vec<u8>> = row.get(2)?;
    let principal_id: Vec<u8> = row.get(3)?;
    let on_behalf_of_id: Option<Vec<u8>> = row.get(4)?;
    let dpop_jkt: Option<Vec<u8>> = row.get(5)?;
    let policy_hash: Vec<u8> = row.get(6)?;
    let budget_micros: Option<i64> = row.get(7)?;
    let expires_at_ms: i64 = row.get(8)?;
    let revoked_at_ms: Option<i64> = row.get(9)?;

    let res = (|| -> Result<LeaseRow, StoreError> {
        Ok(LeaseRow {
            id: decode_uuid(&id, "leases.id")?,
            root_lease_id: decode_uuid(&root_lease_id, "leases.root_lease_id")?,
            parent_id: match parent_id {
                Some(v) => Some(decode_uuid(&v, "leases.parent_id")?),
                None => None,
            },
            principal_id: decode_uuid(&principal_id, "leases.principal_id")?,
            on_behalf_of_id: match on_behalf_of_id {
                Some(v) => Some(decode_uuid(&v, "leases.on_behalf_of_id")?),
                None => None,
            },
            dpop_jkt,
            policy_hash: decode_hash32(&policy_hash, "leases.policy_hash")?,
            budget_micros,
            expires_at_ms,
            revoked_at_ms,
        })
    })();
    Ok(res)
}

pub(super) fn map_gate_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<GateRow, StoreError>> {
    let id: Vec<u8> = row.get(0)?;
    let lease_id: Vec<u8> = row.get(1)?;
    let route: String = row.get(2)?;
    let request_digest: Vec<u8> = row.get(3)?;
    let display_summary: String = row.get(4)?;
    let status: i64 = row.get(5)?;
    let expires_at_ms: i64 = row.get(6)?;
    let decided_at_ms: Option<i64> = row.get(8)?;
    let consumed_at_ms: Option<i64> = row.get(9)?;

    let res = (|| -> Result<GateRow, StoreError> {
        Ok(GateRow {
            id: decode_uuid(&id, "gates.id")?,
            lease_id: decode_uuid(&lease_id, "gates.lease_id")?,
            route,
            request_digest: decode_hash32(&request_digest, "gates.request_digest")?,
            display_summary,
            status,
            expires_at_ms,
            decided_at_ms,
            consumed_at_ms,
        })
    })();
    Ok(res)
}

fn decode_hash32(bytes: &[u8], col: &'static str) -> Result<[u8; 32], StoreError> {
    bytes.try_into().map_err(|_| StoreError::InvalidUuid(col))
}

#[cfg(test)]
impl Store {
    /// A lease with the ID `id`, for a test's gates.
    pub(crate) fn test_lease(&self, id: [u8; 16]) -> Result<(), StoreError> {
        let policy_hash = [5; 32];
        self.put_policy(policy_hash, b"snap")?;
        self.insert_lease(&NewLease {
            id,
            root_lease_id: id,
            parent_id: None,
            principal_id: self.ensure_local_owner(1)?,
            policy_hash,
            budget_micros: None,
            expires_at_ms: i64::MAX,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_use_gate_consume_blocks_replay() {
        let store = Store::open_in_memory().unwrap();
        let owner = store.ensure_local_owner(1_000).unwrap();
        let policy_hash = [5u8; 32];
        store.put_policy(policy_hash, b"snap").unwrap();

        let lease_id = *Uuid::now_v7().as_bytes();
        store
            .insert_lease(&NewLease {
                id: lease_id,
                root_lease_id: lease_id,
                parent_id: None,
                principal_id: owner,
                policy_hash,
                budget_micros: Some(1_000_000),
                expires_at_ms: 50_000,
            })
            .unwrap();

        let digest = [7u8; 32];
        let gate = store
            .create_or_get_gate(
                lease_id,
                "gmail",
                digest,
                "Send email to alice?",
                20_000,
                0,
                8,
            )
            .unwrap()
            .unwrap();
        assert_eq!(gate.status, GateStatus::Pending as i64);

        // Cannot consume while still pending.
        assert!(
            store
                .consume_approved_gate(lease_id, digest, 5_000)
                .unwrap()
                .is_none()
        );

        // Approve gate.
        assert!(store.decide_gate(gate.id, true, owner, 5_000).unwrap());

        // First consume wins atomically (1 -> 3).
        assert_eq!(
            store
                .consume_approved_gate(lease_id, digest, 5_100)
                .unwrap(),
            Some(gate.id)
        );

        // Second consume (replay attack) MUST return None!
        assert!(
            store
                .consume_approved_gate(lease_id, digest, 5_101)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pending_gates_are_capped_per_route() {
        let store = Store::open_in_memory().unwrap();
        let owner = store.ensure_local_owner(1_000).unwrap();
        let policy_hash = [5u8; 32];
        store.put_policy(policy_hash, b"snap").unwrap();
        let lease = |n: u8| {
            let id = [n; 16];
            store
                .insert_lease(&NewLease {
                    id,
                    root_lease_id: id,
                    parent_id: None,
                    principal_id: owner,
                    policy_hash,
                    budget_micros: None,
                    expires_at_ms: 50_000,
                })
                .unwrap();
            id
        };
        let gate = |lease_id, route: &str, d: u8, expires, now| {
            store
                .create_or_get_gate(lease_id, route, [d; 32], "x", expires, now, 2)
                .unwrap()
        };
        // One ephemeral lease per call, as MCP calls use.
        let (a, b, c, d) = (lease(1), lease(2), lease(3), lease(4));
        let first = gate(a, "mail", 1, 20_000, 1_000).unwrap();
        assert!(gate(b, "mail", 2, 20_000, 1_000).is_some());
        assert!(
            gate(c, "mail", 3, 20_000, 1_000).is_none(),
            "third pending gate on route"
        );
        assert_eq!(gate(a, "mail", 1, 20_000, 1_000), Some(first.clone()));
        assert!(
            gate(c, "drive", 3, 20_000, 1_000).is_some(),
            "other route unaffected"
        );
        // Decided and expired gates free their slot.
        assert!(store.decide_gate(first.id, false, owner, 2_000).unwrap());
        assert!(gate(c, "mail", 4, 20_000, 2_000).is_some());
        assert!(gate(d, "mail", 5, 20_000, 2_000).is_none());
        assert!(gate(d, "mail", 5, 30_000, 20_000).is_some());
    }

    #[test]
    fn budget_window_sums_hourly_buckets() {
        let store = Store::open_in_memory().unwrap();
        let h0 = 3_600_000i64 * 100;
        let h1 = 3_600_000i64 * 101;
        store
            .add_budget_counter_delta(BudgetScopeKind::Route, b"openai", h0, 2, 0, 120_000)
            .unwrap();
        store
            .add_budget_counter_delta(BudgetScopeKind::Route, b"openai", h1, 3, 1, 280_000)
            .unwrap();
        let totals = store
            .sum_budget_window(BudgetScopeKind::Route, b"openai", h0, h1)
            .unwrap();
        assert_eq!(totals.calls, 5);
        assert_eq!(totals.errors, 1);
        assert_eq!(totals.cost_micros, 400_000);
    }
}
