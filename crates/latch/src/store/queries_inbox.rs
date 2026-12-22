//! SQL for the approval inbox, audited by `cargo xtask gate-sql` with the
//! rest of [`super::queries::REGISTERED_QUERIES`].
//!
//! The tables are kept out of `schema::SCHEMA_DDL`, like `TASKS_DDL`, so adding them needs no
//! schema version bump: older binaries ignore extra tables. [`INBOX_DDL`] runs before each use.

use super::queries::RegisteredQuery;

/// Paired inbox devices, and an index to page through waiting gates. Idempotent.
pub const INBOX_DDL: &str = r"
CREATE TABLE IF NOT EXISTS inbox_devices (
  kid           TEXT PRIMARY KEY,
  public_key    BLOB NOT NULL,
  label         TEXT NOT NULL,
  paired_at_ms  INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_inbox_devices_live ON inbox_devices(paired_at_ms, kid) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_gates_inbox ON gates(expires_at_ms, id) WHERE status = 0;
";

pub const INSERT_INBOX_DEVICE: &str =
    "INSERT INTO inbox_devices (kid, public_key, label, paired_at_ms) VALUES (?1, ?2, ?3, ?4)";
pub const SELECT_INBOX_DEVICE: &str =
    "SELECT kid, public_key, label, paired_at_ms, revoked_at_ms FROM inbox_devices WHERE kid = ?1";
pub const LIST_INBOX_DEVICES: &str = "SELECT kid, public_key, label, paired_at_ms, revoked_at_ms FROM inbox_devices \
     WHERE revoked_at_ms IS NULL AND (paired_at_ms, kid) > (?1, ?2) ORDER BY paired_at_ms, kid LIMIT ?3";
pub const REVOKE_INBOX_DEVICE: &str =
    "UPDATE inbox_devices SET revoked_at_ms = ?2 WHERE kid = ?1 AND revoked_at_ms IS NULL";

/// Waiting gates a page at a time, soonest expiry first.
pub const LIST_INBOX_GATES: &str = "SELECT id, lease_id, route, request_digest, display_summary, status, expires_at_ms, decided_by, decided_at_ms, consumed_at_ms \
     FROM gates WHERE status = 0 AND expires_at_ms > ?1 AND (expires_at_ms, id) > (?2, ?3) ORDER BY expires_at_ms, id LIMIT ?4";
const fn q(name: &'static str, sql: &'static str, explainable: bool) -> RegisteredQuery {
    RegisteredQuery {
        name,
        sql,
        explainable,
    }
}

/// Every statement above, for the query-plan audit.
pub const INBOX_QUERIES: &[RegisteredQuery] = &[
    q("INSERT_INBOX_DEVICE", INSERT_INBOX_DEVICE, false),
    q("SELECT_INBOX_DEVICE", SELECT_INBOX_DEVICE, true),
    q("LIST_INBOX_DEVICES", LIST_INBOX_DEVICES, true),
    q("REVOKE_INBOX_DEVICE", REVOKE_INBOX_DEVICE, true),
    q("LIST_INBOX_GATES", LIST_INBOX_GATES, true),
];
