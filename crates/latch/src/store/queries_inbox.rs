//! SQL for the approval inbox and standing grants, audited by `cargo xtask gate-sql` with the
//! rest of [`super::queries::REGISTERED_QUERIES`].
//!
//! The tables are kept out of `schema::SCHEMA_DDL`, like `TASKS_DDL`, so adding them needs no
//! schema version bump: older binaries ignore extra tables. [`INBOX_DDL`] runs before each use.

use super::queries::RegisteredQuery;

/// Paired inbox devices, offers of standing grants beside gates, push subscriptions and
/// standing grants. Idempotent.
pub const INBOX_DDL: &str = r"
CREATE TABLE IF NOT EXISTS inbox_devices (
  kid           TEXT PRIMARY KEY,
  public_key    BLOB NOT NULL,
  label         TEXT NOT NULL,
  paired_at_ms  INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_inbox_devices_live ON inbox_devices(paired_at_ms) WHERE revoked_at_ms IS NULL;
CREATE TABLE IF NOT EXISTS inbox_offers (
  gate_id  BLOB PRIMARY KEY,
  agent    TEXT NOT NULL,
  identity TEXT NOT NULL,
  origin   TEXT NOT NULL,
  class    TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS standing_grants (
  id            BLOB PRIMARY KEY,
  agent         TEXT NOT NULL,
  identity      TEXT NOT NULL,
  origin        TEXT NOT NULL,
  class         TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  source_gate   BLOB
) STRICT;
CREATE INDEX IF NOT EXISTS idx_standing_grants_scope ON standing_grants(agent, identity, origin, class, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_standing_grants_live ON standing_grants(expires_at_ms) WHERE revoked_at_ms IS NULL;
";

pub const INSERT_INBOX_DEVICE: &str =
    "INSERT INTO inbox_devices (kid, public_key, label, paired_at_ms) VALUES (?1, ?2, ?3, ?4)";
pub const SELECT_INBOX_DEVICE: &str =
    "SELECT kid, public_key, label, paired_at_ms, revoked_at_ms FROM inbox_devices WHERE kid = ?1";
pub const LIST_INBOX_DEVICES: &str = "SELECT kid, public_key, label, paired_at_ms, revoked_at_ms FROM inbox_devices \
     WHERE revoked_at_ms IS NULL AND paired_at_ms >= ?1 ORDER BY paired_at_ms LIMIT ?2";
pub const REVOKE_INBOX_DEVICE: &str =
    "UPDATE inbox_devices SET revoked_at_ms = ?2 WHERE kid = ?1 AND revoked_at_ms IS NULL";

pub const UPSERT_INBOX_OFFER: &str = "INSERT OR REPLACE INTO inbox_offers (gate_id, agent, identity, origin, class) VALUES (?1, ?2, ?3, ?4, ?5)";
pub const SELECT_INBOX_OFFER: &str =
    "SELECT agent, identity, origin, class FROM inbox_offers WHERE gate_id = ?1";

pub const INSERT_STANDING_GRANT: &str = "INSERT INTO standing_grants (id, agent, identity, origin, class, created_at_ms, expires_at_ms, source_gate) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
pub const LIST_STANDING_GRANTS: &str = "SELECT id, agent, identity, origin, class, created_at_ms, expires_at_ms, revoked_at_ms, source_gate \
     FROM standing_grants WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1 ORDER BY expires_at_ms LIMIT ?2";
pub const FIND_STANDING_GRANT: &str = "SELECT id, agent, identity, origin, class, created_at_ms, expires_at_ms, revoked_at_ms, source_gate \
     FROM standing_grants WHERE agent = ?1 AND identity = ?2 AND origin = ?3 AND class = ?4 AND expires_at_ms > ?5 \
     AND revoked_at_ms IS NULL ORDER BY expires_at_ms DESC LIMIT 1";
pub const REVOKE_STANDING_GRANT: &str =
    "UPDATE standing_grants SET revoked_at_ms = ?2 WHERE id = ?1 AND revoked_at_ms IS NULL";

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
    q("UPSERT_INBOX_OFFER", UPSERT_INBOX_OFFER, false),
    q("SELECT_INBOX_OFFER", SELECT_INBOX_OFFER, true),
    q("INSERT_STANDING_GRANT", INSERT_STANDING_GRANT, false),
    q("LIST_STANDING_GRANTS", LIST_STANDING_GRANTS, true),
    q("FIND_STANDING_GRANT", FIND_STANDING_GRANT, true),
    q("REVOKE_STANDING_GRANT", REVOKE_STANDING_GRANT, true),
];
