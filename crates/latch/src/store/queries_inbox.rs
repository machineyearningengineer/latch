//! SQL for the approval inbox, audited by `cargo xtask gate-sql` with the
//! rest of [`super::queries::REGISTERED_QUERIES`].
//!
//! The tables are kept out of `schema::SCHEMA_DDL`, like `TASKS_DDL`, so adding them needs no
//! schema version bump: older binaries ignore extra tables. [`INBOX_DDL`] runs before each use.

use super::queries::RegisteredQuery;

/// Paired inbox devices, their push subscriptions, items already announced, the hash of the
/// recovery code, and an index to page through waiting gates. Idempotent.
pub const INBOX_DDL: &str = r"
CREATE TABLE IF NOT EXISTS inbox_devices (
  kid           TEXT PRIMARY KEY,
  public_key    BLOB NOT NULL,
  label         TEXT NOT NULL,
  paired_at_ms  INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_inbox_devices_live ON inbox_devices(paired_at_ms, kid) WHERE revoked_at_ms IS NULL;
CREATE TABLE IF NOT EXISTS inbox_push (
  kid           TEXT PRIMARY KEY,
  endpoint      TEXT NOT NULL,
  p256dh        BLOB NOT NULL,
  auth          BLOB NOT NULL,
  updated_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS inbox_notified (
  item  TEXT PRIMARY KEY,
  at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_inbox_notified_at ON inbox_notified(at_ms);
CREATE TABLE IF NOT EXISTS inbox_recovery (
  id                 INTEGER PRIMARY KEY CHECK (id = 1),
  hash               BLOB NOT NULL,
  made_at_ms         INTEGER NOT NULL,
  used               BLOB,
  used_by            TEXT,
  replace_passkey_by TEXT
) STRICT;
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

/// Stores a subscription only for a device that is still paired, so a subscribe racing an
/// unpair never brings the row back.
pub const UPSERT_INBOX_PUSH: &str = "INSERT INTO inbox_push (kid, endpoint, p256dh, auth, updated_at_ms) \
     SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS (SELECT 1 FROM inbox_devices WHERE kid = ?1 AND revoked_at_ms IS NULL) \
     ON CONFLICT(kid) DO UPDATE SET endpoint = excluded.endpoint, p256dh = excluded.p256dh, auth = excluded.auth, updated_at_ms = excluded.updated_at_ms";
pub const LIST_INBOX_PUSH: &str = "SELECT p.kid, p.endpoint, p.p256dh, p.auth FROM inbox_push p \
     WHERE p.kid > ?1 AND EXISTS (SELECT 1 FROM inbox_devices d WHERE d.kid = p.kid AND d.revoked_at_ms IS NULL) \
     ORDER BY p.kid LIMIT ?2";
pub const SELECT_INBOX_PUSH: &str =
    "SELECT kid, endpoint, p256dh, auth FROM inbox_push WHERE kid = ?1";
pub const DELETE_INBOX_PUSH: &str = "DELETE FROM inbox_push WHERE kid = ?1";
pub const DELETE_INBOX_PUSH_ENDPOINT: &str =
    "DELETE FROM inbox_push WHERE kid = ?1 AND endpoint = ?2";
pub const INSERT_INBOX_NOTIFIED: &str =
    "INSERT OR IGNORE INTO inbox_notified (item, at_ms) VALUES (?1, ?2)";
pub const PRUNE_INBOX_NOTIFIED: &str = "DELETE FROM inbox_notified WHERE at_ms < ?1";
/// For an ended login, `at_ms` is when it may be pushed again.
pub const SELECT_LOGIN_NOTICE: &str = "SELECT at_ms FROM inbox_notified WHERE item = ?1";
pub const PUT_LOGIN_NOTICE: &str = "INSERT INTO inbox_notified (item, at_ms) VALUES (?1, ?2) \
     ON CONFLICT(item) DO UPDATE SET at_ms = excluded.at_ms WHERE inbox_notified.at_ms <= ?3";

/// The new code of whoever holds the passkey, so it is not lost and nobody need replace it.
pub const REPLACE_INBOX_RECOVERY: &str = "INSERT INTO inbox_recovery (id, hash, made_at_ms) VALUES (1, ?1, ?2) \
     ON CONFLICT(id) DO UPDATE SET hash = excluded.hash, made_at_ms = excluded.made_at_ms, used = NULL, used_by = NULL, replace_passkey_by = NULL";
/// Burns the code `?1` for the next one. `?5` lets the recovered device replace the passkey.
pub const USE_INBOX_RECOVERY: &str = "UPDATE inbox_recovery SET hash = ?2, made_at_ms = ?3, used = ?1, used_by = ?4, \
     replace_passkey_by = CASE WHEN ?5 THEN ?4 END WHERE id = 1 AND hash = ?1";
/// A new next code for the device that just used `?1` and may not have heard the answer.
pub const REPEAT_INBOX_RECOVERY: &str = "UPDATE inbox_recovery SET hash = ?2 WHERE id = 1 AND used = ?1 AND used_by = ?3 AND made_at_ms > ?4 \
     AND EXISTS (SELECT 1 FROM inbox_devices WHERE kid = ?3 AND revoked_at_ms IS NULL)";
/// Every standing browser grant ends with a recovery.
pub const REVOKE_BROWSER_GRANTS: &str = "UPDATE browser_grants SET revoked_at_ms = ?1 WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1";
pub const SELECT_INBOX_PASSKEY_REPLACER: &str =
    "SELECT replace_passkey_by FROM inbox_recovery WHERE id = 1";
pub const CLEAR_INBOX_PASSKEY_REPLACER: &str =
    "UPDATE inbox_recovery SET replace_passkey_by = NULL WHERE id = 1";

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
    q("UPSERT_INBOX_PUSH", UPSERT_INBOX_PUSH, false),
    q("LIST_INBOX_PUSH", LIST_INBOX_PUSH, true),
    q("SELECT_INBOX_PUSH", SELECT_INBOX_PUSH, true),
    q("DELETE_INBOX_PUSH", DELETE_INBOX_PUSH, true),
    q(
        "DELETE_INBOX_PUSH_ENDPOINT",
        DELETE_INBOX_PUSH_ENDPOINT,
        true,
    ),
    q("INSERT_INBOX_NOTIFIED", INSERT_INBOX_NOTIFIED, false),
    q("PRUNE_INBOX_NOTIFIED", PRUNE_INBOX_NOTIFIED, true),
    q("SELECT_LOGIN_NOTICE", SELECT_LOGIN_NOTICE, true),
    q("PUT_LOGIN_NOTICE", PUT_LOGIN_NOTICE, false),
    q("REPLACE_INBOX_RECOVERY", REPLACE_INBOX_RECOVERY, false),
    q("USE_INBOX_RECOVERY", USE_INBOX_RECOVERY, true),
    q("REPEAT_INBOX_RECOVERY", REPEAT_INBOX_RECOVERY, true),
    // The browser tables are made when first used, so the audit's database has none.
    q("REVOKE_BROWSER_GRANTS", REVOKE_BROWSER_GRANTS, false),
    q(
        "SELECT_INBOX_PASSKEY_REPLACER",
        SELECT_INBOX_PASSKEY_REPLACER,
        true,
    ),
    q(
        "CLEAR_INBOX_PASSKEY_REPLACER",
        CLEAR_INBOX_PASSKEY_REPLACER,
        true,
    ),
];
