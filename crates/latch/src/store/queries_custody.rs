//! Registered queries and tables for OAuth tokens moving between machines (`custody_moves.rs`),
//! for pushes that change a route's URL (`custody_pushes.rs`), and for moves of home (`home_move.rs`).

use super::queries::RegisteredQuery;

pub const MOVES_DDL: &str = r"
CREATE TABLE IF NOT EXISTS custody_fences (
  account_id    BLOB PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  transfer_id   BLOB NOT NULL,
  destination   TEXT NOT NULL,
  hub_alias     TEXT,
  ciphertext    BLOB NOT NULL,
  created_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS custody_decisions (
  transfer_id   BLOB PRIMARY KEY,
  took          INTEGER NOT NULL,
  decided_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS custody_machine (
  one INTEGER PRIMARY KEY CHECK (one = 1),
  id  BLOB NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS custody_pushes (
  route_key TEXT PRIMARY KEY,
  url       TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS custody_home_move (
  one    INTEGER PRIMARY KEY CHECK (one = 1),
  record TEXT NOT NULL
) STRICT;
";

pub const REPLACE_ACCOUNT_SECRET: &str = "INSERT INTO account_secrets (account_id, generation, ciphertext, rotated_at_ms) \
     VALUES (?1, 1, ?2, ?3) ON CONFLICT (account_id) DO UPDATE \
     SET generation = generation + 1, ciphertext = excluded.ciphertext, rotated_at_ms = excluded.rotated_at_ms";
pub const INSERT_FENCE: &str = "INSERT INTO custody_fences (account_id, transfer_id, destination, hub_alias, ciphertext, created_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
pub const SELECT_FENCE: &str = "SELECT account_id, transfer_id, destination, hub_alias, ciphertext, created_at_ms \
     FROM custody_fences WHERE account_id = ?1";
pub const LIST_FENCES: &str = "SELECT f.account_id, f.transfer_id, f.destination, f.hub_alias, f.ciphertext, f.created_at_ms, a.route_key \
     FROM accounts a JOIN custody_fences f ON f.account_id = a.id WHERE a.owner_id = ?1 \
     AND NOT EXISTS (SELECT 1 FROM account_secrets s WHERE s.account_id = a.id) ORDER BY a.route_key";
pub const DELETE_FENCE: &str = "DELETE FROM custody_fences WHERE account_id = ?1";
pub const SELECT_DECISION: &str = "SELECT took FROM custody_decisions WHERE transfer_id = ?1";
pub const INSERT_DECISION: &str =
    "INSERT INTO custody_decisions (transfer_id, took, decided_at_ms) VALUES (?1, ?2, ?3)";
pub const INSERT_MACHINE: &str = "INSERT OR IGNORE INTO custody_machine (one, id) VALUES (1, ?1)";
pub const SELECT_MACHINE: &str = "SELECT id FROM custody_machine WHERE one = 1";

pub const INSERT_PUSH: &str =
    "INSERT OR IGNORE INTO custody_pushes (route_key, url) VALUES (?1, ?2)";
pub const SELECT_PUSH: &str = "SELECT url FROM custody_pushes WHERE route_key = ?1";
pub const LIST_PUSHES: &str = "SELECT route_key, url FROM custody_pushes";
pub const LIST_HOLDERS: &str = "SELECT a.owner_id FROM accounts a WHERE a.route_key = ?1 \
     AND (EXISTS (SELECT 1 FROM account_secrets s WHERE s.account_id = a.id) \
     OR EXISTS (SELECT 1 FROM custody_fences f WHERE f.account_id = a.id))";
pub const DELETE_PUSH: &str = "DELETE FROM custody_pushes WHERE route_key = ?1";

pub const PUT_HOME_MOVE: &str =
    "INSERT OR REPLACE INTO custody_home_move (one, record) VALUES (1, ?1)";
pub const SELECT_HOME_MOVE: &str = "SELECT record FROM custody_home_move WHERE one = 1";

pub const MOVE_QUERIES: &[RegisteredQuery] = &[
    // Reads the whole table, which has a row for each person and route.
    RegisteredQuery {
        name: "LIST_HOLDERS",
        sql: LIST_HOLDERS,
        explainable: false,
    },
    RegisteredQuery {
        name: "PUT_HOME_MOVE",
        sql: PUT_HOME_MOVE,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_HOME_MOVE",
        sql: SELECT_HOME_MOVE,
        explainable: true,
    },
    RegisteredQuery {
        name: "REPLACE_ACCOUNT_SECRET",
        sql: REPLACE_ACCOUNT_SECRET,
        explainable: false,
    },
    RegisteredQuery {
        name: "INSERT_FENCE",
        sql: INSERT_FENCE,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_FENCE",
        sql: SELECT_FENCE,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_FENCES",
        sql: LIST_FENCES,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_FENCE",
        sql: DELETE_FENCE,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_DECISION",
        sql: SELECT_DECISION,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_DECISION",
        sql: INSERT_DECISION,
        explainable: false,
    },
    RegisteredQuery {
        name: "INSERT_MACHINE",
        sql: INSERT_MACHINE,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_MACHINE",
        sql: SELECT_MACHINE,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_PUSH",
        sql: INSERT_PUSH,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_PUSH",
        sql: SELECT_PUSH,
        explainable: true,
    },
    // Reads the whole table: it holds a row only while a push is not finished.
    RegisteredQuery {
        name: "LIST_PUSHES",
        sql: LIST_PUSHES,
        explainable: false,
    },
    RegisteredQuery {
        name: "DELETE_PUSH",
        sql: DELETE_PUSH,
        explainable: true,
    },
    RegisteredQuery {
        name: "PUT_FAILED_RENEWAL",
        sql: PUT_FAILED_RENEWAL,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_FAILED_RENEWAL",
        sql: SELECT_FAILED_RENEWAL,
        explainable: true,
    },
];

/// The last failed renewal of each login, for the sealed login it was about. Made when first
/// written, and kept out of `SCHEMA_DDL` so adding it needs no version bump.
pub(crate) const RENEWALS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS failed_renewals (
  account_id    BLOB PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  secret_sha256 BLOB NOT NULL,
  why           TEXT NOT NULL,
  needs_login   INTEGER NOT NULL CHECK (needs_login IN (0, 1)),
  at_ms         INTEGER NOT NULL
) STRICT;
"#;

pub(crate) const PUT_FAILED_RENEWAL: &str = "INSERT OR REPLACE INTO failed_renewals
 (account_id, secret_sha256, why, needs_login, at_ms) VALUES (?1, ?2, ?3, ?4, ?5)";
pub(crate) const SELECT_FAILED_RENEWAL: &str = "SELECT secret_sha256, why, needs_login, at_ms
 FROM failed_renewals WHERE account_id = ?1";

/// Makes every `what` (`INSERT`, `DELETE`) on a stored secret fail, as on a full disk.
#[cfg(test)]
pub(crate) fn fail_secret(what: &str) -> String {
    format!(
        "CREATE TRIGGER no BEFORE {what} ON account_secrets BEGIN SELECT RAISE(ABORT, 'disk is full'); END"
    )
}
