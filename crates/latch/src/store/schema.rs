//! STRICT SQLite DDL and migration bootstrapper (complete 13-table v0 schema).

use rusqlite::Connection;

/// Current schema version recorded in `schema_meta`.
pub const SCHEMA_VERSION: i64 = 2;

/// Exact STRICT DDL matching `ARCHITECTURE.md` section 5 (all 13 tables).
pub const SCHEMA_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_meta (
  version INTEGER PRIMARY KEY
) STRICT;

CREATE TABLE IF NOT EXISTS key_canary (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  verifier BLOB NOT NULL
) STRICT;

-- 1. IDENTITY
CREATE TABLE IF NOT EXISTS principals (
  id                 BLOB PRIMARY KEY,
  kind               INTEGER NOT NULL,
  role               INTEGER NOT NULL DEFAULT 3,
  subject            TEXT NOT NULL UNIQUE,
  owner_id           BLOB REFERENCES principals(id),
  invited_by         BLOB REFERENCES principals(id),
  key_alg            TEXT,
  public_key         BLOB,
  created_at_ms      INTEGER NOT NULL,
  revoked_at_ms      INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_principals_active_role ON principals(role) WHERE revoked_at_ms IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_pk ON principals(public_key) WHERE public_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_principals_owner ON principals(owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_principals_invited_by ON principals(invited_by) WHERE invited_by IS NOT NULL;

-- 2. CUSTODY (standard rowid B-tree on blob-heavy account_secrets)
CREATE TABLE IF NOT EXISTS accounts (
  id                 BLOB PRIMARY KEY,
  owner_id           BLOB NOT NULL REFERENCES principals(id),
  route_key          TEXT NOT NULL,
  kind               TEXT NOT NULL,
  destination_origin TEXT NOT NULL,
  issuer             TEXT,
  token_origin       TEXT,
  config_json        TEXT NOT NULL,
  updated_at_ms      INTEGER NOT NULL,
  UNIQUE(owner_id, route_key)
) STRICT;

CREATE TABLE IF NOT EXISTS account_secrets (
  account_id         BLOB PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  generation         INTEGER NOT NULL DEFAULT 1,
  ciphertext         BLOB NOT NULL,
  rotated_at_ms      INTEGER NOT NULL
) STRICT;

-- 3. AUTHORITY (content-addressed policies + leases + atomic single-use gates)
CREATE TABLE IF NOT EXISTS policies (
  hash               BLOB PRIMARY KEY,
  snapshot           BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS leases (
  id                 BLOB PRIMARY KEY,
  root_lease_id      BLOB NOT NULL,
  parent_id          BLOB REFERENCES leases(id),
  principal_id       BLOB NOT NULL REFERENCES principals(id),
  on_behalf_of_id    BLOB REFERENCES principals(id),
  dpop_jkt           BLOB,
  policy_hash        BLOB NOT NULL REFERENCES policies(hash),
  budget_micros      INTEGER,
  expires_at_ms      INTEGER NOT NULL,
  revoked_at_ms      INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_leases_active ON leases(principal_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_parent ON leases(parent_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_root ON leases(root_lease_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_obo ON leases(on_behalf_of_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_exp ON leases(expires_at_ms) WHERE revoked_at_ms IS NULL;

CREATE TABLE IF NOT EXISTS revoked_jtis (
  jti                BLOB PRIMARY KEY,
  revoked_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS gates (
  id                 BLOB PRIMARY KEY,
  lease_id           BLOB NOT NULL REFERENCES leases(id),
  route              TEXT NOT NULL,
  request_digest     BLOB NOT NULL,
  display_summary    TEXT NOT NULL,
  status             INTEGER NOT NULL,
  expires_at_ms      INTEGER NOT NULL,
  decided_by         BLOB REFERENCES principals(id),
  decided_at_ms      INTEGER,
  consumed_at_ms     INTEGER,
  UNIQUE(lease_id, request_digest)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_gates_pending ON gates(expires_at_ms) WHERE status = 0;

-- 4. OPERATIONAL STATE (repo trust, stateful MCP sessions, paired hubs, pending OAuth)
CREATE TABLE IF NOT EXISTS repo_trust (
  repo_path          TEXT PRIMARY KEY,
  manifest_hash      BLOB NOT NULL,
  trusted_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS upstream_sessions (
  route_key          TEXT NOT NULL,
  client_key         TEXT NOT NULL,
  session_id         TEXT NOT NULL,
  protocol_ver       TEXT NOT NULL,
  updated_at_ms      INTEGER NOT NULL,
  PRIMARY KEY (route_key, client_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS paired_hubs (
  alias              TEXT PRIMARY KEY,
  endpoint           TEXT NOT NULL,
  host_pk            BLOB NOT NULL,
  created_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS oauth_pending (
  state              TEXT PRIMARY KEY,
  route_key          TEXT NOT NULL,
  pkce_verifier_ct   BLOB NOT NULL,
  expires_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- 5. LEDGER (UUIDv7 ordered events + <=24-row dimensional budget seeks)
CREATE TABLE IF NOT EXISTS events (
  id                 BLOB PRIMARY KEY,
  lease_id           BLOB NOT NULL,
  principal_id       BLOB NOT NULL,
  on_behalf_of_id    BLOB,
  route              TEXT NOT NULL,
  model              TEXT,
  decision           INTEGER NOT NULL,
  status             INTEGER NOT NULL,
  latency_us         INTEGER NOT NULL,
  input_tokens       INTEGER NOT NULL DEFAULT 0,
  output_tokens      INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_micros        INTEGER NOT NULL DEFAULT 0,
  pricing_ver        TEXT
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_events_lease ON events(lease_id, id);
CREATE INDEX IF NOT EXISTS idx_events_principal ON events(principal_id, id);
CREATE INDEX IF NOT EXISTS idx_events_route ON events(route, id);

CREATE TABLE IF NOT EXISTS budget_counters (
  scope_kind         INTEGER NOT NULL,
  scope_id           BLOB NOT NULL,
  bucket_hour_ms     INTEGER NOT NULL,
  calls              INTEGER NOT NULL DEFAULT 0,
  errors             INTEGER NOT NULL DEFAULT 0,
  cost_micros        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope_kind, scope_id, bucket_hour_ms)
) STRICT, WITHOUT ROWID;
"#;

/// Applies connection pragmas and initializes/migrates the schema.
///
/// Fails closed if the database already contains a schema version newer than [`SCHEMA_VERSION`].
pub fn initialize(conn: &Connection) -> Result<(), crate::store::StoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;",
    )?;
    conn.execute_batch(SCHEMA_DDL)?;
    let max_ver: Option<i64> = conn.query_row(
        crate::store::queries::SELECT_MAX_SCHEMA_VERSION,
        [],
        |row| row.get(0),
    )?;
    if let Some(db_ver) = max_ver
        && db_ver > SCHEMA_VERSION
    {
        return Err(crate::store::StoreError::UnsupportedSchemaVersion {
            db_ver,
            supported: SCHEMA_VERSION,
        });
    }
    conn.execute(
        "INSERT OR IGNORE INTO schema_meta (version) VALUES (?1)",
        [SCHEMA_VERSION],
    )?;
    Ok(())
}
