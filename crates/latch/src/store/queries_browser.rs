//! SQL for what browser agents may be granted, the session leases issued from it, and the
//! revocation log (SEAM C1, C5).

use super::queries::RegisteredQuery;

/// Additive, like the browser policy tables: older binaries ignore them.
pub const BROWSER_LEASE_DDL: &str = "
CREATE TABLE IF NOT EXISTS browser_agent_grants (
  id            TEXT PRIMARY KEY,
  agent         TEXT NOT NULL,
  identities    TEXT NOT NULL,
  scopes        TEXT NOT NULL,
  direct        INTEGER NOT NULL CHECK (direct IN (0, 1)),
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_agent_grants_agent ON browser_agent_grants(agent);
CREATE INDEX IF NOT EXISTS idx_browser_agent_grants_live ON browser_agent_grants(expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE TABLE IF NOT EXISTS browser_leases (
  id            TEXT PRIMARY KEY,
  grant_id      TEXT NOT NULL REFERENCES browser_agent_grants(id),
  session       TEXT,
  agent         TEXT NOT NULL,
  identities    TEXT NOT NULL,
  scopes        TEXT NOT NULL,
  issued_at_ms  INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  parent_expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_leases_live ON browser_leases(parent_expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE TABLE IF NOT EXISTS session_agents (
  root_lease_id BLOB PRIMARY KEY REFERENCES leases(id),
  link_lease_id BLOB NOT NULL REFERENCES leases(id),
  agent         TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS browser_revocations (
  seq    INTEGER PRIMARY KEY AUTOINCREMENT,
  kind   TEXT NOT NULL CHECK (kind IN ('lease', 'agent', 'identity', 'device')),
  target TEXT NOT NULL,
  at_ms  INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS browser_relay_hosts (
  kid         TEXT PRIMARY KEY,
  public_key  BLOB NOT NULL CHECK (length(public_key) = 32),
  added_at_ms INTEGER NOT NULL
) STRICT;
";

pub const INSERT_AGENT_GRANT: &str = "INSERT INTO browser_agent_grants (id, agent, identities, scopes, direct, created_at_ms, expires_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
/// The agent's newest grant, live or not. By insertion, since a clock can go back.
pub const SELECT_AGENT_GRANT: &str = "SELECT id, agent, identities, scopes, direct, created_at_ms, expires_at_ms, revoked_at_ms FROM browser_agent_grants WHERE agent = ?1 ORDER BY rowid DESC LIMIT 1";
pub const SELECT_AGENT_GRANT_BY_ID: &str = "SELECT id, agent, identities, scopes, direct, created_at_ms, expires_at_ms, revoked_at_ms FROM browser_agent_grants WHERE id = ?1";
pub const LIST_AGENT_GRANTS: &str = "SELECT id, agent, identities, scopes, direct, created_at_ms, expires_at_ms, revoked_at_ms FROM browser_agent_grants WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1 ORDER BY expires_at_ms";
pub const REVOKE_AGENT_GRANT: &str =
    "UPDATE browser_agent_grants SET revoked_at_ms = ?2 WHERE id = ?1 AND revoked_at_ms IS NULL";
pub const NARROW_AGENT_GRANT: &str =
    "UPDATE browser_agent_grants SET identities = ?2 WHERE id = ?1";
pub const INSERT_BROWSER_LEASE: &str = "INSERT INTO browser_leases (id, grant_id, session, agent, identities, scopes, issued_at_ms, expires_at_ms, parent_expires_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
pub const SELECT_BROWSER_LEASE: &str = "SELECT id, grant_id, session, agent, identities, scopes, issued_at_ms, expires_at_ms, parent_expires_at_ms, revoked_at_ms FROM browser_leases WHERE id = ?1";
/// Leases that still count for something: a page request may be decided until the parent expires.
pub const LIST_BROWSER_LEASES: &str = "SELECT id, grant_id, session, agent, identities, scopes, issued_at_ms, expires_at_ms, parent_expires_at_ms, revoked_at_ms FROM browser_leases WHERE revoked_at_ms IS NULL AND parent_expires_at_ms > ?1 ORDER BY parent_expires_at_ms";
pub const REVOKE_BROWSER_LEASE: &str =
    "UPDATE browser_leases SET revoked_at_ms = ?2 WHERE id = ?1 AND revoked_at_ms IS NULL";
pub const INSERT_SESSION_AGENT: &str =
    "INSERT INTO session_agents (root_lease_id, link_lease_id, agent) VALUES (?1, ?2, ?3)";
pub const SELECT_SESSION_AGENT: &str =
    "SELECT link_lease_id, agent FROM session_agents WHERE root_lease_id = ?1";
pub const INSERT_BROWSER_REVOCATION: &str =
    "INSERT INTO browser_revocations (kind, target, at_ms) VALUES (?1, ?2, ?3)";
pub const LIST_BROWSER_REVOCATIONS: &str =
    "SELECT seq, kind, target, at_ms FROM browser_revocations WHERE seq > ?1 ORDER BY seq LIMIT ?2";
pub const LATEST_BROWSER_REVOCATION: &str =
    "SELECT seq FROM browser_revocations ORDER BY seq DESC LIMIT 1";

pub const INSERT_RELAY_HOST: &str = "INSERT INTO browser_relay_hosts (kid, public_key, added_at_ms) VALUES (?1, ?2, ?3) ON CONFLICT(kid) DO NOTHING";
pub const SELECT_RELAY_HOST: &str =
    "SELECT kid, public_key, added_at_ms FROM browser_relay_hosts WHERE kid = ?1";
pub const LIST_RELAY_HOSTS: &str =
    "SELECT kid, public_key, added_at_ms FROM browser_relay_hosts ORDER BY kid";
pub const DELETE_RELAY_HOST: &str = "DELETE FROM browser_relay_hosts WHERE kid = ?1";

const fn q(name: &'static str, sql: &'static str, explainable: bool) -> RegisteredQuery {
    RegisteredQuery {
        name,
        sql,
        explainable,
    }
}

/// Every statement above, for the query-plan audit. The newest log entry is one step along its
/// primary key, and every relay host is a few rows: the audit would call both scans.
pub const BROWSER_LEASE_QUERIES: &[RegisteredQuery] = &[
    q("INSERT_AGENT_GRANT", INSERT_AGENT_GRANT, false),
    q("SELECT_AGENT_GRANT", SELECT_AGENT_GRANT, true),
    q("SELECT_AGENT_GRANT_BY_ID", SELECT_AGENT_GRANT_BY_ID, true),
    q("LIST_AGENT_GRANTS", LIST_AGENT_GRANTS, true),
    q("REVOKE_AGENT_GRANT", REVOKE_AGENT_GRANT, true),
    q("NARROW_AGENT_GRANT", NARROW_AGENT_GRANT, true),
    q("INSERT_BROWSER_LEASE", INSERT_BROWSER_LEASE, false),
    q("SELECT_BROWSER_LEASE", SELECT_BROWSER_LEASE, true),
    q("LIST_BROWSER_LEASES", LIST_BROWSER_LEASES, true),
    q("REVOKE_BROWSER_LEASE", REVOKE_BROWSER_LEASE, true),
    q("INSERT_SESSION_AGENT", INSERT_SESSION_AGENT, false),
    q("SELECT_SESSION_AGENT", SELECT_SESSION_AGENT, true),
    q(
        "INSERT_BROWSER_REVOCATION",
        INSERT_BROWSER_REVOCATION,
        false,
    ),
    q("LIST_BROWSER_REVOCATIONS", LIST_BROWSER_REVOCATIONS, true),
    q(
        "LATEST_BROWSER_REVOCATION",
        LATEST_BROWSER_REVOCATION,
        false,
    ),
    q("INSERT_RELAY_HOST", INSERT_RELAY_HOST, false),
    q("SELECT_RELAY_HOST", SELECT_RELAY_HOST, true),
    q("LIST_RELAY_HOSTS", LIST_RELAY_HOSTS, false),
    q("DELETE_RELAY_HOST", DELETE_RELAY_HOST, true),
];
