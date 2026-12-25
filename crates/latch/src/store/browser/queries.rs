//! SQL for what browser agents may be granted, the session leases issued from it, and the
//! revocation log (SEAM C1, C5).

use crate::store::queries::RegisteredQuery;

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
CREATE INDEX IF NOT EXISTS idx_browser_revocations_device ON browser_revocations(target) WHERE kind = 'device';
CREATE TABLE IF NOT EXISTS browser_relay_hosts (
  kid         TEXT PRIMARY KEY,
  public_key  BLOB NOT NULL CHECK (length(public_key) = 32),
  added_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS browser_devices (
  host_kid        TEXT NOT NULL,
  kid             TEXT NOT NULL,
  label           TEXT NOT NULL,
  requested_at_ms INTEGER NOT NULL,
  granted_at_ms   INTEGER,
  PRIMARY KEY (host_kid, kid)
) STRICT;
CREATE TABLE IF NOT EXISTS browser_decisions (
  decision_id  TEXT PRIMARY KEY,
  host_kid     TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  lease_id     TEXT,
  agent        TEXT,
  identity     TEXT NOT NULL,
  page         INTEGER NOT NULL CHECK (page IN (0, 1)),
  op           TEXT NOT NULL,
  class        TEXT NOT NULL,
  origin       TEXT NOT NULL,
  verdict      TEXT NOT NULL CHECK (verdict IN ('allow', 'gate', 'deny', 'reported')),
  detail       TEXT,
  request_id   TEXT UNIQUE REFERENCES browser_gates(request_id),
  at_ms        INTEGER NOT NULL,
  acp_session  TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_decisions_operation ON browser_decisions(host_kid, operation_id) WHERE request_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS browser_receipts (
  host_kid       TEXT NOT NULL,
  operation_id   TEXT NOT NULL,
  seq            INTEGER NOT NULL,
  epoch          INTEGER NOT NULL,
  outcome        TEXT NOT NULL CHECK (outcome IN ('done', 'refused', 'unknown')),
  reason         TEXT,
  approval_id    TEXT,
  at_ms          INTEGER NOT NULL,
  received_at_ms INTEGER NOT NULL,
  acp_session    TEXT,
  PRIMARY KEY (host_kid, operation_id)
) STRICT;
CREATE TABLE IF NOT EXISTS browser_passkeys (
  request_id    TEXT PRIMARY KEY REFERENCES browser_gates(request_id),
  host_kid      TEXT NOT NULL,
  operation_id  TEXT NOT NULL,
  user_verified INTEGER NOT NULL DEFAULT 0 CHECK (user_verified IN (0, 1)),
  UNIQUE (host_kid, operation_id)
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

/// A device or relay host that was removed, which is for good.
pub const DEVICE_REVOKED: &str =
    "SELECT 1 FROM browser_revocations WHERE kind = 'device' AND target = ?1 LIMIT 1";
pub const INSERT_RELAY_HOST: &str = "INSERT INTO browser_relay_hosts (kid, public_key, added_at_ms) VALUES (?1, ?2, ?3) ON CONFLICT(kid) DO NOTHING";
pub const SELECT_RELAY_HOST: &str =
    "SELECT kid, public_key, added_at_ms FROM browser_relay_hosts WHERE kid = ?1";
pub const LIST_RELAY_HOSTS: &str =
    "SELECT kid, public_key, added_at_ms FROM browser_relay_hosts ORDER BY kid";
pub const DELETE_RELAY_HOST: &str = "DELETE FROM browser_relay_hosts WHERE kid = ?1";
/// What a person allowed ends with the relay host.
pub const DELETE_HOST_DEVICES: &str = "DELETE FROM browser_devices WHERE host_kid = ?1";

pub const UPSERT_DEVICE: &str = "INSERT INTO browser_devices (host_kid, kid, label, requested_at_ms) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(host_kid, kid) DO UPDATE SET label = excluded.label";
/// The devices of a relay host that wait for a person.
pub const COUNT_WAITING_DEVICES: &str = "SELECT COUNT(*) FROM browser_devices d WHERE d.host_kid = ?1 AND d.granted_at_ms IS NULL AND NOT EXISTS (SELECT 1 FROM browser_revocations r WHERE r.kind = 'device' AND r.target = d.kid)";
/// The log alone says a device was removed, so nothing can disagree with it.
pub const SELECT_DEVICE: &str = "SELECT d.host_kid, d.kid, d.label, d.requested_at_ms, d.granted_at_ms, EXISTS (SELECT 1 FROM browser_revocations r WHERE r.kind = 'device' AND r.target = d.kid) FROM browser_devices d WHERE d.host_kid = ?1 AND d.kid = ?2";
/// Every device of a pinned relay host, removed ones too, in the order they asked.
pub const LIST_DEVICES: &str = "SELECT d.host_kid, d.kid, d.label, d.requested_at_ms, d.granted_at_ms, EXISTS (SELECT 1 FROM browser_revocations r WHERE r.kind = 'device' AND r.target = d.kid) FROM browser_relay_hosts h CROSS JOIN browser_devices d ON d.host_kid = h.kid ORDER BY d.rowid";
pub const GRANT_DEVICE: &str = "UPDATE browser_devices SET granted_at_ms = ?3 WHERE host_kid = ?1 AND kid = ?2 AND granted_at_ms IS NULL AND NOT EXISTS (SELECT 1 FROM browser_revocations r WHERE r.kind = 'device' AND r.target = ?2)";

pub const INSERT_BROWSER_DECISION: &str = "INSERT INTO browser_decisions (decision_id, host_kid, operation_id, lease_id, agent, identity, page, op, class, origin, verdict, detail, request_id, at_ms, acp_session) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)";
pub const SELECT_BROWSER_DECISION: &str = "SELECT decision_id, host_kid, operation_id, lease_id, agent, identity, page, op, class, origin, verdict, detail, request_id, at_ms, acp_session FROM browser_decisions WHERE decision_id = ?1";
/// The newest gate a relay host's operation opened.
pub const SELECT_OPERATION_GATE: &str = "SELECT g.request_id, g.decision_id, g.operation_id, g.lease_id, g.agent, g.identity, g.origin, g.class, g.epoch, g.ticket, g.evidence, g.kind, g.grants_standing, g.created_at_ms, g.expires_at_ms, g.outcome, g.approval_id, g.decided_at_ms FROM browser_decisions d JOIN browser_gates g ON g.request_id = d.request_id WHERE d.host_kid = ?1 AND d.operation_id = ?2 AND d.request_id IS NOT NULL ORDER BY d.rowid DESC LIMIT 1";
/// Gates of a relay host that a person answered, whose lease nothing has revoked since. `CROSS`
/// starts from the few gates that have not expired: this runs four times a second.
pub const LIST_ANSWERED_GATES: &str = "SELECT g.request_id, g.decision_id, g.operation_id, g.lease_id, g.agent, g.identity, g.origin, g.class, g.epoch, g.ticket, g.evidence, g.kind, g.grants_standing, g.created_at_ms, g.expires_at_ms, g.outcome, g.approval_id, g.decided_at_ms FROM browser_gates g CROSS JOIN browser_decisions d ON d.request_id = g.request_id CROSS JOIN browser_leases l ON l.id = g.lease_id WHERE g.expires_at_ms > ?2 AND g.outcome IN ('approved', 'denied') AND d.host_kid = ?1 AND l.revoked_at_ms IS NULL";
pub const DROP_BROWSER_GATE: &str = "UPDATE browser_gates SET outcome = 'revoked', decided_at_ms = ?2 WHERE request_id = ?1 AND outcome IS NULL";

pub const INSERT_BROWSER_RECEIPT: &str = "INSERT INTO browser_receipts (host_kid, operation_id, seq, epoch, outcome, reason, approval_id, at_ms, received_at_ms, acp_session) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) ON CONFLICT(host_kid, operation_id) DO NOTHING";
pub const SELECT_BROWSER_RECEIPT: &str = "SELECT host_kid, operation_id, seq, epoch, outcome, reason, approval_id, at_ms, received_at_ms, acp_session FROM browser_receipts WHERE host_kid = ?1 AND operation_id = ?2";
/// An operation asked about again may have had several gates.
pub const SELECT_ISSUED_APPROVAL: &str = "SELECT 1 FROM browser_decisions d JOIN browser_gates g ON g.request_id = d.request_id WHERE d.host_kid = ?1 AND d.operation_id = ?2 AND d.request_id IS NOT NULL AND g.approval_id = ?3";

pub const INSERT_PASSKEY_GATE: &str =
    "INSERT INTO browser_passkeys (request_id, host_kid, operation_id) VALUES (?1, ?2, ?3)";
/// The one gate a relay host's passkey sign-in opened.
pub const SELECT_PASSKEY_GATE: &str = "SELECT g.request_id, g.decision_id, g.operation_id, g.lease_id, g.agent, g.identity, g.origin, g.class, g.epoch, g.ticket, g.evidence, g.kind, g.grants_standing, g.created_at_ms, g.expires_at_ms, g.outcome, g.approval_id, g.decided_at_ms FROM browser_passkeys p JOIN browser_gates g ON g.request_id = p.request_id WHERE p.host_kid = ?1 AND p.operation_id = ?2";
/// Changes nothing for a gate that asks about anything else.
pub const VERIFY_PASSKEY_GATE: &str =
    "UPDATE browser_passkeys SET user_verified = ?2 WHERE request_id = ?1";
/// As [`LIST_ANSWERED_GATES`], but not once the sign-in has ended.
pub const LIST_ANSWERED_PASSKEYS: &str = "SELECT g.request_id, g.decision_id, g.operation_id, g.lease_id, g.agent, g.identity, g.origin, g.class, g.epoch, g.ticket, g.evidence, g.kind, g.grants_standing, g.created_at_ms, g.expires_at_ms, g.outcome, g.approval_id, g.decided_at_ms, p.user_verified FROM browser_gates g CROSS JOIN browser_passkeys p ON p.request_id = g.request_id CROSS JOIN browser_leases l ON l.id = g.lease_id WHERE g.expires_at_ms > ?2 AND g.outcome IN ('approved', 'denied') AND p.host_kid = ?1 AND l.revoked_at_ms IS NULL AND NOT EXISTS (SELECT 1 FROM browser_receipts r WHERE r.host_kid = p.host_kid AND r.operation_id = p.operation_id)";
pub const SELECT_ISSUED_PASSKEY_APPROVAL: &str = "SELECT 1 FROM browser_passkeys p JOIN browser_gates g ON g.request_id = p.request_id WHERE p.host_kid = ?1 AND p.operation_id = ?2 AND g.approval_id = ?3";

const fn q(name: &'static str, sql: &'static str, explainable: bool) -> RegisteredQuery {
    RegisteredQuery {
        name,
        sql,
        explainable,
    }
}

/// Every statement above, for the query-plan audit. The newest log entry is one step along its
/// primary key, and the relay hosts and their devices are a few rows: the audit would call them
/// scans.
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
    q("DEVICE_REVOKED", DEVICE_REVOKED, true),
    q("INSERT_RELAY_HOST", INSERT_RELAY_HOST, false),
    q("SELECT_RELAY_HOST", SELECT_RELAY_HOST, true),
    q("LIST_RELAY_HOSTS", LIST_RELAY_HOSTS, false),
    q("DELETE_RELAY_HOST", DELETE_RELAY_HOST, true),
    q("DELETE_HOST_DEVICES", DELETE_HOST_DEVICES, true),
    q("UPSERT_DEVICE", UPSERT_DEVICE, false),
    q("COUNT_WAITING_DEVICES", COUNT_WAITING_DEVICES, true),
    q("SELECT_DEVICE", SELECT_DEVICE, true),
    q("LIST_DEVICES", LIST_DEVICES, false),
    q("GRANT_DEVICE", GRANT_DEVICE, true),
    q("INSERT_BROWSER_DECISION", INSERT_BROWSER_DECISION, false),
    q("SELECT_BROWSER_DECISION", SELECT_BROWSER_DECISION, true),
    q("SELECT_OPERATION_GATE", SELECT_OPERATION_GATE, true),
    q("LIST_ANSWERED_GATES", LIST_ANSWERED_GATES, true),
    q("DROP_BROWSER_GATE", DROP_BROWSER_GATE, true),
    q("INSERT_BROWSER_RECEIPT", INSERT_BROWSER_RECEIPT, false),
    q("SELECT_BROWSER_RECEIPT", SELECT_BROWSER_RECEIPT, true),
    q("SELECT_ISSUED_APPROVAL", SELECT_ISSUED_APPROVAL, true),
    q("INSERT_PASSKEY_GATE", INSERT_PASSKEY_GATE, false),
    q("SELECT_PASSKEY_GATE", SELECT_PASSKEY_GATE, true),
    q("VERIFY_PASSKEY_GATE", VERIFY_PASSKEY_GATE, true),
    q("LIST_ANSWERED_PASSKEYS", LIST_ANSWERED_PASSKEYS, true),
    q(
        "SELECT_ISSUED_PASSKEY_APPROVAL",
        SELECT_ISSUED_PASSKEY_APPROVAL,
        true,
    ),
];
