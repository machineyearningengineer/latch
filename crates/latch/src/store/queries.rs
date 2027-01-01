//! Single centralized SQL query registry audited by `cargo xtask gate-sql`.
//!
//! Every DML/DQL query executed by `crates/latch` must be defined here so
//! `EXPLAIN QUERY PLAN` verifies zero unindexed `SCAN`s, zero `OFFSET`s, and
//! zero `USE TEMP B-TREE` sorts across the entire application.

use rusqlite::Connection;

/// Metadata for a registered SQL statement verified by `gate-sql`.
#[derive(Debug, Clone, Copy)]
pub struct RegisteredQuery {
    pub name: &'static str,
    pub sql: &'static str,
    pub explainable: bool,
}

// --- Schema Version Guard ---
pub const SELECT_MAX_SCHEMA_VERSION: &str = "SELECT MAX(version) FROM schema_meta";

// --- Offline Revoked JTIs ---
pub const INSERT_REVOKED_JTI: &str =
    "INSERT OR IGNORE INTO revoked_jtis (jti, revoked_at_ms) VALUES (?1, ?2)";
pub const SELECT_REVOKED_JTI: &str = "SELECT revoked_at_ms FROM revoked_jtis WHERE jti = ?1";

// --- Master Key Canary ---
pub const SELECT_KEY_CANARY: &str = "SELECT verifier FROM key_canary WHERE id = 1";

pub const INSERT_KEY_CANARY_IF_ABSENT: &str =
    "INSERT OR IGNORE INTO key_canary (id, verifier) VALUES (1, ?1)";

// --- Principals ---
pub const SELECT_PRINCIPAL_BY_SUBJECT: &str = "SELECT id, kind, role, subject, owner_id, invited_by, key_alg, public_key, created_at_ms, revoked_at_ms \
     FROM principals WHERE subject = ?1";

pub const SELECT_PRINCIPAL_BY_ID: &str = "SELECT id, kind, role, subject, owner_id, invited_by, key_alg, public_key, created_at_ms, revoked_at_ms \
     FROM principals WHERE id = ?1";

pub const SELECT_PRINCIPAL_BY_PK: &str = "SELECT id, kind, role, subject, owner_id, invited_by, key_alg, public_key, created_at_ms, revoked_at_ms \
     FROM principals WHERE public_key = ?1 AND public_key IS NOT NULL";

pub const LIST_PRINCIPALS_BY_OWNER: &str = "SELECT id, kind, role, subject, owner_id, invited_by, key_alg, public_key, created_at_ms, revoked_at_ms \
     FROM principals WHERE owner_id = ?1 AND owner_id IS NOT NULL";

pub const COUNT_ACTIVE_OWNERS: &str =
    "SELECT COUNT(*) FROM principals WHERE role = 1 AND revoked_at_ms IS NULL";

pub const LIST_ACTIVE_PRINCIPALS_BY_ROLE: &str = "SELECT id, kind, role, subject, owner_id, invited_by, key_alg, public_key, created_at_ms, revoked_at_ms \
     FROM principals WHERE role = ?1 AND revoked_at_ms IS NULL";

pub const INSERT_PRINCIPAL: &str = "INSERT INTO principals (id, kind, role, subject, owner_id, invited_by, key_alg, public_key, created_at_ms, revoked_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)";

pub const UPDATE_PRINCIPAL_ROLE_AND_KEY: &str = "UPDATE principals \
     SET role = ?2, key_alg = ?3, public_key = ?4, revoked_at_ms = NULL \
     WHERE id = ?1";

pub const REVOKE_PRINCIPAL_BY_ID: &str =
    "UPDATE principals SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL";

// --- Accounts & Secrets ---
pub const UPSERT_ACCOUNT: &str = "INSERT INTO accounts (id, owner_id, route_key, kind, destination_origin, issuer, token_origin, config_json, updated_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
     ON CONFLICT(owner_id, route_key) DO UPDATE SET \
       kind = excluded.kind, \
       destination_origin = excluded.destination_origin, \
       issuer = excluded.issuer, \
       token_origin = excluded.token_origin, \
       config_json = excluded.config_json, \
       updated_at_ms = excluded.updated_at_ms";

pub const SELECT_ACCOUNT_BY_OWNER_ROUTE: &str = "SELECT id, owner_id, route_key, kind, destination_origin, issuer, token_origin, config_json, updated_at_ms \
     FROM accounts WHERE owner_id = ?1 AND route_key = ?2";

pub const LIST_ACCOUNTS_BY_OWNER: &str = "SELECT id, owner_id, route_key, kind, destination_origin, issuer, token_origin, config_json, updated_at_ms \
     FROM accounts WHERE owner_id = ?1 ORDER BY route_key ASC";

pub const DELETE_ACCOUNT_BY_OWNER_ROUTE: &str =
    "DELETE FROM accounts WHERE owner_id = ?1 AND route_key = ?2";

pub const SELECT_ACCOUNT_SECRET: &str =
    "SELECT generation, ciphertext, rotated_at_ms FROM account_secrets WHERE account_id = ?1";

pub const INSERT_ACCOUNT_SECRET: &str = "INSERT INTO account_secrets (account_id, generation, ciphertext, rotated_at_ms) \
     VALUES (?1, 1, ?2, ?3)";

pub const CAS_UPDATE_ACCOUNT_SECRET: &str = "UPDATE account_secrets \
     SET generation = generation + 1, ciphertext = ?2, rotated_at_ms = ?3 \
     WHERE account_id = ?1 AND generation = ?4 AND ciphertext = ?5";

pub const DELETE_ACCOUNT_SECRET: &str = "DELETE FROM account_secrets WHERE account_id = ?1";

// --- Policies, Leases & Gates (M2) ---
pub const INSERT_POLICY_IF_ABSENT: &str =
    "INSERT OR IGNORE INTO policies (hash, snapshot) VALUES (?1, ?2)";

pub const SELECT_POLICY_BY_HASH: &str = "SELECT snapshot FROM policies WHERE hash = ?1";

pub const INSERT_LEASE: &str = "INSERT INTO leases (id, root_lease_id, parent_id, principal_id, on_behalf_of_id, dpop_jkt, policy_hash, budget_micros, expires_at_ms, revoked_at_ms) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)";

pub const EXPIRE_MCP_GATE: &str = "UPDATE gates SET expires_at_ms=?3 WHERE lease_id=?1 AND request_digest=?2 AND status=0 AND expires_at_ms>?3";
pub const EXPIRE_GATES: &str =
    "UPDATE gates SET expires_at_ms=?1 WHERE status=0 AND expires_at_ms>?1";
pub const COUNT_ROOT_CHILDREN: &str =
    "SELECT COUNT(*) FROM leases WHERE root_lease_id=?1 AND id<>?1 AND revoked_at_ms IS NULL";
pub const BIND_LEGACY_PARENT: &str = "UPDATE leases SET parent_id=?2 WHERE id=?1 AND parent_id IS NULL AND id<>root_lease_id AND revoked_at_ms IS NULL";
pub const SELECT_LEASE_BY_ID: &str = "SELECT id, root_lease_id, parent_id, principal_id, on_behalf_of_id, dpop_jkt, policy_hash, budget_micros, expires_at_ms, revoked_at_ms \
     FROM leases WHERE id = ?1";

pub const LIST_ACTIVE_LEASES_BY_PRINCIPAL: &str = "SELECT id, root_lease_id, parent_id, principal_id, on_behalf_of_id, dpop_jkt, policy_hash, budget_micros, expires_at_ms, revoked_at_ms \
     FROM leases WHERE principal_id = ?1 AND expires_at_ms > ?2 AND revoked_at_ms IS NULL";

/// Extends an agent session's two links, and never one that is revoked.
pub const RENEW_SESSION_LEASE: &str = "UPDATE leases SET expires_at_ms = MAX(expires_at_ms, ?1) WHERE id IN (?2, ?3) AND revoked_at_ms IS NULL";

pub const REVOKE_LEASE_BY_ROOT: &str =
    "UPDATE leases SET revoked_at_ms = ?1 WHERE root_lease_id = ?2 AND revoked_at_ms IS NULL";

pub const REVOKE_LEASE_BY_ID: &str =
    "UPDATE leases SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL";

pub const REVOKE_LEASES_BY_PRINCIPAL: &str =
    "UPDATE leases SET revoked_at_ms = ?1 WHERE principal_id = ?2 AND revoked_at_ms IS NULL";

pub const REVOKE_LEASES_BY_OBO: &str =
    "UPDATE leases SET revoked_at_ms = ?1 WHERE on_behalf_of_id = ?2 AND revoked_at_ms IS NULL";

pub const LIST_ACTIVE_LEASES_BY_ROOT: &str = "SELECT id, root_lease_id, parent_id, principal_id, on_behalf_of_id, dpop_jkt, policy_hash, budget_micros, expires_at_ms, revoked_at_ms \
     FROM leases WHERE root_lease_id = ?1 AND revoked_at_ms IS NULL";

/// Inserts a pending gate unless `?3` already has `?8` live pending gates (`?7` = now).
pub const INSERT_GATE_IF_ABSENT: &str = "INSERT OR IGNORE INTO gates (id, lease_id, route, request_digest, display_summary, status, expires_at_ms, decided_by, decided_at_ms, consumed_at_ms) \
     SELECT ?1, ?2, ?3, ?4, ?5, 0, ?6, NULL, NULL, NULL \
     WHERE (SELECT COUNT(*) FROM gates WHERE status = 0 AND expires_at_ms > ?7 AND route = ?3) < ?8";

pub const SELECT_GATE_BY_LEASE_DIGEST: &str = "SELECT id, lease_id, route, request_digest, display_summary, status, expires_at_ms, decided_by, decided_at_ms, consumed_at_ms \
     FROM gates WHERE lease_id = ?1 AND request_digest = ?2";

pub const SELECT_GATE_BY_ID: &str = "SELECT id, lease_id, route, request_digest, display_summary, status, expires_at_ms, decided_by, decided_at_ms, consumed_at_ms \
     FROM gates WHERE id = ?1";

pub const LIST_PENDING_GATES: &str = "SELECT id, lease_id, route, request_digest, display_summary, status, expires_at_ms, decided_by, decided_at_ms, consumed_at_ms \
     FROM gates WHERE status = 0 AND expires_at_ms > ?1 ORDER BY expires_at_ms ASC LIMIT ?2";

pub const DECIDE_GATE: &str = "UPDATE gates SET status = ?2, decided_by = ?3, decided_at_ms = ?4 \
     WHERE id = ?1 AND status = 0 AND expires_at_ms > ?4";

pub const CONSUME_APPROVED_GATE: &str = "UPDATE gates SET status = 3, consumed_at_ms = ?3 \
     WHERE lease_id = ?1 AND request_digest = ?2 AND status = 1 AND expires_at_ms > ?3";

/// Gates of a lease still waiting for the operator.
pub const COUNT_PENDING_LEASE_GATES: &str =
    "SELECT COUNT(*) FROM gates WHERE lease_id = ?1 AND status = 0 AND expires_at_ms > ?2";

pub const EXPIRE_LEASE_GATES: &str =
    "UPDATE gates SET expires_at_ms = ?2 WHERE lease_id = ?1 AND status = 0 AND expires_at_ms > ?2";

// --- Durable MCP Tasks (`mcp_tasks`, see `schema::TASKS_DDL`) ---
// A task this daemon creates is stored as `open` and reported as `working`. A daemon that does
// not claim before it dispatches stores and matches only `working`, so it never sees an `open`
// task, and a `working` row here is one such a daemon may have run.
pub const INSERT_TASK: &str = "INSERT INTO mcp_tasks (id, route, tool, arguments, acp_session, lease_expires_at_ms, status, outcome, created_at_ms, updated_at_ms, agent_pid, selection) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', NULL, ?7, ?7, ?8, ?9)";

pub const SELECT_TASK: &str = "SELECT id, route, tool, arguments, acp_session, lease_expires_at_ms, status, outcome, created_at_ms, updated_at_ms, agent_pid, selection \
     FROM mcp_tasks WHERE id = ?1";

pub const LIST_WORKING_TASKS: &str = "SELECT id, route, tool, arguments, acp_session, lease_expires_at_ms, status, outcome, created_at_ms, updated_at_ms, agent_pid, selection \
     FROM mcp_tasks WHERE status IN ('open', 'working')";

/// Settles a working task once; a cancelled or settled task keeps its outcome.
pub const FINISH_TASK: &str = "UPDATE mcp_tasks SET status = ?2, outcome = ?3, updated_at_ms = ?4 WHERE id = ?1 AND status IN ('open', 'working')";

/// Retention: settled tasks only. An unsettled one may still owe its unknown outcome's audit.
pub const DELETE_TASKS_BEFORE: &str =
    "DELETE FROM mcp_tasks WHERE created_at_ms < ?1 AND status NOT IN ('open', 'working')";

/// Claims a working task for its one dispatch. The stored outcome is what the task reports if the
/// daemon stops before the reply; a claimed task never dispatches again.
pub const CLAIM_TASK: &str =
    "UPDATE mcp_tasks SET outcome = ?2 WHERE id = ?1 AND status = 'open' AND outcome IS NULL";

/// Whether a call under this lease has an audit event with this decision: a recovered task's
/// dispatch was audited before the daemon stopped.
pub const HAS_LEASE_EVENT: &str =
    "SELECT 1 FROM events WHERE lease_id = ?1 AND decision = ?2 LIMIT 1";

/// Cancels a working task that has not been dispatched.
pub const CANCEL_TASK: &str = "UPDATE mcp_tasks SET status = 'cancelled', updated_at_ms = ?2 WHERE id = ?1 AND status = 'open' AND outcome IS NULL";

// --- Repo Trust, Sessions, Hubs & Pending OAuth ---
pub const SELECT_REPO_TRUST: &str =
    "SELECT manifest_hash, trusted_at_ms FROM repo_trust WHERE repo_path = ?1";

pub const UPSERT_REPO_TRUST: &str = "INSERT INTO repo_trust (repo_path, manifest_hash, trusted_at_ms) \
     VALUES (?1, ?2, ?3) \
     ON CONFLICT(repo_path) DO UPDATE SET \
       manifest_hash = excluded.manifest_hash, \
       trusted_at_ms = excluded.trusted_at_ms";

pub const DELETE_REPO_TRUST: &str = "DELETE FROM repo_trust WHERE repo_path = ?1";

pub const SELECT_UPSTREAM_SESSION: &str = "SELECT session_id, protocol_ver, updated_at_ms, url \
     FROM upstream_sessions WHERE route_key = ?1 AND client_key = ?2";

pub const UPSERT_UPSTREAM_SESSION: &str = "INSERT INTO upstream_sessions (route_key, client_key, session_id, protocol_ver, updated_at_ms, url) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
     ON CONFLICT(route_key, client_key) DO UPDATE SET \
       url = excluded.url, \
       session_id = excluded.session_id, \
       protocol_ver = excluded.protocol_ver, \
       updated_at_ms = excluded.updated_at_ms";

pub const DELETE_UPSTREAM_SESSION: &str =
    "DELETE FROM upstream_sessions WHERE route_key = ?1 AND client_key = ?2";

pub const DELETE_UPSTREAM_SESSION_IF: &str =
    "DELETE FROM upstream_sessions WHERE route_key = ?1 AND client_key = ?2 AND session_id = ?3";

pub const DELETE_ROUTE_UPSTREAM_SESSIONS: &str =
    "DELETE FROM upstream_sessions WHERE route_key = ?1";

pub const REPIN_UPSTREAM_SESSION: &str = "UPDATE upstream_sessions \
     SET session_id = ?4, protocol_ver = ?5, updated_at_ms = ?6 \
     WHERE route_key = ?1 AND client_key = ?2 AND session_id = ?3 AND url = ?7";

pub const PIN_NEW_UPSTREAM_SESSION: &str = "INSERT INTO upstream_sessions (route_key, client_key, session_id, protocol_ver, updated_at_ms, url) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(route_key, client_key) DO NOTHING";

pub const DELETE_CLIENT_UPSTREAM_SESSIONS: &str =
    "DELETE FROM upstream_sessions WHERE client_key = ?1";

pub const SELECT_PAIRED_HUB: &str =
    "SELECT endpoint, host_pk, created_at_ms FROM paired_hubs WHERE alias = ?1";

pub const UPSERT_PAIRED_HUB: &str = "INSERT INTO paired_hubs (alias, endpoint, host_pk, created_at_ms) \
     VALUES (?1, ?2, ?3, ?4) \
     ON CONFLICT(alias) DO UPDATE SET \
       endpoint = excluded.endpoint, \
       host_pk = excluded.host_pk, \
       created_at_ms = excluded.created_at_ms";

pub const LIST_PAIRED_HUBS: &str = "SELECT alias, endpoint, host_pk, created_at_ms \
     FROM paired_hubs WHERE alias > ?1 ORDER BY alias ASC LIMIT ?2";

pub const DELETE_PAIRED_HUB: &str = "DELETE FROM paired_hubs WHERE alias = ?1";

pub const INSERT_OAUTH_PENDING: &str = "INSERT OR REPLACE INTO oauth_pending (state, route_key, pkce_verifier_ct, expires_at_ms) \
     VALUES (?1, ?2, ?3, ?4)";

pub const SELECT_OAUTH_PENDING: &str = "SELECT route_key, pkce_verifier_ct, expires_at_ms \
     FROM oauth_pending WHERE state = ?1";

pub const DELETE_OAUTH_PENDING: &str = "DELETE FROM oauth_pending WHERE state = ?1";

/// Reads all of it, which is a row for each sign-in that is open.
pub const SWEEP_OAUTH_PENDING: &str = "DELETE FROM oauth_pending WHERE expires_at_ms <= ?1";

// --- Ledger & Dimensional Budget Counters ---
pub const INSERT_EVENT: &str = "INSERT INTO events (id, lease_id, principal_id, on_behalf_of_id, route, model, decision, status, latency_us, \
      input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, cost_micros, pricing_ver) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)";

pub const INSERT_CALL: &str =
    "INSERT INTO mcp_calls (lease_id, tool, listed_as) VALUES (?1, ?2, ?3)";

pub const SELECT_CALL: &str = "SELECT tool, listed_as FROM mcp_calls WHERE lease_id = ?1";

pub const LIST_RECENT_EVENTS: &str = "SELECT id, lease_id, principal_id, route, model, decision, status, latency_us, cost_micros \
     FROM events WHERE id < ?1 ORDER BY id DESC LIMIT ?2";

pub const LIST_RECENT_EVENTS_BY_ROUTE: &str = "SELECT id, lease_id, principal_id, route, model, decision, status, latency_us, cost_micros \
     FROM events WHERE route = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3";

pub const UPSERT_BUDGET_COUNTER: &str = "INSERT INTO budget_counters (scope_kind, scope_id, bucket_hour_ms, calls, errors, cost_micros) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
     ON CONFLICT(scope_kind, scope_id, bucket_hour_ms) DO UPDATE SET \
       calls = budget_counters.calls + excluded.calls, \
       errors = budget_counters.errors + excluded.errors, \
       cost_micros = budget_counters.cost_micros + excluded.cost_micros";

pub const SUM_BUDGET_WINDOW: &str = "SELECT COALESCE(SUM(calls), 0), COALESCE(SUM(errors), 0), COALESCE(SUM(cost_micros), 0) \
     FROM budget_counters WHERE scope_kind = ?1 AND scope_id = ?2 AND bucket_hour_ms >= ?3 AND bucket_hour_ms <= ?4";

pub const HOLD_BUDGET: &str = "INSERT INTO budget_holds(operation,scope_kind,scope_id,amount,created_ms) VALUES (?1,?2,?3,?4,?5)";
pub const GET_HOLDS: &str = "SELECT scope_kind,scope_id FROM budget_holds WHERE operation=?1";
pub const DELETE_HOLDS: &str = "DELETE FROM budget_holds WHERE operation=?1";
pub const HELD_BUDGET: &str =
    "SELECT COALESCE(SUM(amount),0) FROM budget_holds WHERE scope_kind=?1 AND scope_id=?2";
pub const LIST_HOLDS: &str =
    "SELECT operation,scope_id,amount,created_ms FROM budget_holds WHERE scope_kind=?1";
pub const LIST_SPEND: &str = "SELECT scope_id FROM budget_counters WHERE scope_kind=?1 AND bucket_hour_ms>=?2 AND bucket_hour_ms<=?3";
pub const TOTAL_HELD: &str = "SELECT COALESCE(SUM(amount),0) FROM budget_holds WHERE scope_kind=?1";
pub const TOTAL_SPENT: &str = "SELECT COALESCE(SUM(cost_micros),0) FROM budget_counters WHERE scope_kind=?1 AND bucket_hour_ms>=?2 AND bucket_hour_ms<=?3";
// Browser policy records (`store/browser.rs`, which lists them for `gate-sql`).
/// Only from a gate a person approved, that offered a standing grant.
pub const BROWSER_GRANT_FROM_GATE: &str = "INSERT INTO browser_grants (id, agent, identity, origin, class, created_at_ms, expires_at_ms, source_request_id) SELECT ?2, agent, identity, origin, class, ?3, ?4, request_id FROM browser_gates WHERE request_id = ?1 AND outcome = 'approved' AND grants_standing = 1";
pub const BROWSER_SITE_GRANT_CLASSES: &str = "SELECT class FROM browser_grants WHERE agent = ?1 AND identity = ?2 AND origin = ?3 AND revoked_at_ms IS NULL AND expires_at_ms > ?4";
pub const BROWSER_LIST_GRANTS: &str = "SELECT id, agent, identity, origin, class, created_at_ms, expires_at_ms, source_request_id FROM browser_grants WHERE expires_at_ms > ?1 AND revoked_at_ms IS NULL ORDER BY expires_at_ms";
pub const BROWSER_REVOKE_GRANT: &str = "UPDATE browser_grants SET revoked_at_ms = ?2 WHERE id = ?1 AND revoked_at_ms IS NULL AND expires_at_ms > ?2";
pub const BROWSER_INSERT_RELAXATION: &str = "INSERT INTO browser_relaxations (id, scope_kind, scope, caps_lifted, created_at_ms, expires_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
pub const BROWSER_LIVE_RELAXATION: &str = "SELECT MAX(caps_lifted) FROM browser_relaxations WHERE scope_kind = ?1 AND scope = ?2 AND revoked_at_ms IS NULL AND expires_at_ms > ?3";
pub const BROWSER_LIST_RELAXATIONS: &str = "SELECT id, scope_kind, scope, caps_lifted, created_at_ms, expires_at_ms FROM browser_relaxations WHERE expires_at_ms > ?1 AND revoked_at_ms IS NULL ORDER BY expires_at_ms";
pub const BROWSER_REVOKE_RELAXATION: &str = "UPDATE browser_relaxations SET revoked_at_ms = ?2 WHERE id = ?1 AND revoked_at_ms IS NULL AND expires_at_ms > ?2";
pub const BROWSER_SELECT_LEVEL: &str = "SELECT level FROM browser_levels WHERE identity = ?1";
pub const BROWSER_UPSERT_LEVEL: &str = "INSERT INTO browser_levels (identity, level, updated_at_ms) VALUES (?1, ?2, ?3) ON CONFLICT(identity) DO UPDATE SET level = excluded.level, updated_at_ms = excluded.updated_at_ms";
pub const BROWSER_INSERT_GATE: &str = "INSERT INTO browser_gates (request_id, decision_id, operation_id, lease_id, agent, identity, origin, class, epoch, ticket, evidence, kind, grants_standing, created_at_ms, expires_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)";
pub const BROWSER_SELECT_GATE: &str = "SELECT request_id, decision_id, operation_id, lease_id, agent, identity, origin, class, epoch, ticket, evidence, kind, grants_standing, created_at_ms, expires_at_ms, outcome, approval_id, decided_at_ms FROM browser_gates WHERE request_id = ?1";
pub const BROWSER_SELECT_PENDING_GATE: &str = "SELECT request_id, decision_id, operation_id, lease_id, agent, identity, origin, class, epoch, ticket, evidence, kind, grants_standing, created_at_ms, expires_at_ms, outcome, approval_id, decided_at_ms FROM browser_gates WHERE request_id = ?1 AND outcome IS NULL AND expires_at_ms > ?2";
pub const BROWSER_LIST_PENDING_GATES: &str = "SELECT request_id, decision_id, operation_id, lease_id, agent, identity, origin, class, epoch, ticket, evidence, kind, grants_standing, created_at_ms, expires_at_ms, outcome, approval_id, decided_at_ms FROM browser_gates WHERE expires_at_ms > ?1 AND outcome IS NULL ORDER BY expires_at_ms";
/// Ends every pending gate of a revoked lease, so a later answer signs nothing.
pub const BROWSER_CLOSE_LEASE_GATES: &str = "UPDATE browser_gates SET outcome = 'revoked', decided_at_ms = ?2 WHERE lease_id = ?1 AND outcome IS NULL AND expires_at_ms > ?2";
/// Settles a gate once: only a pending, unexpired gate changes, so a second
/// answer, or one after expiry, touches nothing.
pub const BROWSER_SETTLE_GATE: &str = "UPDATE browser_gates SET outcome = ?2, approval_id = ?3, decided_at_ms = ?4 WHERE request_id = ?1 AND outcome IS NULL AND expires_at_ms > ?4";

/// Complete list of queries audited by `gate-sql`.
pub const REGISTERED_QUERIES: &[RegisteredQuery] = &[
    RegisteredQuery {
        name: "HOLD_BUDGET",
        sql: HOLD_BUDGET,
        explainable: false,
    },
    RegisteredQuery {
        name: "GET_HOLDS",
        sql: GET_HOLDS,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_HOLDS",
        sql: DELETE_HOLDS,
        explainable: true,
    },
    RegisteredQuery {
        name: "HELD_BUDGET",
        sql: HELD_BUDGET,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_HOLDS",
        sql: LIST_HOLDS,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_SPEND",
        sql: LIST_SPEND,
        explainable: true,
    },
    RegisteredQuery {
        name: "TOTAL_HELD",
        sql: TOTAL_HELD,
        explainable: true,
    },
    RegisteredQuery {
        name: "TOTAL_SPENT",
        sql: TOTAL_SPENT,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_MAX_SCHEMA_VERSION",
        sql: SELECT_MAX_SCHEMA_VERSION,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_REVOKED_JTI",
        sql: INSERT_REVOKED_JTI,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_REVOKED_JTI",
        sql: SELECT_REVOKED_JTI,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_PRINCIPAL_BY_SUBJECT",
        sql: SELECT_PRINCIPAL_BY_SUBJECT,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_PRINCIPAL_BY_ID",
        sql: SELECT_PRINCIPAL_BY_ID,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_PRINCIPAL_BY_PK",
        sql: SELECT_PRINCIPAL_BY_PK,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_PRINCIPALS_BY_OWNER",
        sql: LIST_PRINCIPALS_BY_OWNER,
        explainable: true,
    },
    RegisteredQuery {
        name: "COUNT_ACTIVE_OWNERS",
        sql: COUNT_ACTIVE_OWNERS,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_ACTIVE_PRINCIPALS_BY_ROLE",
        sql: LIST_ACTIVE_PRINCIPALS_BY_ROLE,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_PRINCIPAL",
        sql: INSERT_PRINCIPAL,
        explainable: false,
    },
    RegisteredQuery {
        name: "UPDATE_PRINCIPAL_ROLE_AND_KEY",
        sql: UPDATE_PRINCIPAL_ROLE_AND_KEY,
        explainable: true,
    },
    RegisteredQuery {
        name: "REVOKE_PRINCIPAL_BY_ID",
        sql: REVOKE_PRINCIPAL_BY_ID,
        explainable: true,
    },
    RegisteredQuery {
        name: "UPSERT_ACCOUNT",
        sql: UPSERT_ACCOUNT,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_ACCOUNT_BY_OWNER_ROUTE",
        sql: SELECT_ACCOUNT_BY_OWNER_ROUTE,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_ACCOUNTS_BY_OWNER",
        sql: LIST_ACCOUNTS_BY_OWNER,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_ACCOUNT_BY_OWNER_ROUTE",
        sql: DELETE_ACCOUNT_BY_OWNER_ROUTE,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_ACCOUNT_SECRET",
        sql: SELECT_ACCOUNT_SECRET,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_ACCOUNT_SECRET",
        sql: INSERT_ACCOUNT_SECRET,
        explainable: false,
    },
    RegisteredQuery {
        name: "CAS_UPDATE_ACCOUNT_SECRET",
        sql: CAS_UPDATE_ACCOUNT_SECRET,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_ACCOUNT_SECRET",
        sql: DELETE_ACCOUNT_SECRET,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_POLICY_IF_ABSENT",
        sql: INSERT_POLICY_IF_ABSENT,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_POLICY_BY_HASH",
        sql: SELECT_POLICY_BY_HASH,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_LEASE",
        sql: INSERT_LEASE,
        explainable: false,
    },
    RegisteredQuery {
        name: "EXPIRE_MCP_GATE",
        sql: EXPIRE_MCP_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "EXPIRE_GATES",
        sql: EXPIRE_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "COUNT_ROOT_CHILDREN",
        sql: COUNT_ROOT_CHILDREN,
        explainable: true,
    },
    RegisteredQuery {
        name: "BIND_LEGACY_PARENT",
        sql: BIND_LEGACY_PARENT,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_LEASE_BY_ID",
        sql: SELECT_LEASE_BY_ID,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_ACTIVE_LEASES_BY_PRINCIPAL",
        sql: LIST_ACTIVE_LEASES_BY_PRINCIPAL,
        explainable: true,
    },
    RegisteredQuery {
        name: "REVOKE_LEASE_BY_ROOT",
        sql: REVOKE_LEASE_BY_ROOT,
        explainable: true,
    },
    RegisteredQuery {
        name: "REVOKE_LEASE_BY_ID",
        sql: REVOKE_LEASE_BY_ID,
        explainable: true,
    },
    RegisteredQuery {
        name: "REVOKE_LEASES_BY_PRINCIPAL",
        sql: REVOKE_LEASES_BY_PRINCIPAL,
        explainable: true,
    },
    RegisteredQuery {
        name: "REVOKE_LEASES_BY_OBO",
        sql: REVOKE_LEASES_BY_OBO,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_ACTIVE_LEASES_BY_ROOT",
        sql: LIST_ACTIVE_LEASES_BY_ROOT,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_GATE_IF_ABSENT",
        sql: INSERT_GATE_IF_ABSENT,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_GATE_BY_LEASE_DIGEST",
        sql: SELECT_GATE_BY_LEASE_DIGEST,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_GATE_BY_ID",
        sql: SELECT_GATE_BY_ID,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_PENDING_GATES",
        sql: LIST_PENDING_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "DECIDE_GATE",
        sql: DECIDE_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "CONSUME_APPROVED_GATE",
        sql: CONSUME_APPROVED_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_REPO_TRUST",
        sql: SELECT_REPO_TRUST,
        explainable: true,
    },
    RegisteredQuery {
        name: "UPSERT_REPO_TRUST",
        sql: UPSERT_REPO_TRUST,
        explainable: false,
    },
    RegisteredQuery {
        name: "DELETE_REPO_TRUST",
        sql: DELETE_REPO_TRUST,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_UPSTREAM_SESSION",
        sql: SELECT_UPSTREAM_SESSION,
        explainable: true,
    },
    RegisteredQuery {
        name: "UPSERT_UPSTREAM_SESSION",
        sql: UPSERT_UPSTREAM_SESSION,
        explainable: false,
    },
    RegisteredQuery {
        name: "DELETE_UPSTREAM_SESSION",
        sql: DELETE_UPSTREAM_SESSION,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_PAIRED_HUB",
        sql: SELECT_PAIRED_HUB,
        explainable: true,
    },
    RegisteredQuery {
        name: "UPSERT_PAIRED_HUB",
        sql: UPSERT_PAIRED_HUB,
        explainable: false,
    },
    RegisteredQuery {
        name: "LIST_PAIRED_HUBS",
        sql: LIST_PAIRED_HUBS,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_PAIRED_HUB",
        sql: DELETE_PAIRED_HUB,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_OAUTH_PENDING",
        sql: INSERT_OAUTH_PENDING,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_OAUTH_PENDING",
        sql: SELECT_OAUTH_PENDING,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_OAUTH_PENDING",
        sql: DELETE_OAUTH_PENDING,
        explainable: true,
    },
    RegisteredQuery {
        name: "SWEEP_OAUTH_PENDING",
        sql: SWEEP_OAUTH_PENDING,
        explainable: false,
    },
    RegisteredQuery {
        name: "INSERT_EVENT",
        sql: INSERT_EVENT,
        explainable: false,
    },
    RegisteredQuery {
        name: "INSERT_CALL",
        sql: INSERT_CALL,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_CALL",
        sql: SELECT_CALL,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_RECENT_EVENTS",
        sql: LIST_RECENT_EVENTS,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_RECENT_EVENTS_BY_ROUTE",
        sql: LIST_RECENT_EVENTS_BY_ROUTE,
        explainable: true,
    },
    RegisteredQuery {
        name: "UPSERT_BUDGET_COUNTER",
        sql: UPSERT_BUDGET_COUNTER,
        explainable: false,
    },
    RegisteredQuery {
        name: "SUM_BUDGET_WINDOW",
        sql: SUM_BUDGET_WINDOW,
        explainable: true,
    },
    RegisteredQuery {
        name: "SELECT_KEY_CANARY",
        sql: SELECT_KEY_CANARY,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_KEY_CANARY_IF_ABSENT",
        sql: INSERT_KEY_CANARY_IF_ABSENT,
        explainable: false,
    },
    RegisteredQuery {
        name: "EXPIRE_LEASE_GATES",
        sql: EXPIRE_LEASE_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "INSERT_TASK",
        sql: INSERT_TASK,
        explainable: false,
    },
    RegisteredQuery {
        name: "SELECT_TASK",
        sql: SELECT_TASK,
        explainable: true,
    },
    RegisteredQuery {
        name: "LIST_WORKING_TASKS",
        sql: LIST_WORKING_TASKS,
        explainable: true,
    },
    RegisteredQuery {
        name: "FINISH_TASK",
        sql: FINISH_TASK,
        explainable: true,
    },
    RegisteredQuery {
        name: "DELETE_TASKS_BEFORE",
        sql: DELETE_TASKS_BEFORE,
        explainable: true,
    },
    RegisteredQuery {
        name: "CLAIM_TASK",
        sql: CLAIM_TASK,
        explainable: true,
    },
    RegisteredQuery {
        name: "COUNT_PENDING_LEASE_GATES",
        sql: COUNT_PENDING_LEASE_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "HAS_LEASE_EVENT",
        sql: HAS_LEASE_EVENT,
        explainable: true,
    },
    RegisteredQuery {
        name: "CANCEL_TASK",
        sql: CANCEL_TASK,
        explainable: true,
    },
];

/// Audits every query in [`REGISTERED_QUERIES`] with `EXPLAIN QUERY PLAN`.
pub fn audit_query_plans(conn: &Connection) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut reports = Vec::with_capacity(REGISTERED_QUERIES.len());
    let mut failures = Vec::new();

    for entry in REGISTERED_QUERIES
        .iter()
        .chain(super::queries_inbox::INBOX_QUERIES)
        .chain(super::queries_custody::MOVE_QUERIES)
        .chain(super::browser::BROWSER_QUERIES)
        .chain(super::browser::queries::BROWSER_LEASE_QUERIES)
    {
        let upper = entry.sql.to_ascii_uppercase();
        if upper.contains(" OFFSET ") {
            failures.push(format!(
                "{}: OFFSET is banned (use keyset pagination)",
                entry.name
            ));
        }

        if !entry.explainable {
            conn.prepare(entry.sql)
                .map_err(|e| format!("{}: SQL syntax/schema error: {e}", entry.name))?;
            continue;
        }

        let explain_sql = format!("EXPLAIN QUERY PLAN {}", entry.sql);
        let mut stmt = conn
            .prepare(&explain_sql)
            .map_err(|e| format!("{}: EXPLAIN prepare failed: {e}", entry.name))?;
        let dummy_params = vec![rusqlite::types::Value::Null; stmt.parameter_count()];
        let details: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(dummy_params), |row| {
                row.get::<_, String>(3)
            })
            .map_err(|e| format!("{}: EXPLAIN execution failed: {e}", entry.name))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: EXPLAIN row decode failed: {e}", entry.name))?;

        for line in &details {
            let line_up = line.to_ascii_uppercase();
            if line_up.starts_with("SCAN ") || line_up.contains(" SCAN ") {
                failures.push(format!(
                    "{}: unindexed SCAN in plan -> `{line}`",
                    entry.name
                ));
            }
            if line_up.contains("USE TEMP B-TREE") {
                failures.push(format!(
                    "{}: USE TEMP B-TREE in plan -> `{line}`",
                    entry.name
                ));
            }
        }
        reports.push((entry.name.to_owned(), details));
    }

    if failures.is_empty() {
        Ok(reports)
    } else {
        Err(format!(
            "gate-sql violations:\n  - {}",
            failures.join("\n  - ")
        ))
    }
}

#[cfg(test)]
#[path = "queries_tests.rs"]
mod tests;
