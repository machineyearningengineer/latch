//! Browser policy records (PLAN L4): standing grants, a person's trusted
//! relaxations, each Identity's base level, and gates waiting on a person.
//!
//! The tables are additive, like `mcp_tasks`: older binaries ignore them, so
//! adding them needs no schema version.

mod decisions;
mod devices;
mod leases;
pub(super) mod queries;

pub use decisions::{BrowserDecision, BrowserReceipt};
pub use devices::{Device, MAX_WAITING_DEVICES};
pub(crate) use leases::valid_agent;
pub use leases::{
    AgentGrant, BrowserLease, BrowserRevoke, REVOCATION_PAGE, RelayHost, Revocation, Revoked,
    SessionLinks, identity_prefix,
};

use rusqlite::{OptionalExtension, params};

use super::queries::{self as shared, RegisteredQuery};
use super::{Store, StoreError};

pub(crate) const BROWSER_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS browser_grants (
  id            TEXT PRIMARY KEY,
  agent         TEXT NOT NULL,
  identity      TEXT NOT NULL,
  origin        TEXT NOT NULL,
  class         TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  source_request_id TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_grants_site ON browser_grants(agent, identity, origin);
CREATE INDEX IF NOT EXISTS idx_browser_grants_expiry ON browser_grants(expires_at_ms);
CREATE TABLE IF NOT EXISTS browser_relaxations (
  id            TEXT PRIMARY KEY,
  scope_kind    TEXT NOT NULL CHECK (scope_kind IN ('identity', 'route')),
  scope         TEXT NOT NULL,
  caps_lifted   INTEGER NOT NULL CHECK (caps_lifted IN (0, 1)),
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_relaxations_scope ON browser_relaxations(scope_kind, scope);
CREATE INDEX IF NOT EXISTS idx_browser_relaxations_expiry ON browser_relaxations(expires_at_ms);
CREATE TABLE IF NOT EXISTS browser_levels (
  identity      TEXT PRIMARY KEY,
  level         TEXT NOT NULL CHECK (level IN ('strict', 'default')),
  updated_at_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS browser_gates (
  request_id      TEXT PRIMARY KEY,
  decision_id     TEXT NOT NULL UNIQUE,
  operation_id    TEXT NOT NULL,
  lease_id        TEXT NOT NULL,
  agent           TEXT NOT NULL,
  identity        TEXT NOT NULL,
  origin          TEXT NOT NULL,
  class           TEXT NOT NULL,
  epoch           INTEGER NOT NULL,
  ticket          TEXT NOT NULL,
  evidence        TEXT,
  kind            TEXT NOT NULL CHECK (kind IN ('ask', 'human_step')),
  grants_standing INTEGER NOT NULL CHECK (grants_standing IN (0, 1)),
  created_at_ms   INTEGER NOT NULL,
  expires_at_ms   INTEGER NOT NULL,
  outcome         TEXT CHECK (outcome IN ('approved', 'denied', 'revoked')),
  approval_id     TEXT UNIQUE,
  decided_at_ms   INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_gates_expiry ON browser_gates(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_browser_gates_lease ON browser_gates(lease_id);
"#;

/// The browser queries `gate-sql` audits.
pub(crate) const BROWSER_QUERIES: &[RegisteredQuery] = &[
    RegisteredQuery {
        name: "BROWSER_GRANT_FROM_GATE",
        sql: shared::BROWSER_GRANT_FROM_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SITE_GRANT_CLASSES",
        sql: shared::BROWSER_SITE_GRANT_CLASSES,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_LIST_GRANTS",
        sql: shared::BROWSER_LIST_GRANTS,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_REVOKE_GRANT",
        sql: shared::BROWSER_REVOKE_GRANT,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_INSERT_RELAXATION",
        sql: shared::BROWSER_INSERT_RELAXATION,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_LIVE_RELAXATION",
        sql: shared::BROWSER_LIVE_RELAXATION,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_LIST_RELAXATIONS",
        sql: shared::BROWSER_LIST_RELAXATIONS,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_REVOKE_RELAXATION",
        sql: shared::BROWSER_REVOKE_RELAXATION,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SELECT_LEVEL",
        sql: shared::BROWSER_SELECT_LEVEL,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_UPSERT_LEVEL",
        sql: shared::BROWSER_UPSERT_LEVEL,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_INSERT_GATE",
        sql: shared::BROWSER_INSERT_GATE,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_SELECT_GATE",
        sql: shared::BROWSER_SELECT_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SELECT_PENDING_GATE",
        sql: shared::BROWSER_SELECT_PENDING_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_LIST_PENDING_GATES",
        sql: shared::BROWSER_LIST_PENDING_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_CLOSE_LEASE_GATES",
        sql: shared::BROWSER_CLOSE_LEASE_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SETTLE_GATE",
        sql: shared::BROWSER_SETTLE_GATE,
        explainable: true,
    },
];

/// A standing grant: the agent, Identity, origin and class it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserGrant {
    pub id: String,
    pub agent: String,
    pub identity: String,
    pub origin: String,
    pub class: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    /// The gate whose approval left this grant, if any.
    pub source_request_id: Option<String>,
}

/// What a person's trusted relaxation names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaxationScope<'a> {
    Identity(&'a str),
    Route(&'a str),
}

impl RelaxationScope<'_> {
    const fn parts(&self) -> (&'static str, &str) {
        match self {
            Self::Identity(s) => ("identity", s),
            Self::Route(s) => ("route", s),
        }
    }
}

/// A live relaxation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRelaxation {
    pub id: String,
    pub scope_kind: String,
    pub scope: String,
    pub caps_lifted: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// A gate as recorded when the decision opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserGate {
    pub request_id: String,
    pub decision_id: String,
    pub operation_id: String,
    /// The session lease whose connection issued the operation.
    pub lease_id: String,
    pub agent: String,
    pub identity: String,
    pub origin: String,
    pub class: String,
    pub epoch: i64,
    pub ticket: String,
    /// The adapter evidence, as the JSON the descriptor carried.
    pub evidence: Option<String>,
    /// `ask` or `human_step`.
    pub kind: String,
    pub grants_standing: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    /// `approved`, `denied`, or `revoked` with its lease, once settled.
    pub outcome: Option<String>,
    pub approval_id: Option<String>,
    /// When it was settled.
    pub decided_at_ms: Option<i64>,
}

pub(super) fn gate_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrowserGate> {
    Ok(BrowserGate {
        request_id: row.get(0)?,
        decision_id: row.get(1)?,
        operation_id: row.get(2)?,
        lease_id: row.get(3)?,
        agent: row.get(4)?,
        identity: row.get(5)?,
        origin: row.get(6)?,
        class: row.get(7)?,
        epoch: row.get(8)?,
        ticket: row.get(9)?,
        evidence: row.get(10)?,
        kind: row.get(11)?,
        grants_standing: row.get(12)?,
        created_at_ms: row.get(13)?,
        expires_at_ms: row.get(14)?,
        outcome: row.get(15)?,
        approval_id: row.get(16)?,
        decided_at_ms: row.get(17)?,
    })
}

impl Store {
    /// Creates the browser policy tables if they are missing.
    pub fn ensure_browser_tables(&self) -> Result<(), StoreError> {
        super::schema::add_browser_tables(&self.conn)
    }

    /// The classes live grants cover for the agent, Identity and origin.
    pub fn browser_grant_classes(
        &self,
        agent: &str,
        identity: &str,
        origin: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached(shared::BROWSER_SITE_GRANT_CLASSES)?;
        let rows = stmt.query_map(params![agent, identity, origin, now_ms], |r| r.get(0))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Every live standing grant, soonest to expire first. Unbounded:
    /// nothing live is ever left out.
    pub fn list_browser_grants(&self, now_ms: i64) -> Result<Vec<BrowserGrant>, StoreError> {
        let mut stmt = self.conn.prepare_cached(shared::BROWSER_LIST_GRANTS)?;
        let rows = stmt.query_map(params![now_ms], |r| {
            Ok(BrowserGrant {
                id: r.get(0)?,
                agent: r.get(1)?,
                identity: r.get(2)?,
                origin: r.get(3)?,
                class: r.get(4)?,
                created_at_ms: r.get(5)?,
                expires_at_ms: r.get(6)?,
                source_request_id: r.get(7)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Revokes a standing grant. Returns false if it was not live.
    pub fn revoke_browser_grant(&self, id: &str, now_ms: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute(shared::BROWSER_REVOKE_GRANT, params![id, now_ms])?
            > 0)
    }

    /// Records a person's trusted relaxation. It must expire.
    pub fn insert_browser_relaxation(
        &self,
        id: &str,
        scope: RelaxationScope<'_>,
        caps_lifted: bool,
        created_at_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let (kind, name) = scope.parts();
        self.conn.execute(
            shared::BROWSER_INSERT_RELAXATION,
            params![id, kind, name, caps_lifted, created_at_ms, expires_at_ms],
        )?;
        Ok(())
    }

    /// Whether a live relaxation names `scope`, and if so whether any lifts
    /// spend caps.
    pub fn browser_relaxation(
        &self,
        scope: RelaxationScope<'_>,
        now_ms: i64,
    ) -> Result<Option<bool>, StoreError> {
        let (kind, name) = scope.parts();
        let lifted: Option<bool> = self.conn.query_row(
            shared::BROWSER_LIVE_RELAXATION,
            params![kind, name, now_ms],
            |r| r.get(0),
        )?;
        Ok(lifted)
    }

    /// Live relaxations, soonest to expire first.
    pub fn list_browser_relaxations(
        &self,
        now_ms: i64,
    ) -> Result<Vec<BrowserRelaxation>, StoreError> {
        let mut stmt = self.conn.prepare_cached(shared::BROWSER_LIST_RELAXATIONS)?;
        let rows = stmt.query_map(params![now_ms], |r| {
            Ok(BrowserRelaxation {
                id: r.get(0)?,
                scope_kind: r.get(1)?,
                scope: r.get(2)?,
                caps_lifted: r.get(3)?,
                created_at_ms: r.get(4)?,
                expires_at_ms: r.get(5)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Revokes a relaxation. Returns false if it was not live.
    pub fn revoke_browser_relaxation(&self, id: &str, now_ms: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute(shared::BROWSER_REVOKE_RELAXATION, params![id, now_ms])?
            > 0)
    }

    /// The Identity's base level (`strict` or `default`), if a person set one.
    pub fn browser_level(&self, identity: &str) -> Result<Option<String>, StoreError> {
        self.conn
            .query_row(shared::BROWSER_SELECT_LEVEL, params![identity], |r| {
                r.get(0)
            })
            .optional()
            .map_err(StoreError::from)
    }

    /// Sets the Identity's base level. Only a person may call this.
    pub fn set_browser_level(
        &self,
        identity: &str,
        level: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            shared::BROWSER_UPSERT_LEVEL,
            params![identity, level, now_ms],
        )?;
        Ok(())
    }

    /// Records a gate the decision opened.
    pub fn insert_browser_gate(&self, gate: &BrowserGate) -> Result<(), StoreError> {
        self.conn.execute(
            shared::BROWSER_INSERT_GATE,
            params![
                gate.request_id,
                gate.decision_id,
                gate.operation_id,
                gate.lease_id,
                gate.agent,
                gate.identity,
                gate.origin,
                gate.class,
                gate.epoch,
                gate.ticket,
                gate.evidence,
                gate.kind,
                gate.grants_standing,
                gate.created_at_ms,
                gate.expires_at_ms
            ],
        )?;
        Ok(())
    }

    /// Reads a gate.
    pub fn browser_gate(&self, request_id: &str) -> Result<Option<BrowserGate>, StoreError> {
        self.conn
            .query_row(shared::BROWSER_SELECT_GATE, params![request_id], gate_row)
            .optional()
            .map_err(StoreError::from)
    }

    /// A gate still waiting on a person, unexpired at `now_ms`. A gate row
    /// never changes after it is recorded except to settle it, so its
    /// `request_id` names exactly what the person was shown.
    pub fn pending_browser_gate(
        &self,
        request_id: &str,
        now_ms: i64,
    ) -> Result<Option<BrowserGate>, StoreError> {
        self.conn
            .query_row(
                shared::BROWSER_SELECT_PENDING_GATE,
                params![request_id, now_ms],
                gate_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Every unexpired gate still waiting on a person, soonest to expire
    /// first. Unbounded: nothing pending is ever left out.
    pub fn list_pending_browser_gates(&self, now_ms: i64) -> Result<Vec<BrowserGate>, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached(shared::BROWSER_LIST_PENDING_GATES)?;
        let rows = stmt.query_map(params![now_ms], gate_row)?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Settles a pending, unexpired gate exactly once, durably, and when
    /// `grant` is given records the standing grant the approved gate offered,
    /// in the same transaction. The grant's agent, Identity, origin and class
    /// come from the gate row itself, and only an approved gate that offered
    /// one yields it. A gate for an agent passkey also keeps whether the person
    /// was `verified`. Returns false, changing nothing, if the gate was
    /// already settled, has expired, does not exist, or offered no grant
    /// when one was asked for.
    pub(crate) fn settle_browser_gate(
        &self,
        request_id: &str,
        approved: bool,
        verified: bool,
        approval_id: &str,
        grant: Option<(&str, i64)>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        // Durable before the signed answer leaves: a power loss must not
        // bring the gate back pending to be answered a second time.
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = self.conn.unchecked_transaction()?;
        let outcome = if approved { "approved" } else { "denied" };
        if tx.execute(
            shared::BROWSER_SETTLE_GATE,
            params![request_id, outcome, approval_id, now_ms],
        )? == 0
        {
            return Ok(false);
        }
        tx.execute(
            super::browser::queries::VERIFY_PASSKEY_GATE,
            params![request_id, verified],
        )?;
        if let Some((id, expires_at_ms)) = grant
            && tx.execute(
                shared::BROWSER_GRANT_FROM_GATE,
                params![request_id, id, now_ms, expires_at_ms],
            )? != 1
        {
            // The gate offered no grant: roll the settlement back too.
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    /// Ends every pending gate of a revoked session lease. A later answer to
    /// any of them signs nothing and leaves no grant. A gate already expired
    /// by then is left as it is.
    ///
    /// It closes only the gates recorded so far, so the caller must hold the
    /// write transaction that revokes the lease: see `policy::decide`.
    pub fn close_browser_gates_for_lease(
        &self,
        lease_id: &str,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        Ok(self
            .conn
            .execute(shared::BROWSER_CLOSE_LEASE_GATES, params![lease_id, now_ms])?)
    }
}
