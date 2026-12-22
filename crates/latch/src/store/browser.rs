//! Browser policy records (PLAN L4): standing grants, a person's trusted
//! relaxations, each Identity's base level, and gates waiting on a person.
//!
//! The tables are additive, like `mcp_tasks`: older binaries ignore them, so
//! adding them needs no schema version.

use rusqlite::{OptionalExtension, params};

use super::queries::{self, RegisteredQuery};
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
  outcome         TEXT CHECK (outcome IN ('approved', 'denied')),
  approval_id     TEXT UNIQUE,
  decided_at_ms   INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_browser_gates_expiry ON browser_gates(expires_at_ms);
"#;

/// The browser queries `gate-sql` audits.
pub(crate) const BROWSER_QUERIES: &[RegisteredQuery] = &[
    RegisteredQuery {
        name: "BROWSER_INSERT_GRANT",
        sql: queries::BROWSER_INSERT_GRANT,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_SITE_GRANT_CLASSES",
        sql: queries::BROWSER_SITE_GRANT_CLASSES,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_LIST_GRANTS",
        sql: queries::BROWSER_LIST_GRANTS,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_REVOKE_GRANT",
        sql: queries::BROWSER_REVOKE_GRANT,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_INSERT_RELAXATION",
        sql: queries::BROWSER_INSERT_RELAXATION,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_LIVE_RELAXATION",
        sql: queries::BROWSER_LIVE_RELAXATION,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_LIST_RELAXATIONS",
        sql: queries::BROWSER_LIST_RELAXATIONS,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_REVOKE_RELAXATION",
        sql: queries::BROWSER_REVOKE_RELAXATION,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SELECT_LEVEL",
        sql: queries::BROWSER_SELECT_LEVEL,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_UPSERT_LEVEL",
        sql: queries::BROWSER_UPSERT_LEVEL,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_INSERT_GATE",
        sql: queries::BROWSER_INSERT_GATE,
        explainable: false,
    },
    RegisteredQuery {
        name: "BROWSER_SELECT_GATE",
        sql: queries::BROWSER_SELECT_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SELECT_PENDING_GATE",
        sql: queries::BROWSER_SELECT_PENDING_GATE,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_LIST_PENDING_GATES",
        sql: queries::BROWSER_LIST_PENDING_GATES,
        explainable: true,
    },
    RegisteredQuery {
        name: "BROWSER_SETTLE_GATE",
        sql: queries::BROWSER_SETTLE_GATE,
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
    /// `approved` or `denied` once settled.
    pub outcome: Option<String>,
    pub approval_id: Option<String>,
}

fn gate_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BrowserGate> {
    Ok(BrowserGate {
        request_id: row.get(0)?,
        decision_id: row.get(1)?,
        operation_id: row.get(2)?,
        agent: row.get(3)?,
        identity: row.get(4)?,
        origin: row.get(5)?,
        class: row.get(6)?,
        epoch: row.get(7)?,
        ticket: row.get(8)?,
        evidence: row.get(9)?,
        kind: row.get(10)?,
        grants_standing: row.get(11)?,
        created_at_ms: row.get(12)?,
        expires_at_ms: row.get(13)?,
        outcome: row.get(14)?,
        approval_id: row.get(15)?,
    })
}

impl Store {
    /// Creates the browser policy tables if they are missing.
    pub fn ensure_browser_tables(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(BROWSER_DDL)?;
        Ok(())
    }

    /// Records a standing grant. Only a person's approval may call this.
    pub fn insert_browser_grant(&self, grant: &BrowserGrant) -> Result<(), StoreError> {
        self.conn.execute(
            queries::BROWSER_INSERT_GRANT,
            params![
                grant.id,
                grant.agent,
                grant.identity,
                grant.origin,
                grant.class,
                grant.created_at_ms,
                grant.expires_at_ms,
                grant.source_request_id
            ],
        )?;
        Ok(())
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
            .prepare_cached(queries::BROWSER_SITE_GRANT_CLASSES)?;
        let rows = stmt.query_map(params![agent, identity, origin, now_ms], |r| r.get(0))?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Every live standing grant, soonest to expire first. Unbounded:
    /// nothing live is ever left out.
    pub fn list_browser_grants(&self, now_ms: i64) -> Result<Vec<BrowserGrant>, StoreError> {
        let mut stmt = self.conn.prepare_cached(queries::BROWSER_LIST_GRANTS)?;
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
            .execute(queries::BROWSER_REVOKE_GRANT, params![id, now_ms])?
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
            queries::BROWSER_INSERT_RELAXATION,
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
            queries::BROWSER_LIVE_RELAXATION,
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
        let mut stmt = self
            .conn
            .prepare_cached(queries::BROWSER_LIST_RELAXATIONS)?;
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
            .execute(queries::BROWSER_REVOKE_RELAXATION, params![id, now_ms])?
            > 0)
    }

    /// The Identity's base level (`strict` or `default`), if a person set one.
    pub fn browser_level(&self, identity: &str) -> Result<Option<String>, StoreError> {
        self.conn
            .query_row(queries::BROWSER_SELECT_LEVEL, params![identity], |r| {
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
            queries::BROWSER_UPSERT_LEVEL,
            params![identity, level, now_ms],
        )?;
        Ok(())
    }

    /// Records a gate the decision opened.
    pub fn insert_browser_gate(&self, gate: &BrowserGate) -> Result<(), StoreError> {
        self.conn.execute(
            queries::BROWSER_INSERT_GATE,
            params![
                gate.request_id,
                gate.decision_id,
                gate.operation_id,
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
            .query_row(queries::BROWSER_SELECT_GATE, params![request_id], gate_row)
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
                queries::BROWSER_SELECT_PENDING_GATE,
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
            .prepare_cached(queries::BROWSER_LIST_PENDING_GATES)?;
        let rows = stmt.query_map(params![now_ms], gate_row)?;
        rows.collect::<Result<_, _>>().map_err(StoreError::from)
    }

    /// Settles a pending, unexpired gate exactly once. Returns false if it
    /// was already settled, has expired or does not exist.
    pub fn settle_browser_gate(
        &self,
        request_id: &str,
        outcome: &str,
        approval_id: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            queries::BROWSER_SETTLE_GATE,
            params![request_id, outcome, approval_id, now_ms],
        )? > 0)
    }

    /// Settles a gate and, when the person approved one that leaves a
    /// standing grant, records the grant in the same transaction.
    pub fn settle_browser_gate_with_grant(
        &mut self,
        request_id: &str,
        outcome: &str,
        approval_id: Option<&str>,
        grant: Option<&BrowserGrant>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let tx = self.conn.transaction()?;
        let settled = tx.execute(
            queries::BROWSER_SETTLE_GATE,
            params![request_id, outcome, approval_id, now_ms],
        )? > 0;
        if settled && let Some(g) = grant {
            tx.execute(
                queries::BROWSER_INSERT_GRANT,
                params![
                    g.id,
                    g.agent,
                    g.identity,
                    g.origin,
                    g.class,
                    g.created_at_ms,
                    g.expires_at_ms,
                    g.source_request_id
                ],
            )?;
        }
        tx.commit()?;
        Ok(settled)
    }
}
