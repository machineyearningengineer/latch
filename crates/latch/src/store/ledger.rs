//! Serialized budget admission and settlement. Holds survive process failure and
//! never age out of the hourly counter window without an explicit resolution.
use super::{Store, StoreError, m2::BudgetScopeKind, queries as q};
use rusqlite::{Connection, TransactionBehavior, params};
use uuid::Uuid;

const HOUR: i64 = 3_600_000;
fn window(now: i64) -> (i64, i64) {
    let end = now.div_euclid(HOUR) * HOUR;
    (end - 23 * HOUR, end)
}

fn micros(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}
fn signed(value: u64) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))
}
fn totals(
    conn: &Connection,
    kind: BudgetScopeKind,
    id: &[u8],
    now: i64,
) -> rusqlite::Result<(u64, u64)> {
    let (start, end) = window(now);
    let settled = conn.query_row(
        q::SUM_BUDGET_WINDOW,
        params![kind as i64, id, start, end],
        |r| micros(r, 2),
    )?;
    let held = conn.query_row(q::HELD_BUDGET, params![kind as i64, id], |r| micros(r, 0))?;
    Ok((settled, held))
}

/// Budget enforcement errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    #[error("budget ledger unavailable: {0}")]
    Storage(String),
    #[error(
        "budget cap exceeded for scope ({scope_kind:?}): cap={cap_micros}us, committed={committed_micros}us, requested={requested_micros}us"
    )]
    Exceeded {
        scope_kind: BudgetScopeKind,
        cap_micros: u64,
        committed_micros: u64,
        requested_micros: u64,
    },
    #[error(
        "unpriced model '{model}' blocked on budgeted lease (set allow_unpriced = true to override)"
    )]
    UnpricedModel { model: String },
}

impl BudgetError {
    pub(crate) fn status(&self) -> http::StatusCode {
        match self {
            Self::Storage(_) => http::StatusCode::SERVICE_UNAVAILABLE,
            _ => http::StatusCode::PAYMENT_REQUIRED,
        }
    }
}

impl From<rusqlite::Error> for BudgetError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

/// A single dimensional budget cap (one tier in `min(global, route, principal, repo, worktree)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeCap {
    pub scope_kind: BudgetScopeKind,
    pub scope_id: Vec<u8>,
    pub cap_micros: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct Hold {
    pub operation: String,
    pub agent: String,
    pub amount_micros: u64,
    pub created_ms: i64,
}

impl Store {
    pub(crate) fn read_snapshot(&self) -> Result<rusqlite::Transaction<'_>, StoreError> {
        Ok(self.conn.unchecked_transaction()?)
    }

    pub(crate) fn reserve_budget(
        &mut self,
        id: Uuid,
        scopes: &[ScopeCap],
        amount: u64,
        now: i64,
    ) -> Result<(), BudgetError> {
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for scope in scopes {
            let (spent, held) = totals(&tx, scope.scope_kind, &scope.scope_id, now)?;
            let committed = spent.saturating_add(held);
            if committed
                .checked_add(amount)
                .is_none_or(|n| n > scope.cap_micros)
            {
                return Err(BudgetError::Exceeded {
                    scope_kind: scope.scope_kind,
                    cap_micros: scope.cap_micros,
                    committed_micros: committed,
                    requested_micros: amount,
                });
            }
            tx.execute(
                q::HOLD_BUDGET,
                params![
                    id.as_bytes(),
                    scope.scope_kind as i64,
                    scope.scope_id,
                    signed(amount)?,
                    now
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // None cancels a pre-dispatch hold. A second resolution cannot double debit.
    pub(crate) fn resolve_budget(
        &mut self,
        id: Uuid,
        actual: Option<(u64, bool, i64)>,
    ) -> Result<bool, StoreError> {
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((cost, error, now)) = actual {
            let mut stmt = tx.prepare(q::GET_HOLDS)?;
            let mut rows = stmt.query([id.as_bytes()])?;
            while let Some(row) = rows.next()? {
                tx.execute(
                    q::UPSERT_BUDGET_COUNTER,
                    params![
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        window(now).1,
                        1,
                        error,
                        signed(cost)?
                    ],
                )?;
            }
        }
        let count = tx.execute(q::DELETE_HOLDS, [id.as_bytes()])?;
        tx.commit()?;
        Ok(count > 0)
    }

    pub fn budget_totals(
        &self,
        kind: BudgetScopeKind,
        id: &[u8],
        now: i64,
    ) -> Result<(u64, u64), StoreError> {
        Ok(totals(&self.conn, kind, id, now)?)
    }

    pub(crate) fn total_roots(&self, now: i64) -> Result<u64, StoreError> {
        let (start, end) = window(now);
        let kind = BudgetScopeKind::Worktree as i64;
        let spent: u64 = self
            .conn
            .query_row(q::TOTAL_SPENT, params![kind, start, end], |r| micros(r, 0))?;
        let held: u64 = self
            .conn
            .query_row(q::TOTAL_HELD, [kind], |r| micros(r, 0))?;
        Ok(spent.saturating_add(held))
    }

    pub fn pending_holds(&self) -> Result<Vec<Hold>, StoreError> {
        let mut stmt = self.conn.prepare(q::LIST_HOLDS)?;
        let rows = stmt.query_map([BudgetScopeKind::Agent as i64], |r| {
            Ok(Hold {
                operation: Uuid::from_bytes(r.get(0)?).to_string(),
                agent: Uuid::from_bytes(r.get(1)?).to_string(),
                amount_micros: micros(r, 2)?,
                created_ms: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn spending_ids(
        &self,
        now: i64,
    ) -> Result<std::collections::BTreeSet<[u8; 16]>, StoreError> {
        let (start, end) = window(now);
        let mut stmt = self.conn.prepare(q::LIST_SPEND)?;
        let mut ids = std::collections::BTreeSet::new();
        let mut holds = self.conn.prepare(q::LIST_HOLDS)?;
        for kind in [BudgetScopeKind::Worktree, BudgetScopeKind::Descendant] {
            for row in stmt.query_map(params![kind as i64, start, end], |r| {
                r.get::<_, [u8; 16]>(0)
            })? {
                ids.insert(row?);
            }
            for row in holds.query_map([kind as i64], |r| r.get::<_, [u8; 16]>(1))? {
                ids.insert(row?);
            }
        }
        Ok(ids)
    }
}
