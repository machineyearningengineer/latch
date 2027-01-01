//! Routes whose credential a push is replacing together with their URL. The URL is in `hub.toml`,
//! so the two can't change in one step (`hub/push_url.rs`).
//!
//! Like the tables for moves, this one is kept out of `schema::SCHEMA_DDL`: an older build ignores
//! it, and no version bump is needed.

use rusqlite::{OptionalExtension, params};

use super::custody_moves::Receiving;
use super::queries_custody::{
    DELETE_PUSH, INSERT_PUSH, LIST_HOLDERS, LIST_PUSHES, MOVES_DDL, SELECT_PUSH,
};
use super::{Store, StoreError};

impl Store {
    /// The URL the route's stored credential is still for, while a push that changes both is not
    /// finished: `Some(None)` if the route had none.
    pub(crate) fn unfinished_push(
        &self,
        route_key: &str,
    ) -> Result<Option<Option<String>>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        Ok(self
            .conn
            .query_row(SELECT_PUSH, [route_key], |r| r.get(0))
            .optional()?)
    }

    /// Every unfinished push: its route, and the URL the credential is still for.
    pub(crate) fn unfinished_pushes(&self) -> Result<Vec<(String, Option<String>)>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        let mut stmt = self.conn.prepare(LIST_PUSHES)?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Everyone with a key or login for the route, also one held for a move.
    pub(crate) fn credential_holders(&self, route_key: &str) -> Result<Vec<[u8; 16]>, StoreError> {
        self.conn.execute_batch(MOVES_DDL)?;
        let mut stmt = self.conn.prepare(LIST_HOLDERS)?;
        let rows = stmt.query_map([route_key], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

impl Receiving<'_> {
    /// Records that a push is about to change the route's URL from `url`. If an earlier one did
    /// not finish, the stored credential is still for the URL from before that.
    pub(crate) fn begin_push(&self, route_key: &str, url: Option<&str>) -> Result<(), StoreError> {
        self.tx.execute(INSERT_PUSH, params![route_key, url])?;
        Ok(())
    }

    /// The route's stored credential is for the URL it has now.
    pub(crate) fn finish_push(&self, route_key: &str) -> Result<(), StoreError> {
        self.tx.execute(DELETE_PUSH, [route_key])?;
        Ok(())
    }
}
