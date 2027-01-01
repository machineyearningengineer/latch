//! Pinned upstream MCP sessions (`Mcp-Session-Id`), per route and client.

use rusqlite::{OptionalExtension, params};

use super::{Store, StoreError, UpstreamSessionRow, queries};

impl Store {
    /// Retrieves a pinned upstream MCP session (`Mcp-Session-Id`).
    pub fn get_upstream_session(
        &self,
        route_key: &str,
        client_key: &str,
    ) -> Result<Option<UpstreamSessionRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_UPSTREAM_SESSION,
                params![route_key, client_key],
                |row| {
                    Ok(UpstreamSessionRow {
                        session_id: row.get(0)?,
                        protocol_ver: row.get(1)?,
                        updated_at_ms: row.get(2)?,
                        url: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Persists a pinned upstream MCP session ID, which `url` gave.
    pub fn upsert_upstream_session(
        &self,
        route_key: &str,
        client_key: &str,
        url: &str,
        session_id: &str,
        protocol_ver: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            queries::UPSERT_UPSTREAM_SESSION,
            params![route_key, client_key, session_id, protocol_ver, now_ms, url],
        )?;
        Ok(())
    }

    /// Clears a pinned upstream MCP session ID.
    pub fn delete_upstream_session(
        &self,
        route_key: &str,
        client_key: &str,
    ) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::DELETE_UPSTREAM_SESSION,
            params![route_key, client_key],
        )?;
        Ok(affected > 0)
    }

    /// Clears a pinned upstream MCP session only while it is still `session_id`, so a session
    /// another call has just pinned in its place stays.
    pub fn delete_upstream_session_if(
        &self,
        route_key: &str,
        client_key: &str,
        session_id: &str,
    ) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::DELETE_UPSTREAM_SESSION_IF,
            params![route_key, client_key, session_id],
        )?;
        Ok(affected > 0)
    }

    /// Clears every client's pinned upstream MCP session on `route_key`.
    pub fn delete_route_upstream_sessions(&self, route_key: &str) -> Result<usize, StoreError> {
        Ok(self
            .conn
            .execute(queries::DELETE_ROUTE_UPSTREAM_SESSIONS, params![route_key])?)
    }

    /// Pins `session_id` in place of `was`, or where nothing is pinned when `was` is `None`,
    /// so an answer arriving late never replaces a session pinned since. `url` gave both.
    #[allow(clippy::too_many_arguments)]
    pub fn repin_upstream_session(
        &self,
        route_key: &str,
        client_key: &str,
        url: &str,
        was: Option<&str>,
        session_id: &str,
        protocol_ver: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let affected = match was {
            Some(was) => self.conn.execute(
                queries::REPIN_UPSTREAM_SESSION,
                params![
                    route_key,
                    client_key,
                    was,
                    session_id,
                    protocol_ver,
                    now_ms,
                    url
                ],
            )?,
            None => self.conn.execute(
                queries::PIN_NEW_UPSTREAM_SESSION,
                params![route_key, client_key, session_id, protocol_ver, now_ms, url],
            )?,
        };
        Ok(affected > 0)
    }

    /// Clears every upstream MCP session pinned for `client_key`, on any route.
    pub fn delete_client_upstream_sessions(&self, client_key: &str) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            queries::DELETE_CLIENT_UPSTREAM_SESSIONS,
            params![client_key],
        )?)
    }
}
