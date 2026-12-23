//! The tool each MCP call ran, beside its audit events.

use rusqlite::{OptionalExtension, params};

use super::{Store, StoreError, queries, schema};

/// What an MCP call ran, and the virtual tool it was called as, if it was one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalledTool {
    pub tool: String,
    pub listed_as: Option<String>,
}

impl std::fmt::Display for CalledTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\ttool={}", self.tool)?;
        match &self.listed_as {
            Some(name) => write!(f, "\tlisted_as={name}"),
            None => Ok(()),
        }
    }
}

impl Store {
    /// Records the names behind the call that holds `lease_id`.
    pub fn record_call(
        &self,
        lease_id: [u8; 16],
        tool: &str,
        listed_as: Option<&str>,
    ) -> Result<(), StoreError> {
        self.conn.execute_batch(schema::CALLS_DDL)?;
        self.conn.execute(
            queries::INSERT_CALL,
            params![lease_id.as_slice(), tool, listed_as],
        )?;
        Ok(())
    }

    /// The names behind an audit event's call. `None` for one that is not an MCP call, or that
    /// an older build recorded.
    pub fn called_tool(&self, lease_id: [u8; 16]) -> Result<Option<CalledTool>, StoreError> {
        if !self.conn.table_exists(None, "mcp_calls")? {
            return Ok(None);
        }
        let read = |row: &rusqlite::Row<'_>| {
            Ok(CalledTool {
                tool: row.get(0)?,
                listed_as: row.get(1)?,
            })
        };
        Ok(self
            .conn
            .query_row(queries::SELECT_CALL, params![lease_id.as_slice()], read)
            .optional()?)
    }
}
