//! An upstream's `tools/list`, followed from page to page on any transport.

use serde_json::{Value, json};

use super::{McpError, McpToolDef};

/// Most pages read of one tool list.
const MAX_PAGES: usize = 32;

/// The pages read so far.
#[derive(Default)]
pub(super) struct ToolPages {
    tools: Vec<McpToolDef>,
    cursor: Option<String>,
    read: usize,
}

impl ToolPages {
    /// The params that ask for the next page, or `None` once the list is whole.
    ///
    /// A list with more pages than [`MAX_PAGES`] is refused: a call runs only if its tool is
    /// listed exactly once, and the pages not read may list it again.
    pub(super) fn next(&self) -> Result<Option<Value>, McpError> {
        match &self.cursor {
            None if self.read == 0 => Ok(Some(json!({}))),
            None => Ok(None),
            Some(_) if self.read >= MAX_PAGES => Err(McpError::CatalogRefused(format!(
                "the upstream's tool list has more than {MAX_PAGES} pages"
            ))),
            Some(cursor) => Ok(Some(json!({ "cursor": cursor }))),
        }
    }

    /// Takes in a page.
    pub(super) fn add(&mut self, page: &Value) -> Result<(), McpError> {
        let tools = page.get("tools").cloned().unwrap_or_else(|| json!([]));
        let tools: Vec<McpToolDef> = serde_json::from_value(tools)
            .map_err(|e| McpError::Protocol(format!("invalid tools/list response: {e}")))?;
        self.tools.extend(tools);
        self.read += 1;
        self.cursor = page
            .get("nextCursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Ok(())
    }

    /// Every tool listed, once [`Self::next`] has nothing more to ask for.
    pub(super) fn into_tools(self) -> Vec<McpToolDef> {
        self.tools
    }
}

#[cfg(test)]
#[path = "listing_tests.rs"]
mod tests;
