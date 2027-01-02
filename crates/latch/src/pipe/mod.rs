//! Outbound protocol pipes (MCP in M1; HTTP reverse proxy in M2; remote tunnel in M4).

use serde::{Deserialize, Serialize};

pub mod dpop;
mod http_policy;
pub mod http_proxy;
pub mod mcp;
pub(crate) mod renewing;
pub(crate) mod revoking;
pub mod spake2;
pub mod tls;
pub(crate) mod tool_calls;
pub mod tunnel;

pub use http_policy::build_http_policy;
pub(crate) use http_policy::named_routes;

/// Live active lease entry shown in `latch top`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveLeaseSummary {
    pub id: String,
    pub routes: Vec<String>,
    pub budget_micros: Option<u64>,
    pub spent_micros: u64,
    pub expires_at_ms: i64,
}
