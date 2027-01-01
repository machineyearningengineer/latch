//! Outbound protocol pipes (MCP in M1; HTTP reverse proxy in M2; remote tunnel in M4).

pub mod dpop;
pub mod http_proxy;
pub mod mcp;
pub(crate) mod revoking;
pub mod spake2;
pub mod tls;
pub mod tunnel;
