//! Remote Hub mode (`latch hub serve`): GitOps config, 3-role governance,
//! PQC TLS 1.3 (`X25519MLKEM768`), SPAKE2+ pairing, RFC 9449 DPoP, OBO, CI OIDC,
//! signed webhooks, external vault sync, and encrypted DR backup/restore.

pub mod backup;
pub mod config;
mod config_edit;
pub mod custody_ext;
pub mod custody_sync;
pub mod custody_sync_client;
pub mod inbox;
pub mod obo;
pub mod oidc;
pub mod oidc_route;
mod pairing;
pub(crate) mod passkey;
pub mod proxy;
mod push_url;
mod replaces;
pub mod roles;
pub mod server;
pub mod state;
mod streams;
mod tool_rules;
pub mod webhooks;

pub use crate::pipe::{dpop, spake2, tls};
