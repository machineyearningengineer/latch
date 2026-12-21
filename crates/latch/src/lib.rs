//! Single-binary shell around `latch-kernel`.

pub mod action_card;
pub mod add;
pub mod budget;
pub mod cli;
pub mod clock;
pub mod compat;
pub mod config;
pub mod custody;
pub mod daemon;
pub mod gate;
pub mod grant_bundle;
pub mod hub;
pub mod import;
pub mod local_clone;
pub mod mcp_serve;
pub mod oidc;
pub mod peer_transfer;
pub mod pipe;
mod presence;
pub mod presets;
pub mod process;
pub mod run;
pub mod secret;
pub mod store;
pub mod trust;
pub mod upstream;
pub mod web_intake;
