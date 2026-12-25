//! Everything latch does for Browser Relay: may this agent use this browser, for this?
//!
//! latch grants, leases, decides, asks a person and revokes. What a browser is and does belongs
//! to Browser Relay (SEAM): its profiles, logins, pages and drivers. With no grant and no trusted
//! relay host nothing here acts.
//!
//! The rest of latch reaches this module only from the files `cargo xtask gate-types` lists. Its
//! tables are in `store::browser`, its commands in `cli::browser`.

pub(crate) mod card;
pub mod policy;
pub mod provider;
pub(crate) mod sockets;
