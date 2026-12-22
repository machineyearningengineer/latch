//! Adds one sample waiting request to a Hub's database, for the inbox's live phone check
//! (`scripts/live/inbox-phone.sh request`). It touches only the database it is given.
//!
//! cargo run -p latch-cli --example inbox_sample_request -- <hub-state-dir>/state.db
#![allow(clippy::print_stdout)]

use latch::custody::oauth::now_unix_ms;
use latch::store::Store;
use latch::store::m2::NewLease;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = std::env::args()
        .nth(1)
        .ok_or("usage: inbox_sample_request <state.db>")?;
    let store = Store::open(std::path::Path::new(&db))?;
    let now = now_unix_ms();
    let mut lease = [0u8; 16];
    let mut digest = [0u8; 32];
    getrandom::fill(&mut lease).map_err(|e| e.to_string())?;
    getrandom::fill(&mut digest).map_err(|e| e.to_string())?;
    let policy = [0x5a; 32];
    store.put_policy(policy, b"inbox live check")?;
    store.insert_lease(&NewLease {
        id: lease,
        root_lease_id: lease,
        parent_id: None,
        principal_id: store.ensure_local_owner(now)?,
        policy_hash: policy,
        budget_micros: None,
        expires_at_ms: now + 15 * 60_000,
    })?;
    let gate = store
        .create_or_get_gate(
            lease,
            "live-check",
            digest,
            "Place a test order",
            now + 10 * 60_000,
            now,
            50,
        )?
        .ok_or("too many waiting requests")?;
    println!("{}", latch::gate::format_gate_id(gate.id));
    Ok(())
}
