//! Agents here that use the logins of another machine, home, over SSH, and moving home
//! (`latch home`). Which machine is home is in [`crate::store::home`].
//!
//! No login or key of home is stored on the other machine ([`link`], [`serve`]). What runs there
//! without one stays its own (`config/own.rs`). Moving home is the fenced
//! transfer of `latch send --move-oauth`, driven over the same kind of connection ([`end`],
//! [`moving`]).

pub(crate) mod arriving;
pub(crate) mod end;
pub(crate) mod link;
pub(crate) mod moving;
pub(crate) mod plan;
pub(crate) mod serve;
pub(crate) mod ssh;

/// This machine's name, for a person to read.
pub(crate) fn this_machine() -> String {
    let name = rustix::system::uname();
    let name = name.nodename().to_string_lossy();
    let name = crate::action_card::escape_controls(&name);
    if name.is_empty() {
        "another machine".to_owned()
    } else {
        name
    }
}

#[cfg(test)]
#[path = "home/tests.rs"]
mod tests;
