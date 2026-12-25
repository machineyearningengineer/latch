//! The lease channel of a fronted Browser Relay adapter (SEAM C1, PLAN L3): one end of a
//! connected socket pair, which the adapter inherits as fd 3 and is told of with
//! `--lease-fd 3`. Never argv or the environment.
//!
//! The channel lives as long as its process, and a process serves one agent session, so
//! whatever is asked here is asked by that session. No other child is given it: every
//! descriptor latch opens closes on exec, this one included until it is mapped to fd 3.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use command_fds::{CommandFdExt as _, FdMapping};
use tokio::net::UnixStream;

use crate::browser::provider::lease_wire::{Asker, answer};
use crate::pipe::mcp::McpError;

const LEASE_FD: i32 = 3;

/// latch's end of the channel, answered until this is dropped.
pub(super) struct LeaseChannel(tokio::task::JoinHandle<()>);

impl Drop for LeaseChannel {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl LeaseChannel {
    /// Gives `cmd` the adapter's end as fd 3, says so in its arguments, and answers the other.
    pub(super) fn give(cmd: &mut std::process::Command, asker: Asker) -> Result<Self, McpError> {
        let failed = |e: String| McpError::Process(format!("lease channel: {e}"));
        let (ours, theirs) =
            std::os::unix::net::UnixStream::pair().map_err(|e| failed(e.to_string()))?;
        ours.set_nonblocking(true)
            .map_err(|e| failed(e.to_string()))?;
        let ours = UnixStream::from_std(ours).map_err(|e| failed(e.to_string()))?;
        cmd.args(["--lease-fd", &LEASE_FD.to_string()]);
        cmd.fd_mappings(vec![FdMapping {
            parent_fd: OwnedFd::from(theirs),
            child_fd: LEASE_FD,
        }])
        .map_err(|e| failed(e.to_string()))?;
        Ok(Self(tokio::spawn(answer(ours, Arc::new(asker)))))
    }
}

#[cfg(test)]
#[path = "lease_tests.rs"]
mod tests;
