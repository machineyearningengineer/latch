//! A stdio server's process, stopped with everything it started: a launcher such as `npx` or
//! `uvx` runs the real server as a child of its own.

use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

/// With `own_group` it leads a process group, which it and its children stay in unless one leaves
/// it. Dropped, the whole group is killed. Otherwise it stays in latch's own group, where the
/// terminal reaches it, and it alone is killed.
pub(super) struct Child {
    leader: tokio::process::Child,
    own_group: bool,
    pub(super) stdin: Option<ChildStdin>,
    pub(super) stdout: Option<ChildStdout>,
    pub(super) stderr: Option<ChildStderr>,
}

impl Child {
    pub(super) fn spawn(cmd: std::process::Command, own_group: bool) -> std::io::Result<Self> {
        let mut cmd = tokio::process::Command::from(cmd);
        if own_group {
            cmd.process_group(0);
        }
        let mut leader = cmd.kill_on_drop(true).spawn()?;
        Ok(Self {
            stdin: leader.stdin.take(),
            stdout: leader.stdout.take(),
            stderr: leader.stderr.take(),
            leader,
            own_group,
        })
    }

    /// The leader's PID while it is not reaped. Until then no other process or group gets it.
    fn pid(&self) -> Option<Pid> {
        Pid::from_raw(self.leader.id()?.try_into().ok()?)
    }

    /// Whether the leader still runs. One that exited is not reaped here, so that what it started
    /// can still be killed.
    pub(super) fn is_running(&self) -> bool {
        let look = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        self.pid()
            .is_some_and(|pid| matches!(waitid(WaitId::Pid(pid), look), Ok(None)))
    }

    fn kill_group(&self) {
        if self.own_group
            && let Some(pid) = self.pid()
        {
            // Fails if every process in it has exited.
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }

    /// Kills it, with its group if it leads one, and reaps the leader.
    pub(super) async fn kill(&mut self) -> std::io::Result<()> {
        self.kill_group();
        self.leader.kill().await
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.kill_group();
    }
}
