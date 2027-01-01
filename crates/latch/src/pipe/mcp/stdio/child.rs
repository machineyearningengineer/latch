//! A stdio server's process, stopped with everything it started: a launcher such as `npx` or
//! `uvx` runs the real server as a child of its own.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, waitid,
};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

/// Kills a [`Child`] from any thread, also while a call holds it.
pub(super) struct Killer {
    /// None before the leader may be reaped: after that, its PID can be another process's.
    leader: Mutex<Option<Pid>>,
    own_group: bool,
}

impl Killer {
    fn leader(&self) -> MutexGuard<'_, Option<Pid>> {
        self.leader.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Kills the leader, with its group if it leads one. Its [`Child`] reaps it.
    pub(super) fn kill(&self) {
        // Locked until the signal is sent, so that nothing reaps it first.
        let leader = self.leader();
        if let Some(pid) = *leader {
            // Fails if every process in it has exited.
            let _ = if self.own_group {
                kill_process_group(pid, Signal::KILL)
            } else {
                kill_process(pid, Signal::KILL)
            };
        }
    }
}

/// With `own_group` it leads a process group, which it and its children stay in unless one leaves
/// it. Dropped, the whole group is killed. Otherwise it stays in latch's own group, where the
/// terminal reaches it, and it alone is killed.
pub(super) struct Child {
    leader: tokio::process::Child,
    killer: Arc<Killer>,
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
        let killer = Killer {
            leader: Mutex::new(pid_of(&leader)),
            own_group,
        };
        Ok(Self {
            stdin: leader.stdin.take(),
            stdout: leader.stdout.take(),
            stderr: leader.stderr.take(),
            leader,
            killer: Arc::new(killer),
        })
    }

    pub(super) fn killer(&self) -> &Arc<Killer> {
        &self.killer
    }

    /// Whether the leader still runs. One that exited is not reaped here, so that what it started
    /// can still be killed.
    pub(super) fn is_running(&self) -> bool {
        let look = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        pid_of(&self.leader).is_some_and(|pid| matches!(waitid(WaitId::Pid(pid), look), Ok(None)))
    }

    /// Kills it for the last time: from here on it may be reaped.
    fn end(&self) {
        self.killer.kill();
        *self.killer.leader() = None;
    }

    /// Kills it, with its group if it leads one, and reaps the leader.
    pub(super) async fn kill(&mut self) -> std::io::Result<()> {
        self.end();
        self.leader.kill().await
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.end();
    }
}

/// The PID while it is not reaped. Until then no other process or group gets it.
fn pid_of(leader: &tokio::process::Child) -> Option<Pid> {
    Pid::from_raw(leader.id()?.try_into().ok()?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sleeper(own_group: bool) -> Child {
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("60");
        Child::spawn(cmd, own_group).unwrap()
    }

    /// Nobody need hold the child, and once it may be reaped its PID is never signalled again.
    #[tokio::test]
    async fn a_killer_ends_its_child_and_no_later_process() {
        for own_group in [true, false] {
            let mut child = sleeper(own_group);
            let killer = Arc::clone(child.killer());
            assert!(child.is_running());
            killer.kill();
            // Not reaped here, so its PID is still its own.
            let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while child.is_running() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            });
            status.await.unwrap();
            assert!(killer.leader().is_some());
            child.kill().await.unwrap();
            assert!(killer.leader().is_none());

            let dropped = sleeper(own_group);
            let killer = Arc::clone(dropped.killer());
            drop(dropped);
            assert!(killer.leader().is_none());
            killer.kill();
        }
    }
}
