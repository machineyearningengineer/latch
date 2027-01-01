//! `daemon.lock`: who runs the daemon of a state directory, or upgrades its store.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub(crate) const DAEMON_LOCK: &str = "daemon.lock";

// A concurrently forked child may briefly hold a duplicate descriptor until
// exec. Release ownership explicitly when the daemon finishes its cleanup.
#[derive(Debug)]
pub(crate) struct DaemonLock(File);
impl Drop for DaemonLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Takes the exclusive `daemon.lock` for the daemon's lifetime; a second daemon fails here
/// instead of rebinding the first one's sockets.
pub(crate) fn acquire_daemon_lock(root: &Path) -> Result<DaemonLock, String> {
    let mut lock = acquire_migration_lock(root)?;
    lock.0
        .set_len(0)
        .and_then(|()| write!(lock.0, "{}", std::process::id()))
        .map_err(|e| e.to_string())?;
    Ok(lock)
}

/// Standalone upgrades use the same lock without stamping a daemon PID.
/// This leaves a never-managed Hub eligible for future standalone upgrades.
pub(crate) fn acquire_migration_lock(root: &Path) -> Result<DaemonLock, String> {
    let path = root.join(DAEMON_LOCK);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            let pid = running_daemon_pid(root).unwrap_or_default();
            return Err(format!("latch daemon already running (pid {pid})"));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(format!("failed locking {}: {e}", path.display()));
        }
    }
    Ok(DaemonLock(file))
}

/// Returns the pid recorded by the daemon that holds `daemon.lock`, if one is running.
#[must_use]
pub fn running_daemon_pid(root: &Path) -> Option<String> {
    let mut file = File::open(root.join(DAEMON_LOCK)).ok()?;
    match file.try_lock() {
        Ok(()) => {
            // Release the probe even when a concurrent fork inherited its descriptor.
            let _ = file.unlock();
            None
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let mut pid = String::new();
            file.read_to_string(&mut pid).ok()?;
            Some(pid.trim().to_owned())
        }
        Err(std::fs::TryLockError::Error(_)) => None,
    }
}
