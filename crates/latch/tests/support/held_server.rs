//! The fixture takes a shared lock before it answers. Only the last exit releases it.
use std::fs::{File, TryLockError};
use std::path::Path;

pub fn running(root: &Path) -> bool {
    let file = File::open(root.join("server.lock")).unwrap();
    match file.try_lock() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(e)) => panic!("cannot check server lock: {e}"),
    }
}
