//! Waiting for a store that another process holds, without holding up the rest of this one.
//!
//! SQLite waits on the calling thread. On one of an async runtime's own threads that stops more
//! than its caller: it may be the thread that watches every socket, and the runtime gives that
//! job to no other until it is free. So a wait leaves such a thread to the runtime first. The
//! caller sees an ordinary call: nothing else of its own runs, and nothing can drop it, meanwhile.

use std::cell::Cell;
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::Duration;

use tokio::runtime::{Handle, RuntimeFlavor};

/// How long to wait before each new try, and then 100 ms each: as SQLite itself does.
const WAITS: [u64; 12] = [1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100];

/// How long the store is waited for in all.
const PATIENCE: u64 = 5_000;

thread_local! {
    static OWN: Cell<bool> = const { Cell::new(false) };
}

/// The current thread serves one caller, and a wait on it stops no other: until this is dropped.
/// A `LocalSet` needs this, as Tokio lets nothing leave its thread.
pub(crate) struct OwnThread(());

impl OwnThread {
    pub(crate) fn enter() -> Self {
        OWN.set(true);
        Self(())
    }
}

impl Drop for OwnThread {
    fn drop(&mut self) {
        OWN.set(false);
    }
}

/// Runs `work`, which waits. Tokio can only give a multi-threaded runtime's thread away, and
/// panics elsewhere: there, `work` just runs.
fn aside<T>(work: impl FnOnce() -> T) -> T {
    let shared = !OWN.get()
        && Handle::try_current().is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread);
    if shared {
        tokio::task::block_in_place(work)
    } else {
        work()
    }
}

/// Takes a lock whose holder may be waiting for the store.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => aside(|| {
            mutex
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }),
    }
}

/// How long to wait after `tries`, if the patience is not used up.
fn wait_after(tries: usize) -> Option<Duration> {
    let waited: u64 = WAITS.iter().take(tries).sum();
    let waited = waited + 100 * tries.saturating_sub(WAITS.len()) as u64;
    let next = WAITS.get(tries).copied().unwrap_or(100);
    let next = next.min(PATIENCE.saturating_sub(waited));
    (next > 0).then(|| Duration::from_millis(next))
}

/// SQLite's busy handler: waits, and says whether to try again.
pub(super) fn retry(tries: i32) -> bool {
    let wait = wait_after(usize::try_from(tries).unwrap_or(usize::MAX));
    if let Some(wait) = wait {
        aside(|| std::thread::sleep(wait));
    }
    wait.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_is_waited_for_five_seconds() {
        let waits: Vec<_> = (0..).map_while(wait_after).collect();
        assert_eq!(waits.iter().sum::<Duration>(), Duration::from_secs(5));
        assert!(waits.iter().all(|wait| *wait <= Duration::from_millis(100)));
        assert_eq!(wait_after(usize::MAX / 200), None);
    }

    /// Every kind of thread the store is used on: none panics, and all run the work.
    #[test]
    fn a_wait_runs_on_any_thread() {
        assert_eq!(aside(|| 1), 1);
        let one = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(one.block_on(async { aside(|| 2) }), 2);
        let many = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        assert_eq!(many.block_on(async { aside(|| aside(|| 3)) }), 3);
        many.block_on(async {
            assert_eq!(tokio::spawn(async { aside(|| 4) }).await.unwrap(), 4);
            let handle = Handle::current();
            let script = tokio::task::spawn_blocking(move || {
                let _own = OwnThread::enter();
                let local = tokio::task::LocalSet::new();
                handle.block_on(local.run_until(async { aside(|| 5) }))
            });
            assert_eq!(script.await.unwrap(), 5);
            assert_eq!(
                tokio::task::spawn_blocking(|| aside(|| 6)).await.unwrap(),
                6
            );
        });
    }

    /// The runtime's only thread waits for a lock, and another task runs on.
    #[test]
    fn a_lock_waited_for_leaves_the_thread_to_others() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let held = std::sync::Arc::new(Mutex::new(()));
        let guard = held.lock().unwrap();
        let waiting = runtime.spawn({
            let held = std::sync::Arc::clone(&held);
            async move { drop(lock(&held)) }
        });
        std::thread::sleep(Duration::from_millis(50));
        let other = runtime.spawn(async {});
        let soon = async { tokio::time::timeout(Duration::from_secs(5), other).await };
        let other = runtime.block_on(soon);
        assert!(!waiting.is_finished());
        drop(guard);
        other.unwrap().unwrap();
        runtime.block_on(waiting).unwrap();
    }
}
