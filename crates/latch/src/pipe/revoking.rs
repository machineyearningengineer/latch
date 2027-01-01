//! What a revoke writes, kept off the threads that end its streams.
//!
//! A write waits while another process holds the store. On one of the runtime's own threads it
//! would keep the task that the revoke just woke from running: the stream would go on until then.

use std::sync::LazyLock;
use std::time::Duration;

use tokio::sync::watch;

/// How many are being written.
static WRITING: LazyLock<watch::Sender<usize>> = LazyLock::new(|| watch::channel(0).0);

/// How long a process that ends waits for them: longer than the store waits for its lock.
pub(crate) const STORE_WAIT: Duration = Duration::from_secs(10);

struct Writing;

impl Drop for Writing {
    fn drop(&mut self) {
        WRITING.send_modify(|n| *n -= 1);
    }
}

/// Runs `write` on a thread of its own, to its end even if what waits for it here is dropped.
pub(crate) async fn store<T: Send + 'static>(write: impl FnOnce() -> T + Send + 'static) -> T {
    WRITING.send_modify(|n| *n += 1);
    let writing = Writing;
    let task = tokio::task::spawn_blocking(move || {
        let _writing = writing;
        write()
    });
    match task.await {
        Ok(stored) => stored,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // The runtime is ending, and this task with it.
        Err(_) => std::future::pending().await,
    }
}

/// Waits until everything is written. False if something still is after `wait`.
pub(crate) async fn all_stored(wait: Duration) -> bool {
    let mut writing = WRITING.subscribe();
    let none = writing.wait_for(|n| *n == 0);
    tokio::time::timeout(wait, none).await.is_ok()
}
