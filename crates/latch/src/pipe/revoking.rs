//! What a revoke writes, kept off the threads that end its streams.
//!
//! A write waits while another process holds the store. On one of the runtime's own threads it
//! would keep the task that the revoke just woke from running: the stream would go on until then.

use std::future::Future;
use std::sync::LazyLock;
use std::time::Duration;

use tokio::sync::watch;

/// How many are being written.
static WRITING: LazyLock<watch::Sender<usize>> = LazyLock::new(|| watch::channel(0).0);

/// How long a process that ends waits for them, from when it began to end: each write can wait five
/// seconds for the store, and the service managers give latch sixty.
pub(crate) const STORE_WAIT: Duration = Duration::from_secs(55);

/// Counted as being written, until this is dropped.
pub(crate) struct Writing(());

impl Writing {
    pub(crate) fn start() -> Self {
        WRITING.send_modify(|n| *n += 1);
        Self(())
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        WRITING.send_modify(|n| *n -= 1);
    }
}

/// Runs `write` on a thread of its own, from now and to its end, even if nothing waits for it here.
pub(crate) fn store<T, W>(write: W) -> impl Future<Output = T> + Send + use<T, W>
where
    T: Send + 'static,
    W: FnOnce() -> T + Send + 'static,
{
    let writing = Writing::start();
    let task = tokio::task::spawn_blocking(move || {
        let _writing = writing;
        write()
    });
    async move {
        match task.await {
            Ok(stored) => stored,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            // The runtime is ending, and this task with it.
            Err(_) => std::future::pending().await,
        }
    }
}

/// Waits until everything is written. False if something still is after `wait`.
pub(crate) async fn all_stored(wait: Duration) -> bool {
    let mut writing = WRITING.subscribe();
    let none = writing.wait_for(|n| *n == 0);
    tokio::time::timeout(wait, none).await.is_ok()
}
