//! Ends a response whose lease was revoked or expired, and whose client will
//! not let it end (P1 `cutAtRevoke`, #104).
//!
//! Hyper asks a body for its next frame only when it can write. A client that
//! grants no window (HTTP/2) or never reads (HTTP/1.1) therefore never learns
//! of the cut from the body. Dropping the future that drives the response
//! does not wait for the client: over HTTP/2 hyper spawns one future per
//! stream, so that stream alone is reset; over HTTP/1.1 the connection, which
//! carries one response at a time, closes.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::Poll;
use std::time::Duration;

/// How long such a response has to end by itself, so a client that is
/// reading sees the body's own cut.
const GRACE: Duration = Duration::from_secs(1);

type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;
type Slot = Arc<Mutex<Option<Open>>>;

/// The response being written by the future that owns the slot.
struct Open {
    /// Dead once hyper has dropped the body: the response is over.
    body: Weak<()>,
    revoked: Wait,
    grace: Option<Pin<Box<tokio::time::Sleep>>>,
}

tokio::task_local! {
    static OPEN: Slot;
}

/// Registers a response body with the future driving it. `revoked` resolves
/// once its lease is revoked or expires. The body keeps the returned value.
pub(super) fn register(revoked: impl Future<Output = ()> + Send + 'static) -> Arc<()> {
    let alive = Arc::new(());
    let open = Open {
        body: Arc::downgrade(&alive),
        revoked: Box::pin(revoked),
        grace: None,
    };
    let _ = OPEN.try_with(|slot| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(open);
    });
    alive
}

/// Drives `fut`, which serves one HTTP/1.1 connection or one HTTP/2 stream,
/// and gives up on it (`None`) when a response it is writing is still open
/// [`GRACE`] after its lease ended.
pub(crate) async fn until_stalled<F: Future>(fut: F) -> Option<F::Output> {
    let slot = Slot::default();
    let mut fut = pin!(OPEN.scope(Arc::clone(&slot), fut));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(out));
        }
        let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(open) = slot.as_mut() else {
            return Poll::Pending;
        };
        if open.body.strong_count() == 0 {
            *slot = None;
            return Poll::Pending;
        }
        if open.grace.is_none() && open.revoked.as_mut().poll(cx).is_ready() {
            open.grace = Some(Box::pin(tokio::time::sleep(GRACE)));
        }
        match open.grace.as_mut() {
            Some(grace) => grace.as_mut().poll(cx).map(|()| None),
            None => Poll::Pending,
        }
    })
    .await
}

/// Runs each future hyper spawns, one per HTTP/2 stream, under
/// [`until_stalled`].
#[derive(Clone, Copy)]
pub(crate) struct StreamExecutor;

impl<F> hyper::rt::Executor<F> for StreamExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(until_stalled(fut));
    }
}
