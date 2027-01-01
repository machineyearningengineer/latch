//! What a script's calls have done, read by the VM, the deadline and the router.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// What a script's calls did, kept outside the VM so a timeout can still read it. Once a call's
/// outcome is unknown, no later call in the script is dispatched. One lock keeps the reason and
/// the count of dispatched calls consistent for a reader racing the last reply.
#[derive(Default)]
pub(super) struct CallLedger(std::sync::Mutex<LedgerState>);

#[derive(Default)]
pub(super) struct LedgerState {
    pub(super) unknown: Option<String>,
    /// Calls dispatched upstream and not yet answered.
    pub(super) dispatched: usize,
    /// The script is over: no further call may dispatch.
    pub(super) stopped: bool,
}

impl CallLedger {
    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn unknown(&self) -> Option<String> {
        self.state().unknown.clone()
    }

    pub(super) fn mark_unknown(&self, reason: String) {
        self.state().unknown.get_or_insert(reason);
    }

    /// Stops the script: no call dispatches after this. Returns why the script must report an
    /// unknown outcome, if it must, read under the same lock so no call slips in between.
    pub(super) fn stop(&self) -> Option<String> {
        let mut state = self.state();
        state.stopped = true;
        state.unknown.clone().or_else(|| {
            (state.dispatched > 0)
                .then(|| "the script stopped while a call was in flight".to_owned())
        })
    }
}

tokio::task_local! {
    /// The call the host is running, so the router can say when it dispatches.
    pub(super) static DISPATCH: Arc<CallMark>;
    /// The parallel item running the current call, if any.
    pub(super) static ITEM: Arc<ItemState>;
}

/// One item of a parallel batch.
#[derive(Default)]
pub(super) struct ItemState {
    /// Set once any call of the item dispatches.
    pub(super) dispatched: AtomicBool,
    /// Calls of the item dispatched and not yet answered.
    pub(super) in_flight: AtomicUsize,
    /// The batch failed: the item may finish a call already sent, but sends no other.
    pub(super) stopped: AtomicBool,
}

/// One `latch.call`: whether it has gone upstream yet.
pub(super) struct CallMark {
    pub(super) ledger: Arc<CallLedger>,
    pub(super) dispatched: AtomicBool,
    pub(super) item: Option<Arc<ItemState>>,
}

impl CallMark {
    /// Records the call as sent. Refused, with the reason, if an earlier call's outcome is
    /// unknown, or the script or its batch item has stopped: the call must not leave.
    /// Checked on every attempt: a transport that writes the call again (to a fresh process,
    /// after the first write failed) asks again.
    pub(super) fn dispatch(&self) -> Result<(), &'static str> {
        let mut state = self.ledger.state();
        self.refusal(&state)?;
        if self.dispatched.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        state.dispatched += 1;
        if let Some(item) = &self.item {
            item.dispatched.store(true, Ordering::SeqCst);
            item.in_flight.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

impl CallMark {
    /// Whether the call, already marked, may still leave: refused once the script stopped, its
    /// batch item failed or an earlier call's outcome became unknown.
    fn may_leave(&self) -> Result<(), &'static str> {
        self.refusal(&self.ledger.state())
    }

    fn refusal(&self, state: &LedgerState) -> Result<(), &'static str> {
        if state.unknown.is_some() {
            return Err(UNKNOWN_BEFORE);
        }
        if state.stopped {
            return Err(STOPPED);
        }
        let item_stopped = self
            .item
            .as_ref()
            .is_some_and(|item| item.stopped.load(Ordering::SeqCst));
        if item_stopped {
            return Err(SIBLING_FAILED);
        }
        Ok(())
    }
}

/// What asks again, where a transport's line can start, whether the running script may still
/// send the call [`note_dispatch`] marked: one queued behind another sends nothing once its
/// script stopped or its batch failed. `None` outside a script.
pub(crate) fn dispatch_recheck() -> Option<impl Fn() -> Result<(), &'static str> + Send + Sync> {
    let mark = DISPATCH.try_with(Arc::clone).ok()?;
    Some(move || mark.may_leave())
}

/// Runs `work` as a call of a script that has stopped since the call was marked.
#[cfg(test)]
pub(crate) async fn once_stopped<T>(work: impl Future<Output = T>) -> T {
    let mark = CallMark {
        ledger: Arc::default(),
        dispatched: AtomicBool::new(true),
        item: None,
    };
    let _ = mark.ledger.stop();
    DISPATCH.scope(Arc::new(mark), work).await
}

const UNKNOWN_BEFORE: &str = "an earlier call's outcome is unknown; no further calls run";
const STOPPED: &str = "the script has stopped; no further calls run";
const SIBLING_FAILED: &str = "another parallel item failed; no further calls run";

/// Called by a transport right before a call is written to its upstream: after any gate, and
/// after any wait for the upstream's connection or process. A call withdrawn before this point
/// is known not to have run. Refused, with the reason, if the script running the call must send
/// nothing more. A call made outside a script is never refused.
pub(crate) fn note_dispatch() -> Result<(), &'static str> {
    DISPATCH.try_with(|mark| mark.dispatch()).unwrap_or(Ok(()))
}

/// Why a script may send no further call, if it may not.
pub(super) fn refuse_reason(ledger: &CallLedger) -> Option<&'static str> {
    if ledger.unknown().is_some() {
        return Some(UNKNOWN_BEFORE);
    }
    if ledger.state().stopped {
        return Some(STOPPED);
    }
    let item_stopped = ITEM
        .try_with(|item| item.stopped.load(Ordering::SeqCst))
        .unwrap_or(false);
    item_stopped.then_some(SIBLING_FAILED)
}

/// A call inside the host. Dropped before its reply (a timeout, a failed sibling) after it
/// dispatched, it may have reached the upstream, so the script's outcome becomes unknown.
pub(super) struct InFlightCall {
    pub(super) mark: Arc<CallMark>,
    pub(super) answered: bool,
}

impl Drop for InFlightCall {
    fn drop(&mut self) {
        if !self.mark.dispatched.load(Ordering::SeqCst) {
            return;
        }
        if let Some(item) = &self.mark.item {
            item.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
        let mut state = self.mark.ledger.state();
        if !self.answered {
            state
                .unknown
                .get_or_insert_with(|| "a call was stopped before its reply".to_owned());
        }
        state.dispatched = state.dispatched.saturating_sub(1);
    }
}
