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
    /// Records the call as sent. False if the script or its batch item has stopped: the call must
    /// not leave.
    pub(super) fn dispatch(&self) -> bool {
        if self.dispatched.load(Ordering::SeqCst) {
            return true;
        }
        let mut state = self.ledger.state();
        let item_stopped = self
            .item
            .as_ref()
            .is_some_and(|item| item.stopped.load(Ordering::SeqCst));
        if state.stopped || item_stopped {
            return false;
        }
        self.dispatched.store(true, Ordering::SeqCst);
        state.dispatched += 1;
        if let Some(item) = &self.item {
            item.dispatched.store(true, Ordering::SeqCst);
            item.in_flight.fetch_add(1, Ordering::SeqCst);
        }
        true
    }
}

/// Called by the router right before a call leaves for its upstream (after any gate), so a call
/// withdrawn before that point is known not to have run. False if the script running the call
/// has stopped, or its parallel batch has failed: the call must not be sent.
pub(crate) fn note_dispatch() -> bool {
    DISPATCH.try_with(|mark| mark.dispatch()).unwrap_or(true)
}

/// Why a script may send no further call, if it may not.
pub(super) fn refuse_reason(ledger: &CallLedger) -> Option<&'static str> {
    if ledger.unknown().is_some() {
        return Some("an earlier call's outcome is unknown; no further calls run");
    }
    if ledger.state().stopped {
        return Some("the script has stopped; no further calls run");
    }
    let item_stopped = ITEM
        .try_with(|item| item.stopped.load(Ordering::SeqCst))
        .unwrap_or(false);
    item_stopped.then_some("another parallel item failed; no further calls run")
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
