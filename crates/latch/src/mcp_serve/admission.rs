//! Which client requests `serve` takes on, by JSON-RPC id.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// In-flight requests by JSON id, each marked once the client cancels it.
type Ids = Arc<Mutex<HashMap<String, bool>>>;

/// The requests one client has in flight, up to a fixed number.
pub(super) struct Admission {
    ids: Ids,
    slots: Arc<Semaphore>,
}

/// Why a request was turned away before it ran.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// A request with this id is still running or its reply is still queued.
    Duplicate,
    /// Every slot is taken.
    Full,
}

impl Admission {
    pub(super) fn new(max_in_flight: usize) -> Self {
        Self {
            ids: Arc::default(),
            slots: Arc::new(Semaphore::new(max_in_flight)),
        }
    }

    /// Takes `id` and a slot at once, or refuses without waiting. The id is checked first, so a
    /// duplicate never runs, full or not.
    pub(super) fn admit(&self, id: &Value) -> Result<Ticket, Refusal> {
        let key = request_key(id);
        let mut ids = lock(&self.ids);
        if ids.contains_key(&key) {
            return Err(Refusal::Duplicate);
        }
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| Refusal::Full)?;
        ids.insert(key.clone(), false);
        Ok(Ticket {
            ids: Arc::clone(&self.ids),
            key,
            _slot: slot,
        })
    }

    /// The client gave up on a request: it gets no reply. The work itself runs on, because a call
    /// may already have reached the upstream and dropping it halfway could leave a stdio server
    /// reading a torn request. Its id stays taken until it finishes, so a reused id never gets the
    /// old answer.
    pub(super) fn cancel(&self, request_id: &Value) {
        if request_id.is_null() {
            return;
        }
        if let Some(cancelled) = lock(&self.ids).get_mut(&request_key(request_id)) {
            *cancelled = true;
        }
    }
}

/// One admitted request. It holds its id and slot until dropped: after its reply is written,
/// when the reply is discarded, or if its handler panics.
pub(super) struct Ticket {
    ids: Ids,
    key: String,
    _slot: OwnedSemaphorePermit,
}

impl Ticket {
    pub(super) fn cancelled(&self) -> bool {
        lock(&self.ids).get(&self.key).copied().unwrap_or(false)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        lock(&self.ids).remove(&self.key);
    }
}

fn lock(ids: &Ids) -> MutexGuard<'_, HashMap<String, bool>> {
    ids.lock().unwrap_or_else(PoisonError::into_inner)
}

/// JSON-RPC ids are strings or numbers; `1` and `"1"` are different requests.
fn request_key(id: &Value) -> String {
    id.to_string()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use serde_json::json;

    #[test]
    fn a_duplicate_is_refused_even_when_full() {
        let admission = Admission::new(1);
        let _one = admission.admit(&json!(1)).unwrap();
        assert_eq!(admission.admit(&json!(1)).err(), Some(Refusal::Duplicate));
        assert_eq!(admission.admit(&json!(2)).err(), Some(Refusal::Full));
        let admission = Admission::new(2);
        let _one = admission.admit(&json!(1)).unwrap();
        assert_eq!(admission.admit(&json!(1)).err(), Some(Refusal::Duplicate));
        assert!(admission.admit(&json!("1")).is_ok(), "\"1\" is another id");
    }

    #[test]
    fn the_id_and_slot_stay_taken_until_the_ticket_drops() {
        let admission = Admission::new(1);
        let ticket = admission.admit(&json!(7)).unwrap();
        admission.cancel(&json!(7));
        assert!(ticket.cancelled());
        assert_eq!(admission.admit(&json!(7)).err(), Some(Refusal::Duplicate));
        drop(ticket);
        let again = admission.admit(&json!(7)).unwrap();
        assert!(!again.cancelled(), "a reused id starts uncancelled");
    }

    #[test]
    fn a_panicking_handler_frees_its_id() {
        let admission = Arc::new(Admission::new(1));
        let ticket = admission.admit(&json!(3)).unwrap();
        let joined = std::thread::spawn(move || {
            let _held = ticket;
            panic!("handler failed");
        })
        .join();
        assert!(joined.is_err());
        assert!(admission.admit(&json!(3)).is_ok());
    }
}
