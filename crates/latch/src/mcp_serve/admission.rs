//! Which client requests `serve` takes on, by JSON-RPC id.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::pipe::mcp::events::MAX_STREAMS;

/// In-flight requests by JSON id.
type Ids = Arc<Mutex<HashMap<String, Entry>>>;

#[derive(Default)]
struct Entry {
    /// The client gave up on it: its reply is dropped.
    cancelled: bool,
    /// An event stream, open until its client closes it.
    stream: bool,
    /// Its reply is being written: the client may reuse the id as soon as it reads it.
    writing: bool,
    /// The work answering it, stopped if the client cancels first.
    work: Option<tokio::task::AbortHandle>,
}

/// The requests one client has in flight, up to a fixed number.
pub(super) struct Admission {
    ids: Ids,
    slots: Arc<Semaphore>,
    /// Event streams, open until their client closes them, have slots of their own.
    streams: Arc<Semaphore>,
    /// Woken whenever a ticket drops.
    freed: Arc<Notify>,
}

/// Why a request was turned away before it ran.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// A request with this id is still running or its reply is still queued.
    Duplicate,
    /// Every slot is taken.
    Full,
    /// The reply under this id is being written. The id is free once it is, so the caller
    /// waits for [`Admission::freed`] and asks again.
    Writing,
}

impl Admission {
    pub(super) fn new(max_in_flight: usize) -> Self {
        Self {
            ids: Arc::default(),
            slots: Arc::new(Semaphore::new(max_in_flight)),
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
            freed: Arc::default(),
        }
    }

    /// As [`Admission::admit`], but a repeat of an id whose reply is being written waits for
    /// that write to finish: the client may reuse an id as soon as it reads the reply.
    pub(super) async fn admit_after_write(
        &self,
        id: &Value,
        stream: bool,
    ) -> Result<Ticket, Refusal> {
        loop {
            let freed = Arc::clone(&self.freed);
            // Taken before asking, so a ticket dropped in between still wakes it.
            let woken = freed.notified();
            let slots = if stream { &self.streams } else { &self.slots };
            match self.admit_to(id, slots) {
                Err(Refusal::Writing) => woken.await,
                other => return other,
            }
        }
    }

    #[cfg(test)]
    fn admit(&self, id: &Value) -> Result<Ticket, Refusal> {
        self.admit_to(id, &self.slots)
    }

    /// Takes `id` and a slot at once, or refuses without waiting. The id is checked first, so a
    /// duplicate never runs, full or not.
    fn admit_to(&self, id: &Value, slots: &Arc<Semaphore>) -> Result<Ticket, Refusal> {
        let key = request_key(id);
        let mut ids = lock(&self.ids);
        if let Some(entry) = ids.get(&key) {
            return Err(if entry.writing {
                Refusal::Writing
            } else {
                Refusal::Duplicate
            });
        }
        let slot = Arc::clone(slots)
            .try_acquire_owned()
            .map_err(|_| Refusal::Full)?;
        let stream = Arc::ptr_eq(slots, &self.streams);
        ids.insert(
            key.clone(),
            Entry {
                stream,
                ..Entry::default()
            },
        );
        Ok(Ticket {
            ids: Arc::clone(&self.ids),
            freed: Arc::clone(&self.freed),
            key,
            delivery: None,
            _slot: slot,
        })
    }

    /// The client gave up on a request: it gets no reply, and its work stops. The pipes stay
    /// whole when work stops at any point (a stdio line is written whole, a half-read reply is
    /// kept for the next reader), and a call already sent is cancelled upstream. Its id stays
    /// taken until the work has stopped, so a reused id never gets the old answer.
    pub(super) fn cancel(&self, request_id: &Value) {
        if request_id.is_null() {
            return;
        }
        if let Some(entry) = lock(&self.ids).get_mut(&request_key(request_id)) {
            entry.cancelled = true;
            // Stopping it drops whatever it waits on: a gate is withdrawn, a call not yet sent
            // is never sent, and one already sent is cancelled upstream too.
            if let Some(work) = entry.work.take() {
                work.abort();
            }
        }
    }

    /// Waits until no request is in flight, but for event streams if `streams`, and every reply
    /// is written.
    pub(super) async fn quiet(&self, streams: bool) {
        loop {
            let freed = self.freed.notified();
            if lock(&self.ids).values().all(|e| streams && e.stream) {
                return;
            }
            freed.await;
        }
    }

    /// Records the work answering `id`, so a cancel can stop it. Work for a request already
    /// cancelled stops at once.
    pub(super) fn track(&self, id: &Value, work: tokio::task::AbortHandle) {
        match lock(&self.ids).get_mut(&request_key(id)) {
            Some(entry) if entry.cancelled => work.abort(),
            Some(entry) => entry.work = Some(work),
            None => {}
        }
    }
}

/// What a message to the client carries until it is written.
pub(super) enum Carried {
    /// A reply's own ticket.
    Reply(Ticket),
    /// An open stream's event, written only while this is set.
    Event(Arc<AtomicBool>),
}

/// A message to the client, in the order it is written.
pub(super) type Out = (Value, Option<Carried>);

/// Runs as a reply starts to be written. What it returns runs once the whole reply is out.
pub(super) type Delivery = Box<dyn FnOnce() -> Box<dyn FnOnce() + Send> + Send>;

/// One admitted request. It holds its id and slot until dropped: after its reply is written,
/// when the reply is discarded, or if its handler panics.
pub(super) struct Ticket {
    ids: Ids,
    freed: Arc<Notify>,
    key: String,
    delivery: Option<Delivery>,
    _slot: OwnedSemaphorePermit,
}

impl Ticket {
    pub(super) fn cancelled(&self) -> bool {
        lock(&self.ids).get(&self.key).is_some_and(|e| e.cancelled)
    }

    /// Follows this reply out. A cancelled reply starts nothing, and a failed write ends nothing.
    pub(super) fn on_delivery(&mut self, delivery: Delivery) {
        self.delivery = Some(delivery);
    }

    /// Marks the reply as being written, unless the client cancelled it first. Returns what to
    /// run once it is.
    fn start_writing(&mut self) -> Option<Box<dyn FnOnce() + Send>> {
        match lock(&self.ids).get_mut(&self.key) {
            Some(entry) if !entry.cancelled => entry.writing = true,
            _ => return None,
        }
        let started = self.delivery.take().map(|start| start());
        Some(started.unwrap_or_else(|| Box::new(|| ())))
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        lock(&self.ids).remove(&self.key);
        self.freed.notify_waiters();
    }
}

fn lock(ids: &Ids) -> MutexGuard<'_, HashMap<String, Entry>> {
    ids.lock().unwrap_or_else(PoisonError::into_inner)
}

/// JSON-RPC ids are strings or numbers; `1` and `"1"` are different requests.
fn request_key(id: &Value) -> String {
    id.to_string()
}

/// A progress report, written only while what it reports on is still under way.
pub(super) type Note = (Value, crate::pipe::mcp::progress::Alive);

/// Writes replies as they come, ahead of any progress waiting, and progress while it is still
/// alive. The ticket a reply carries is dropped only once the reply is written, so a repeat
/// under its id never runs while the reply is unwritten, and a cancel finds it until then.
/// While it is written, a repeat waits ([`Refusal::Writing`]). Ends when stdout fails.
pub(super) fn spawn_writer(
    out_rx: mpsc::Receiver<Out>,
    notes_rx: mpsc::Receiver<Note>,
) -> JoinHandle<()> {
    spawn_writer_to(tokio::io::stdout(), out_rx, notes_rx)
}

fn spawn_writer_to<W: tokio::io::AsyncWrite + Unpin + Send + 'static>(
    mut stdout: W,
    mut out_rx: mpsc::Receiver<Out>,
    mut notes_rx: mpsc::Receiver<Note>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (reply, carried) = tokio::select! {
                biased;
                out = out_rx.recv() => match out {
                    Some(out) => out,
                    None => return,
                },
                Some((note, alive)) = notes_rx.recv() => {
                    if !alive.holds() {
                        continue;
                    }
                    (note, None)
                }
            };
            let mut ticket = match carried {
                Some(Carried::Event(live)) if !live.load(Ordering::SeqCst) => continue,
                Some(Carried::Reply(ticket)) => Some(ticket),
                Some(Carried::Event(_)) | None => None,
            };
            let written = match ticket.as_mut().map(Ticket::start_writing) {
                Some(None) => continue,
                Some(written) => written,
                None => None,
            };
            let Ok(mut encoded) = serde_json::to_string(&reply) else {
                continue;
            };
            encoded.push('\n');
            if stdout.write_all(encoded.as_bytes()).await.is_err() || stdout.flush().await.is_err()
            {
                return;
            }
            if let Some(written) = written {
                written();
            }
            drop(ticket);
        }
    })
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

    /// A repeat of an id whose reply is being written waits for the write, then runs: the
    /// client may reuse an id as soon as it reads the reply.
    #[tokio::test]
    async fn a_repeat_waits_while_its_reply_is_written() {
        let admission = Admission::new(2);
        let mut ticket = admission.admit(&json!(5)).unwrap();
        assert!(ticket.start_writing().is_some());
        assert_eq!(admission.admit(&json!(5)).err(), Some(Refusal::Writing));
        let five = json!(5);
        let repeat = admission.admit_after_write(&five, false);
        let writer = async move {
            tokio::task::yield_now().await;
            drop(ticket);
        };
        let (repeat, ()) = tokio::join!(repeat, writer);
        assert!(repeat.is_ok());

        let mut cancelled = admission.admit(&json!(6)).unwrap();
        cancelled.on_delivery(Box::new(|| panic!("the client never got this reply")));
        admission.cancel(&json!(6));
        assert!(
            cancelled.start_writing().is_none(),
            "a cancelled reply is never written"
        );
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

    /// A note still queued once its request ended, or once the gate wait it reports on ended,
    /// is never written; a live note queued after them, and replies, are.
    #[tokio::test]
    async fn a_note_whose_request_or_wait_ended_is_never_written() {
        use crate::pipe::mcp::progress::{Reporter, Topic, scope};
        use tokio::io::AsyncBufReadExt as _;
        let queued = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reporter = || {
            let into = Arc::clone(&queued);
            Reporter::new(move |report, alive| into.lock().unwrap().push((report, alive)))
        };
        let (ended, live) = (reporter(), reporter());
        let ending = ended.ending();
        ended.relay(&json!({"progress": 1, "message": "request ended"}), None);
        drop(ending);
        let gate = Topic::new();
        scope(Some(Arc::clone(&live)), async { gate.status("wait ended") }).await;
        drop(gate);
        live.relay(&json!({"progress": 9, "message": "live"}), None);
        let (out_tx, out_rx) = mpsc::channel(4);
        let (notes_tx, notes_rx) = mpsc::channel(4);
        let notes = std::mem::take(&mut *queued.lock().unwrap());
        for note in notes {
            notes_tx.send(note).await.unwrap();
        }
        let (pipe, far) = tokio::io::duplex(4096);
        let writer = spawn_writer_to(pipe, out_rx, notes_rx);
        let mut lines = tokio::io::BufReader::new(far).lines();
        let first = lines.next_line().await.unwrap().unwrap();
        assert!(first.contains("\"live\""), "{first}");
        out_tx.send((json!({"reply": 1}), None)).await.unwrap();
        drop((out_tx, notes_tx));
        writer.await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "{\"reply\":1}");
        assert!(lines.next_line().await.unwrap().is_none());
    }
}
