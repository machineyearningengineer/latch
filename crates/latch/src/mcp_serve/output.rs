//! What `serve` writes to its client.
use super::*;

/// What writes to the client: the queues for replies and progress, their writer, and the search
/// for routes still starting.
pub(super) struct Output {
    pub(super) replies: mpsc::Sender<(Value, Option<Ticket>)>,
    pub(super) notes: mpsc::Sender<admission::Note>,
    pub(super) writer: tokio::task::JoinHandle<()>,
    late: tokio::task::JoinHandle<()>,
}

impl Output {
    pub(super) fn start(serve: &Arc<Serve>) -> Self {
        // Replies leave in the order they finish. Each carries its ticket, so its id stays taken
        // until the reply is written: a repeated request under it is refused, and a cancel still
        // finds it. A reply whose request was cancelled while it waited is dropped.
        let (replies, out_rx) = mpsc::channel(MAX_IN_FLIGHT);
        // Progress waits in a queue of its own, so it never holds up a reply.
        let (notes, notes_rx) = mpsc::channel(MAX_IN_FLIGHT);
        Self {
            writer: admission::spawn_writer(out_rx, notes_rx),
            late: tokio::spawn(Arc::clone(serve).announce_late_routes(replies.clone())),
            replies,
            notes,
        }
    }

    /// Writes what is queued and stops. False if stdout failed.
    pub(super) async fn finish(self) -> bool {
        // It holds a sender, and the writer ends once every sender is gone.
        self.late.abort();
        let _ = self.late.await;
        let failed = self.writer.is_finished();
        drop((self.replies, self.notes));
        // Awaited as it ended, it must not be awaited again.
        if !failed {
            let _ = self.writer.await;
        }
        !failed
    }
}

/// Where a request that asked for progress (`_meta.progressToken`) hears it: ahead of its
/// reply, on the same writer. A report the writer has no room for is dropped, before it is
/// built.
pub(super) fn progress_to(
    params: &Value,
    notes: &mpsc::Sender<admission::Note>,
) -> Option<Arc<progress::Reporter>> {
    let token = progress::token(params)?;
    let notes = notes.downgrade();
    Some(progress::Reporter::new(move |mut report, alive| {
        let Some(permit) = notes
            .upgrade()
            .and_then(|notes| notes.try_reserve_owned().ok())
        else {
            return;
        };
        report["progressToken"] = token.clone();
        let note = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": report});
        permit.send((note, alive));
    }))
}
