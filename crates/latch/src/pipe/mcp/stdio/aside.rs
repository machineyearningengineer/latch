//! Requests a stdio server answers beside its calls (PLAN L3): event lists, polls and streams.
//!
//! A call holds the process while it runs and reads its stdout. These hold nothing: they are
//! written through the same stdin queue, and whoever reads stdout, a running call or, between
//! calls, a [`Proc::pump`], hands their messages over here. So events keep arriving during a
//! long call, and a call never waits for a stream.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::{Mutex, MutexGuard, mpsc, watch};

use super::{StdioProcess, io};
use crate::pipe::mcp::McpError;
use crate::pipe::mcp::listing::ToolPages;
use crate::pipe::mcp::protocol::{JsonRpcNotification, JsonRpcRequest, McpToolDef};

/// Names the stream a notification belongs to.
pub(crate) const SUBSCRIPTION_KEY: &str = "io.modelcontextprotocol/subscriptionId";

const NOTES: &str = "notifications/events/";

/// Most messages waiting for one request. One that falls further behind is ended: its client
/// opens it again from the last cursor it read.
const MAX_WAITING: usize = 256;

/// Longest event passed on, in bytes as JSON. A longer one is reported as an error.
const MAX_NOTE_BYTES: usize = 64 * 1024;

/// What a request heard.
#[derive(Debug)]
pub(crate) enum Heard {
    /// `notifications/events/<kind>` for it, without its `_meta`.
    Note { kind: String, params: Value },
    /// Its reply, which ends it: the result, or the error object.
    Reply(Result<Value, Value>),
}

#[derive(Default)]
struct Open {
    by_id: HashMap<u64, mpsc::Sender<Heard>>,
    /// The process is gone: nothing more is answered.
    closed: bool,
}

/// One process's requests beside its calls.
#[derive(Clone)]
pub(super) struct Aside {
    stdin: io::Stdin,
    next_id: Arc<AtomicU64>,
    open: Arc<StdMutex<Open>>,
}

impl Aside {
    pub(super) fn new(stdin: io::Stdin, next_id: Arc<AtomicU64>) -> Self {
        Self {
            stdin,
            next_id,
            open: Arc::default(),
        }
    }

    fn lock(&self) -> StdGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn live(&self) -> bool {
        !self.lock().closed
    }

    /// Whether no request is waiting on the process.
    pub(super) fn idle(&self) -> bool {
        self.lock().by_id.is_empty()
    }

    /// Hands `msg` to the request it is for. True if it is no concern of a call: an event, or
    /// the reply to one of these requests.
    pub(super) fn take(&self, msg: &Value) -> bool {
        let method = msg.get("method").and_then(Value::as_str);
        let (id, heard) = match method {
            Some(method) => {
                let Some(kind) = method.strip_prefix(NOTES) else {
                    return false;
                };
                let id = msg["params"]["_meta"][SUBSCRIPTION_KEY].as_u64();
                (id, note(kind, &msg["params"]))
            }
            None => (msg.get("id").and_then(Value::as_u64), reply(msg)),
        };
        let mut open = self.lock();
        let Some((id, to)) = id.and_then(|id| Some((id, open.by_id.get(&id)?))) else {
            return method.is_some();
        };
        let ends = matches!(heard, Heard::Reply(_));
        let behind = to.try_send(heard).is_err();
        if ends || behind {
            open.by_id.remove(&id);
        }
        drop(open);
        if behind && !ends {
            self.stdin.queue(cancel_line(id));
        }
        true
    }

    /// Sends a request, which waits behind any line being written. `recheck` runs just before
    /// its line starts out.
    async fn ask(
        &self,
        method: &str,
        params: Value,
        recheck: Option<io::Recheck>,
    ) -> Result<Asked, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut line = serde_json::to_vec(&JsonRpcRequest::new(id, method, Some(params)))
            .map_err(|e| McpError::Protocol(e.to_string()))?;
        line.push(b'\n');
        let (tx, rx) = mpsc::channel(MAX_WAITING);
        {
            let mut open = self.lock();
            if open.closed {
                return Err(McpError::Process("the server stopped".to_owned()));
            }
            open.by_id.insert(id, tx);
        }
        let asked = Asked {
            aside: self.clone(),
            id,
            started: io::Started::default(),
            rx,
            _pump: None,
        };
        self.stdin
            .write(line, recheck, Some(asked.started.clone()))
            .await?;
        Ok(asked)
    }
}

fn note(kind: &str, params: &Value) -> Heard {
    let mut params = params.clone();
    if let Some(params) = params.as_object_mut() {
        params.remove("_meta");
    }
    let kind = kind.to_owned();
    if serde_json::to_vec(&params).is_ok_and(|json| json.len() <= MAX_NOTE_BYTES) {
        return Heard::Note { kind, params };
    }
    Heard::Note {
        kind: "error".to_owned(),
        params: json!({"error": {"code": -32603, "message": "an event was too large to pass on"}}),
    }
}

fn reply(msg: &Value) -> Heard {
    Heard::Reply(match msg.get("error") {
        None | Some(Value::Null) => Ok(msg.get("result").cloned().unwrap_or(Value::Null)),
        Some(error) => Err(error.clone()),
    })
}

fn cancel_line(id: u64) -> Vec<u8> {
    let note =
        JsonRpcNotification::new("notifications/cancelled", Some(json!({ "requestId": id })));
    let mut line = serde_json::to_vec(&note).unwrap_or_default();
    line.push(b'\n');
    line
}

/// Ends every request beside its calls once the process is let go.
pub(super) struct Owned(pub(super) Aside);

impl Drop for Owned {
    fn drop(&mut self) {
        let mut open = self.0.lock();
        open.closed = true;
        open.by_id.clear();
    }
}

/// A request beside the calls, until its reply. Dropped before that, it is cancelled upstream.
pub(crate) struct Asked {
    aside: Aside,
    id: u64,
    started: io::Started,
    rx: mpsc::Receiver<Heard>,
    /// Keeps the process read while this waits.
    _pump: Option<AbortOnDrop>,
}

impl Asked {
    /// The next message; `None` once it is over with no reply: the process went, or this fell
    /// too far behind.
    pub(crate) async fn next(&mut self) -> Option<Heard> {
        self.rx.recv().await
    }

    /// Its reply, passing over anything before it. `None` as for [`Self::next`].
    pub(crate) async fn reply(&mut self) -> Option<Result<Value, Value>> {
        loop {
            if let Heard::Reply(reply) = self.next().await? {
                return Some(reply);
            }
        }
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        if self.aside.lock().by_id.remove(&self.id).is_some() {
            let line = cancel_line(self.id);
            self.aside.stdin.queue_cancel(line, self.started.clone());
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A pooled process, held by one call at a time and read by a pump while no call holds it.
pub(in crate::pipe::mcp) struct Proc {
    process: Mutex<Option<StdioProcess>>,
    /// Callers waiting for the process: a pump gives it up to them at once.
    wanted: watch::Sender<usize>,
    /// The running process's requests beside its calls, reached without holding it.
    aside: watch::Sender<Option<Aside>>,
}

impl Default for Proc {
    fn default() -> Self {
        Self {
            process: Mutex::default(),
            wanted: watch::Sender::new(0),
            aside: watch::Sender::new(None),
        }
    }
}

/// Counts a caller as waiting until it is dropped.
struct Waiting<'a>(&'a watch::Sender<usize>);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl Proc {
    /// Holds the process, ahead of any pump.
    pub(super) async fn lock(&self) -> MutexGuard<'_, Option<StdioProcess>> {
        self.wanted.send_modify(|n| *n += 1);
        let _waiting = Waiting(&self.wanted);
        self.process.lock().await
    }

    pub(super) fn try_lock(&self) -> Option<MutexGuard<'_, Option<StdioProcess>>> {
        self.process.try_lock().ok()
    }

    /// Puts a started process in the slot `guard` holds.
    pub(super) fn put(&self, guard: &mut Option<StdioProcess>, process: StdioProcess) {
        self.aside.send_replace(Some(process.aside.0.clone()));
        *guard = Some(process);
    }

    /// Takes the process out for another slot, so nothing here reaches it any more.
    pub(super) fn take_away(&self, guard: &mut Option<StdioProcess>) -> Option<StdioProcess> {
        self.aside.send_replace(None);
        guard.take()
    }

    /// The process's requests beside its calls, once one is running.
    pub(super) async fn running(&self) -> Option<Aside> {
        let mut aside = self.aside.subscribe();
        let live = |a: &Option<Aside>| a.as_ref().is_some_and(Aside::live);
        aside.wait_for(live).await.ok().and_then(|a| a.clone())
    }

    /// Lists the running process's tools beside its calls. `None` if none runs, it stops, or it
    /// says nothing for `wait`, as one that answers in turn during a call: ask it on its own then.
    pub(super) async fn list_beside(
        self: &Arc<Self>,
        wait: Duration,
    ) -> Option<Result<Vec<McpToolDef>, McpError>> {
        let aside = self.aside.borrow().clone().filter(Aside::live)?;
        let mut pages = ToolPages::default();
        loop {
            let params = match pages.next() {
                Ok(Some(params)) => params,
                Ok(None) => return Some(Ok(pages.into_tools())),
                Err(e) => return Some(Err(e)),
            };
            let page = async {
                let mut asked = self.ask(&aside, "tools/list", params, None).await.ok()?;
                asked.reply().await
            };
            match tokio::time::timeout(wait, page).await.ok()?? {
                Ok(page) => {
                    if let Err(e) = pages.add(&page) {
                        return Some(Err(e));
                    }
                }
                Err(error) => {
                    let why = error["message"].as_str().unwrap_or("tools/list failed");
                    return Some(Err(McpError::Upstream(why.to_owned())));
                }
            }
        }
    }

    /// Sends a request beside the calls and keeps the process read while it waits.
    pub(super) async fn ask(
        self: &Arc<Self>,
        aside: &Aside,
        method: &str,
        params: Value,
        recheck: Option<io::Recheck>,
    ) -> Result<Asked, McpError> {
        // Reading starts first: a child blocked writing never reads the request.
        let pump = AbortOnDrop(tokio::spawn(Arc::clone(self).pump()));
        let mut asked = aside.ask(method, params, recheck).await?;
        asked._pump = Some(pump);
        Ok(asked)
    }

    /// Reads the process whenever no caller wants it, until it is gone. A read given up part
    /// way through a line leaves what it read for the next reader.
    async fn pump(self: Arc<Self>) {
        let mut wanted = self.wanted.subscribe();
        loop {
            if wanted.wait_for(|n| *n == 0).await.is_err() {
                return;
            }
            let mut guard = self.process.lock().await;
            let Some(process) = guard.as_mut() else {
                return;
            };
            let ended = tokio::select! {
                biased;
                () = async { let _ = wanted.wait_for(|n| *n > 0).await; } => false,
                () = process.listen() => true,
            };
            process.last_used = std::time::Instant::now();
            if ended {
                if let Some(mut dead) = guard.take() {
                    let _ = dead.child.kill().await;
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use tokio::io::AsyncBufReadExt as _;

    use super::*;

    /// A stream read too slowly ends, with what it already had, and is cancelled upstream. The
    /// one reader never waits for it, so another stream still hears everything.
    #[tokio::test]
    async fn a_stream_that_falls_behind_ends_alone() {
        let (near, far) = tokio::io::duplex(1 << 20);
        let mut sent = tokio::io::BufReader::new(far).lines();
        let aside = Aside::new(io::Stdin::spawn(near), Arc::new(AtomicU64::new(1)));
        let mut slow = aside.ask("events/stream", json!({}), None).await.unwrap();
        let mut other = aside.ask("events/stream", json!({}), None).await.unwrap();
        for _ in 0..2 {
            sent.next_line().await.unwrap();
        }
        let event = |id: u64| {
            json!({"method": "notifications/events/event",
                "params": {"n": 1, "_meta": {SUBSCRIPTION_KEY: id}}})
        };
        for _ in 0..=MAX_WAITING {
            assert!(aside.take(&event(slow.id)));
            assert!(aside.take(&event(other.id)));
            assert!(matches!(other.next().await, Some(Heard::Note { .. })));
        }
        let mut had = 0;
        while slow.next().await.is_some() {
            had += 1;
        }
        assert_eq!(had, MAX_WAITING);
        let cancel: Value =
            serde_json::from_str(&sent.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(cancel["method"], "notifications/cancelled");
        assert_eq!(cancel["params"]["requestId"], slow.id);

        // Too large an event is reported, not passed on; a reply to a call is left to the call.
        let mut large = event(other.id);
        large["params"]["data"] = "x".repeat(MAX_NOTE_BYTES).into();
        assert!(aside.take(&large));
        let heard = other.next().await.unwrap();
        assert!(
            matches!(&heard, Heard::Note { kind, params }
            if kind == "error" && params["error"]["code"] == -32603),
            "{heard:?}"
        );
        assert!(!aside.take(&json!({"id": 99, "result": {}})));
        drop(Owned(aside));
        assert!(other.next().await.is_none());
    }
}
