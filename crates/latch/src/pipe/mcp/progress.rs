//! What an agent hears while its call runs (PLAN L3): the upstream's own progress, and latch's
//! status while the call waits for a person. Reported only to an agent that asked for progress
//! (`_meta.progressToken`), on the request that asked.
//!
//! Each report goes to the [`Reporter`] of the request being answered, held in a task-local,
//! so the gate and the pipes report without being handed one. Progress only ever increases, as
//! MCP requires: latch's own reports count up from 1, and each upstream request's are added on
//! top of the last one sent before that request first reported. A request's reports stop once
//! it is answered or cancelled, even those already queued.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// Longest progress message forwarded, in characters.
const MAX_MESSAGE: usize = 512;

/// Longest progress token accepted, in bytes as JSON. A longer one gets no progress: every
/// report repeats it.
const MAX_TOKEN_BYTES: usize = 256;

/// The progress token a request asked for, if it is one latch reports to.
pub fn token(params: &Value) -> Option<Value> {
    let token = params.get("_meta")?.get("progressToken")?;
    let fits = match token {
        Value::String(text) => text.len() <= MAX_TOKEN_BYTES - 2,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    };
    fits.then(|| token.clone())
}

tokio::task_local! {
    static REPORTER: Option<Arc<Reporter>>;
}

/// Sends a request's progress to whoever asked for it.
pub struct Reporter {
    send: Box<dyn Fn(Value) + Send + Sync>,
    state: Mutex<State>,
    live: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    /// The last progress sent.
    last: f64,
    /// What the upstream's progress is added to: one past the last progress sent before the
    /// upstream request reporting first reported, so its first report, often 0, still
    /// increases. A script's calls each report from their own start.
    base: f64,
    /// The upstream request `base` is for.
    source: Option<u64>,
}

impl Reporter {
    /// `send` receives each report as `notifications/progress` params, without the token.
    pub fn new(send: impl Fn(Value) + Send + Sync + 'static) -> Arc<Self> {
        Self::with_live(Arc::new(AtomicBool::new(true)), send)
    }

    /// As [`Reporter::new`], ending when `live` turns false: `send` can check it again later,
    /// as a writer does for a report it queued.
    pub fn with_live(
        live: Arc<AtomicBool>,
        send: impl Fn(Value) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            send: Box::new(send),
            state: Mutex::default(),
            live,
        })
    }

    /// False once the request is answered or cancelled. A report queued before then is
    /// written only while this holds.
    pub fn live(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.live)
    }

    /// Ends the request's reports, when it is answered or dropped.
    pub fn ending(self: &Arc<Self>) -> Ending {
        Ending(Arc::clone(self))
    }

    fn send(&self, report: Value) {
        if self.live.load(Ordering::SeqCst) {
            (self.send)(report);
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Latch's own status, such as waiting for approval.
    pub fn status(&self, message: &str) {
        let mut state = self.state();
        state.last += 1.0;
        self.send(json!({ "progress": state.last, "message": bounded(message) }));
    }

    /// The upstream's `notifications/progress` params for its request `source`, sent on this
    /// request's behalf. A report that does not increase is dropped.
    pub fn upstream(&self, params: &Value, source: u64) {
        let Some(progress) = params.get("progress").and_then(Value::as_f64) else {
            return;
        };
        let mut state = self.state();
        if state.source != Some(source) {
            state.source = Some(source);
            state.base = state.last + 1.0;
        }
        let base = state.base;
        let total = params
            .get("total")
            .and_then(Value::as_f64)
            .map(|t| base + t);
        self.forward(&mut state, base + progress, total, params);
    }

    /// Params another latch process already numbered, as the daemon's for a session.
    pub fn relay(&self, params: &Value) {
        let Some(progress) = params.get("progress").and_then(Value::as_f64) else {
            return;
        };
        let total = params.get("total").and_then(Value::as_f64);
        let mut state = self.state();
        self.forward(&mut state, progress, total, params);
    }

    fn forward(&self, state: &mut State, progress: f64, total: Option<f64>, params: &Value) {
        if !(progress.is_finite() && progress > state.last) {
            return;
        }
        state.last = progress;
        let mut out = json!({ "progress": progress });
        if let Some(total) = total.filter(|t| t.is_finite() && *t >= progress) {
            out["total"] = json!(total);
        }
        if let Some(message) = params.get("message").and_then(Value::as_str) {
            out["message"] = json!(bounded(message));
        }
        self.send(out);
    }
}

/// Ends a request's reports when dropped: answered, or its task aborted.
pub struct Ending(Arc<Reporter>);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.live.store(false, Ordering::SeqCst);
    }
}

fn bounded(message: &str) -> String {
    message.chars().take(MAX_MESSAGE).collect()
}

/// Runs `work` reporting its progress to `reporter`, if any.
pub fn scope<F: Future>(
    reporter: Option<Arc<Reporter>>,
    work: F,
) -> impl Future<Output = F::Output> {
    REPORTER.scope(reporter, work)
}

/// The reporter of the request being answered, if it asked for progress.
pub fn current() -> Option<Arc<Reporter>> {
    REPORTER.try_with(Clone::clone).ok().flatten()
}

/// Reports latch's own status to the request being answered, if it asked for progress.
pub fn status(message: &str) {
    if let Some(reporter) = current() {
        reporter.status(message);
    }
}

/// Forwards an upstream's progress note on its `tools/call` `id` to the request being
/// answered, if it asked for progress. Only a call's: it is what the agent asked about.
pub(crate) fn upstream(msg: &Value, id: u64) {
    if let (Some(reporter), Some(params)) = (current(), msg.get("params")) {
        reporter.upstream(params, id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect() -> (Arc<Reporter>, Arc<Mutex<Vec<Value>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&sent);
        let reporter = Reporter::new(move |v| into.lock().unwrap().push(v));
        (reporter, sent)
    }

    #[test]
    fn progress_only_increases_across_latch_and_the_upstream() {
        let (reporter, sent) = collect();
        reporter.status("waiting for approval");
        reporter.status("waiting for approval");
        reporter.upstream(
            &json!({"progress": 0, "total": 10, "message": "starting"}),
            1,
        );
        reporter.upstream(&json!({"progress": 3, "total": 10}), 1);
        reporter.upstream(&json!({"progress": 3}), 1);
        reporter.upstream(&json!({"progress": 1}), 1);
        reporter.upstream(&json!({"progress": "x"}), 1);
        reporter.upstream(&json!({"progress": 5, "message": "y".repeat(2000)}), 1);
        let sent = sent.lock().unwrap();
        let progress: Vec<f64> = sent
            .iter()
            .map(|v| v["progress"].as_f64().unwrap())
            .collect();
        assert_eq!(progress, [1.0, 2.0, 3.0, 6.0, 8.0]);
        assert_eq!(sent[2]["total"], 13.0);
        assert_eq!(sent[2]["message"], "starting");
        assert_eq!(sent[4]["message"].as_str().unwrap().len(), MAX_MESSAGE);
    }

    #[test]
    fn a_relayed_report_keeps_its_numbers_and_never_goes_back() {
        let (reporter, sent) = collect();
        reporter.relay(&json!({"progress": 2, "total": 4, "message": "m"}));
        reporter.relay(&json!({"progress": 1}));
        reporter.relay(&json!({"progress": 3, "total": 1}));
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(
            sent[0],
            json!({"progress": 2.0, "total": 4.0, "message": "m"})
        );
        assert_eq!(sent[1], json!({"progress": 3.0}));
    }

    #[tokio::test]
    async fn only_a_request_that_asked_hears_progress() {
        let (reporter, sent) = collect();
        let note = json!({"method": "notifications/progress", "params": {"progressToken": 7, "progress": 1}});
        scope(None, async { upstream(&note, 7) }).await;
        scope(Some(Arc::clone(&reporter)), async { upstream(&note, 7) }).await;
        status("outside any request");
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    /// A script's calls each report from 0; the agent still hears progress increase.
    #[test]
    fn each_upstream_call_reports_from_its_own_start() {
        let (reporter, sent) = collect();
        reporter.upstream(&json!({"progress": 0}), 1);
        reporter.upstream(&json!({"progress": 1}), 1);
        reporter.upstream(&json!({"progress": 0}), 2);
        reporter.upstream(&json!({"progress": 1}), 2);
        let progress: Vec<f64> = sent
            .lock()
            .unwrap()
            .iter()
            .map(|v| v["progress"].as_f64().unwrap())
            .collect();
        assert_eq!(progress, [1.0, 2.0, 3.0, 4.0]);
    }

    /// Nothing is reported once the request ended, and a report already queued is written only
    /// while the request is live.
    #[test]
    fn an_ended_request_reports_nothing() {
        let (reporter, sent) = collect();
        let live = reporter.live();
        drop(reporter.ending());
        assert!(!live.load(Ordering::SeqCst));
        reporter.status("late");
        reporter.upstream(&json!({"progress": 1}), 1);
        assert!(sent.lock().unwrap().is_empty());
    }

    #[test]
    fn only_a_short_token_is_reported_to() {
        let meta = |token: Value| json!({"_meta": {"progressToken": token}});
        assert_eq!(token(&meta(json!(7))), Some(json!(7)));
        assert_eq!(token(&meta(json!("abc"))), Some(json!("abc")));
        assert_eq!(token(&meta(json!("x".repeat(4096)))), None);
        assert_eq!(token(&meta(json!(1.5))), None);
        assert_eq!(token(&json!({})), None);
    }
}
