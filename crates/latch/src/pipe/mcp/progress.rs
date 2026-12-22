//! What an agent hears while its call runs (PLAN L3): the upstream's own progress, and latch's
//! status while the call waits for a person. Reported only to an agent that asked for progress
//! (`_meta.progressToken`), on the request that asked.
//!
//! Each report goes to the [`Reporter`] of the request being answered, held in a task-local,
//! so the gate and the pipes report without being handed one. Progress only ever increases, as
//! MCP requires: latch's own reports count up from 1, and the upstream's are added on top of the
//! last one sent before the upstream first reported.

use std::future::Future;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// Longest progress message forwarded, in characters.
const MAX_MESSAGE: usize = 512;

tokio::task_local! {
    static REPORTER: Option<Arc<Reporter>>;
}

/// Sends a request's progress to whoever asked for it.
pub struct Reporter {
    send: Box<dyn Fn(Value) + Send + Sync>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The last progress sent.
    last: f64,
    /// What the upstream's progress is added to: one past the last progress sent before it
    /// first reported, so its first report, often 0, still increases.
    base: Option<f64>,
}

impl Reporter {
    /// `send` receives each report as `notifications/progress` params, without the token.
    pub fn new(send: impl Fn(Value) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            send: Box::new(send),
            state: Mutex::default(),
        })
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
        (self.send)(json!({ "progress": state.last, "message": bounded(message) }));
    }

    /// The upstream's `notifications/progress` params for this request. A report that does not
    /// increase is dropped.
    pub fn upstream(&self, params: &Value) {
        let Some(progress) = params.get("progress").and_then(Value::as_f64) else {
            return;
        };
        let mut state = self.state();
        let next = state.last + 1.0;
        let base = *state.base.get_or_insert(next);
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
        (self.send)(out);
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

/// Forwards `msg` if it is the upstream's progress on its request `id`. True if it was.
pub(crate) fn heard(msg: &Value, id: u64) -> bool {
    if !super::reports_progress(msg, id) {
        return false;
    }
    if let (Some(reporter), Some(params)) = (current(), msg.get("params")) {
        reporter.upstream(params);
    }
    true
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
        reporter.upstream(&json!({"progress": 0, "total": 10, "message": "starting"}));
        reporter.upstream(&json!({"progress": 3, "total": 10}));
        reporter.upstream(&json!({"progress": 3}));
        reporter.upstream(&json!({"progress": 1}));
        reporter.upstream(&json!({"progress": "x"}));
        reporter.upstream(&json!({"progress": 5, "message": "y".repeat(2000)}));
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
        assert!(scope(None, async { heard(&note, 7) }).await);
        assert!(scope(Some(Arc::clone(&reporter)), async { heard(&note, 7) }).await);
        assert!(!scope(Some(reporter), async { heard(&note, 8) }).await);
        status("outside any request");
        assert_eq!(sent.lock().unwrap().len(), 1);
    }
}
