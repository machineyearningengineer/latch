//! What an agent hears while its call runs (PLAN L3): the upstream's own progress, and latch's
//! status while the call waits for a person. Reported only to an agent that asked for progress
//! (`_meta.progressToken`), on the request that asked.
//!
//! Each report goes to the [`Reporter`] of the request being answered, held in a task-local,
//! so the gate and the pipes report without being handed one. Progress only ever increases, as
//! MCP requires: latch's own reports each add one, and each upstream request's add what that
//! request's own progress rose by (its first report, one). A request's reports stop once it is
//! answered or cancelled, and a status report once what it reports on is over, even those
//! already queued. A gate's waiting note is also checked against the gate itself as it is
//! written: another process may have decided it.

use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::custody::oauth::now_unix_ms;
use crate::gate::{format_gate_id, parse_gate_id};
use crate::store::Store;
use crate::store::m2::GateStatus;

/// Longest progress message forwarded, in characters.
const MAX_MESSAGE: usize = 512;

/// Longest progress token accepted, in bytes as JSON. A longer one gets no progress: every
/// report repeats it.
const MAX_TOKEN_BYTES: usize = 256;

/// Upstream requests whose last progress a request remembers: every call a script may make,
/// each written twice at most (once again to a fresh process). One older than these that
/// reports again counts as new.
const MAX_SOURCES: usize = 2 * super::eval::MAX_SUB_CALLS;

/// The progress token a request asked for, if it is one latch reports to.
pub fn token(params: &Value) -> Option<Value> {
    let token = params.get("_meta")?.get("progressToken")?;
    let fits = match token {
        // Escapes can make a short string long as JSON: its JSON is measured too.
        Value::String(text) => {
            text.len() <= MAX_TOKEN_BYTES
                && serde_json::to_string(text).is_ok_and(|json| json.len() <= MAX_TOKEN_BYTES)
        }
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    };
    fits.then(|| token.clone())
}

/// A name for one upstream request's progress, never reused in this process: wire ids are,
/// by a fresh process or another route.
pub(crate) fn source() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

tokio::task_local! {
    static REPORTER: Option<Arc<Reporter>>;
}

/// Whether a report, perhaps queued, may still be written: its request is live, and so is
/// what it reports on, as a gate still waiting.
#[derive(Clone)]
pub struct Alive {
    request: Arc<AtomicBool>,
    topic: Option<Arc<AtomicBool>>,
    gate: Option<WaitingGate>,
}

impl Alive {
    pub fn holds(&self) -> bool {
        self.request.load(Ordering::SeqCst)
            && self
                .topic
                .as_ref()
                .is_none_or(|topic| topic.load(Ordering::SeqCst))
            && self.gate.as_ref().is_none_or(WaitingGate::waits)
    }

    /// The gate a waiting note is about, for the process that relays the note to check too.
    pub(crate) fn gate(&self) -> Option<[u8; 16]> {
        self.gate.as_ref().map(|gate| gate.id)
    }
}

/// The gate a waiting note is about, and the store that says whether it still waits.
#[derive(Clone)]
pub(crate) struct WaitingGate {
    db: PathBuf,
    id: [u8; 16],
}

impl WaitingGate {
    /// The gate `id`, as another latch process names it, in the store `db` both use.
    pub(crate) fn parse(db: &Path, id: &str) -> Option<Self> {
        let id = parse_gate_id(id).ok()?;
        Some(Self {
            db: db.to_path_buf(),
            id,
        })
    }

    fn waits(&self) -> bool {
        let row = Store::open(&self.db).and_then(|s| s.get_gate_by_id(self.id));
        matches!(row, Ok(Some(gate))
            if gate.status == GateStatus::Pending as i64 && gate.expires_at_ms > now_unix_ms())
    }
}

/// Sends a request's progress to whoever asked for it.
pub struct Reporter {
    send: Box<dyn Fn(Value, Alive) + Send + Sync>,
    state: Mutex<State>,
    live: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    /// The last progress sent.
    last: f64,
    /// Each upstream request's last progress, the latest first.
    sources: VecDeque<(u64, Amount)>,
}

/// A number an upstream reported, kept as it came: a step between large integers would be lost
/// in floating point.
#[derive(Clone, Copy)]
enum Amount {
    Whole(i128),
    Real(f64),
}

impl Amount {
    fn of(value: &Value) -> Option<Self> {
        let whole = value.as_i64().map(i128::from);
        whole
            .or_else(|| value.as_u64().map(i128::from))
            .map(Self::Whole)
            .or_else(|| value.as_f64().filter(|n| n.is_finite()).map(Self::Real))
    }

    /// How much larger it is than `before`.
    fn since(self, before: Self) -> f64 {
        match (self, before) {
            (Self::Whole(now), Self::Whole(before)) => (now - before) as f64,
            _ => self.real() - before.real(),
        }
    }

    fn real(self) -> f64 {
        match self {
            Self::Whole(n) => n as f64,
            Self::Real(n) => n,
        }
    }
}

/// `last` raised by `by`, or by the least step that still raises it where `by` is too small to
/// show at its size. `None` past the largest finite number.
fn advance(last: f64, by: f64) -> Option<f64> {
    let next = last + by;
    let next = if next > last {
        next
    } else {
        // `last` is never negative: the next representable number up.
        f64::from_bits(last.to_bits() + 1)
    };
    next.is_finite().then_some(next)
}

impl Reporter {
    /// `send` receives each report as `notifications/progress` params, without the token, and
    /// what must still hold for it to be written if it is queued.
    pub fn new(send: impl Fn(Value, Alive) + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            send: Box::new(send),
            state: Mutex::default(),
            live: Arc::new(AtomicBool::new(true)),
        })
    }

    /// Ends the request's reports, when it is answered or dropped.
    pub fn ending(self: &Arc<Self>) -> Ending {
        Ending(Arc::clone(self))
    }

    fn send(&self, report: Value, topic: Option<Arc<AtomicBool>>, gate: Option<WaitingGate>) {
        let alive = Alive {
            request: Arc::clone(&self.live),
            topic,
            gate,
        };
        // The gate is read once, as the report is written.
        if self.live.load(Ordering::SeqCst) {
            (self.send)(report, alive);
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Latch's own status on `topic`, such as `gate`'s wait.
    fn status(&self, message: &str, topic: Arc<AtomicBool>, gate: Option<WaitingGate>) {
        let mut state = self.state();
        let Some(next) = advance(state.last, 1.0) else {
            return;
        };
        state.last = next;
        let report = json!({ "progress": next, "message": bounded(message) });
        self.send(report, Some(topic), gate);
    }

    /// The upstream's `notifications/progress` params for its request `source`, sent on this
    /// request's behalf. A report that does not raise its own request's progress is dropped.
    pub fn upstream(&self, params: &Value, source: u64) {
        let Some(raw) = params.get("progress").and_then(Amount::of) else {
            return;
        };
        let mut state = self.state();
        let seen = state.sources.iter().position(|(s, _)| *s == source);
        let by = match seen.and_then(|at| state.sources.get(at)) {
            Some((_, before)) => raw.since(*before),
            None => 1.0,
        };
        // Both finite: `by` is a number.
        if by <= 0.0 {
            return;
        }
        if let Some(at) = seen {
            state.sources.remove(at);
        }
        state.sources.push_front((source, raw));
        state.sources.truncate(MAX_SOURCES);
        let Some(next) = advance(state.last, by) else {
            return;
        };
        // What is left keeps its size. A total too close to show at this one is left out: equal
        // to the progress, it would say the work is done.
        let total = params
            .get("total")
            .and_then(Amount::of)
            .map(|total| total.since(raw))
            .filter(|left| *left == 0.0 || (*left > 0.0 && next + left > next))
            .map(|left| next + left);
        self.forward(&mut state, next, total, params, None);
    }

    /// Params another latch process already numbered, as the daemon's for a session, and the
    /// gate they are about.
    pub(crate) fn relay(&self, params: &Value, gate: Option<WaitingGate>) {
        let Some(progress) = params.get("progress").and_then(Value::as_f64) else {
            return;
        };
        let total = params.get("total").and_then(Value::as_f64);
        let mut state = self.state();
        self.forward(&mut state, progress, total, params, gate);
    }

    fn forward(
        &self,
        state: &mut State,
        progress: f64,
        total: Option<f64>,
        params: &Value,
        gate: Option<WaitingGate>,
    ) {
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
        self.send(out, None, gate);
    }
}

/// Ends a request's reports when dropped: answered, or its task aborted.
pub struct Ending(Arc<Reporter>);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.live.store(false, Ordering::SeqCst);
    }
}

/// Something latch reports its status on, such as a gate's wait. Once it is dropped, its
/// reports still queued are never written.
pub struct Topic(Arc<AtomicBool>);

impl Topic {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }

    /// Reports `message` to the request being answered, if it asked for progress.
    pub fn status(&self, message: &str) {
        if let Some(reporter) = current() {
            reporter.status(message, Arc::clone(&self.0), None);
        }
    }

    /// Reports that the request being answered waits for approval of the gate `id` in `db`.
    pub(crate) fn waiting(&self, db: &Path, id: [u8; 16]) {
        if let Some(reporter) = current() {
            let gate = WaitingGate {
                db: db.to_path_buf(),
                id,
            };
            let message = format!("waiting for approval of gate {}", format_gate_id(id));
            reporter.status(&message, Arc::clone(&self.0), Some(gate));
        }
    }
}

impl Default for Topic {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Topic {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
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

/// Forwards an upstream's progress note on one of its `tools/call`s, named `source`, to the
/// request being answered, if it asked for progress. Only a call's: it is what the agent
/// asked about.
pub(crate) fn upstream(msg: &Value, source: u64) {
    if let (Some(reporter), Some(params)) = (current(), msg.get("params")) {
        reporter.upstream(params, source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect() -> (Arc<Reporter>, Arc<Mutex<Vec<Value>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&sent);
        let reporter = Reporter::new(move |v, _| into.lock().unwrap().push(v));
        (reporter, sent)
    }

    #[tokio::test]
    async fn progress_only_increases_across_latch_and_the_upstream() {
        let (reporter, sent) = collect();
        let gate = Topic::new();
        scope(Some(Arc::clone(&reporter)), async {
            gate.status("waiting for approval");
            gate.status("waiting for approval");
        })
        .await;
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
        reporter.relay(&json!({"progress": 2, "total": 4, "message": "m"}), None);
        reporter.relay(&json!({"progress": 1}), None);
        reporter.relay(&json!({"progress": 3, "total": 1}), None);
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
        Topic::new().status("outside any request");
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
    /// while its request is live and what it reports on is still under way.
    #[tokio::test]
    async fn an_ended_request_reports_nothing() {
        let alive = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&alive);
        let reporter = Reporter::new(move |_, alive| into.lock().unwrap().push(alive));
        let gate = Topic::new();
        scope(Some(Arc::clone(&reporter)), async {
            gate.status("waiting");
            reporter.upstream(&json!({"progress": 1}), 1);
        })
        .await;
        let queued = std::mem::take(&mut *alive.lock().unwrap());
        assert!(queued.iter().all(Alive::holds));
        drop(gate);
        assert!(!queued[0].holds(), "a gate's note outlived its wait");
        assert!(queued[1].holds());
        let ending = reporter.ending();
        drop(ending);
        assert!(!queued[1].holds());
        scope(Some(Arc::clone(&reporter)), async {
            Topic::new().status("late");
            reporter.upstream(&json!({"progress": 2}), 1);
        })
        .await;
        assert!(alive.lock().unwrap().is_empty());
    }

    /// A latch report between two of an upstream's never hides the second, and calls that
    /// take turns each count what they rose by.
    #[tokio::test]
    async fn interleaved_reports_all_get_through() {
        let (reporter, sent) = collect();
        let gate = Topic::new();
        scope(Some(Arc::clone(&reporter)), async {
            reporter.upstream(&json!({"progress": 0, "total": 100}), 1);
            gate.status("waiting");
            reporter.upstream(&json!({"progress": 10, "total": 100}), 1);
            reporter.upstream(&json!({"progress": 5}), 2);
            reporter.upstream(&json!({"progress": 10, "total": 100}), 1);
            reporter.upstream(&json!({"progress": 35, "total": 100}), 1);
            reporter.upstream(&json!({"progress": 7}), 2);
            // Many short calls between two reports of a long one do not reset it.
            for source in 3..40 {
                reporter.upstream(&json!({"progress": 0}), source);
            }
            reporter.upstream(&json!({"progress": 50, "total": 100}), 1);
        })
        .await;
        let sent = sent.lock().unwrap();
        let at = |i: usize| (sent[i]["progress"].as_f64(), sent[i]["total"].as_f64());
        assert_eq!(at(0), (Some(1.0), Some(101.0)));
        assert_eq!(at(1), (Some(2.0), None));
        assert_eq!(at(2), (Some(12.0), Some(102.0)));
        assert_eq!(at(3), (Some(13.0), None));
        assert_eq!(at(4), (Some(38.0), Some(103.0)));
        assert_eq!(at(5), (Some(40.0), None));
        assert_eq!(sent.len(), 6 + 37 + 1);
        assert_eq!(at(43), (Some(92.0), Some(142.0)));
    }

    /// A step too small to show at a large size survives the JSON it crosses to an agent, as
    /// through the daemon.
    #[tokio::test]
    async fn large_progress_survives_its_json() {
        let (reporter, sent) = collect();
        let gate = Topic::new();
        scope(Some(Arc::clone(&reporter)), async {
            reporter.upstream(&json!({"progress": 0}), 1);
            reporter.upstream(&json!({"progress": 1e18}), 1);
            gate.status("waiting");
        })
        .await;
        let (relayed, got) = collect();
        for report in sent.lock().unwrap().iter() {
            let wire: Value = serde_json::from_str(&report.to_string()).unwrap();
            relayed.relay(&wire, None);
        }
        assert_eq!(got.lock().unwrap().len(), 3);
    }

    /// Past the size where adding one changes nothing, each report is still larger.
    #[tokio::test]
    async fn large_progress_still_increases() {
        let (reporter, sent) = collect();
        let gate = Topic::new();
        scope(Some(Arc::clone(&reporter)), async {
            reporter.upstream(&json!({"progress": 0}), 1);
            reporter.upstream(&json!({"progress": 1e16}), 1);
            gate.status("waiting");
            gate.status("waiting");
        })
        .await;
        let progress: Vec<f64> = sent
            .lock()
            .unwrap()
            .iter()
            .map(|v| v["progress"].as_f64().unwrap())
            .collect();
        assert_eq!(progress.len(), 4);
        assert!(progress.windows(2).all(|w| w[1] > w[0]), "{progress:?}");
    }

    /// Steps of one between integers that floating point cannot tell apart are each reported.
    #[test]
    fn large_integer_steps_are_all_reported() {
        let (reporter, sent) = collect();
        for step in 0..4u64 {
            reporter.upstream(&json!({"progress": (1u64 << 60) + step}), 1);
        }
        // The same again is no step.
        reporter.upstream(&json!({"progress": (1u64 << 60) + 3}), 1);
        let sent = sent.lock().unwrap();
        let progress: Vec<_> = sent.iter().map(|v| v["progress"].as_f64()).collect();
        assert_eq!(progress, [Some(1.0), Some(2.0), Some(3.0), Some(4.0)]);
    }

    /// After a very large report, a new call that has just started never looks finished.
    #[test]
    fn a_total_that_cannot_be_told_from_the_progress_is_left_out() {
        let (reporter, sent) = collect();
        reporter.upstream(&json!({"progress": 0}), 1);
        reporter.upstream(&json!({"progress": 1u64 << 60}), 1);
        reporter.upstream(&json!({"progress": 0, "total": 1}), 2);
        reporter.upstream(&json!({"progress": 1, "total": 1}), 2);
        let sent = sent.lock().unwrap();
        assert!(sent[2].get("total").is_none(), "{:?}", sent[2]);
        assert_eq!(sent[3]["total"], sent[3]["progress"]);
    }

    /// A waiting note still queued when another process decides the gate is never written, even
    /// before the wait has seen the decision.
    #[tokio::test]
    async fn a_waiting_note_is_stale_once_its_gate_is_decided_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let store = Store::open(&db).unwrap();
        store.test_lease([1; 16]).unwrap();
        let owner = store.ensure_local_owner(1).unwrap();
        let expires = now_unix_ms() + 60_000;
        let gate = |digest: u8| {
            let new = store.create_or_get_gate([1; 16], "r", [digest; 32], "x", expires, 0, 8);
            new.unwrap().unwrap().id
        };
        let (denied, open) = (gate(1), gate(2));
        let queued = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&queued);
        let reporter = Reporter::new(move |_, alive: Alive| into.lock().unwrap().push(alive));
        let wait = Topic::new();
        scope(Some(reporter), async {
            wait.waiting(&db, denied);
            wait.waiting(&db, open);
        })
        .await;
        let queued = queued.lock().unwrap();
        assert!(queued.iter().all(Alive::holds));
        assert!(store.decide_gate(denied, false, owner, 1).unwrap());
        assert!(!queued[0].holds(), "a decided gate still said it waits");
        assert!(queued[1].holds());
    }

    #[test]
    fn only_a_short_token_is_reported_to() {
        let meta = |token: Value| json!({"_meta": {"progressToken": token}});
        assert_eq!(token(&meta(json!(7))), Some(json!(7)));
        assert_eq!(token(&meta(json!("abc"))), Some(json!("abc")));
        assert_eq!(token(&meta(json!("x".repeat(4096)))), None);
        // Short, but long once escaped.
        assert_eq!(token(&meta(json!("\u{1}".repeat(200)))), None);
        assert_eq!(token(&meta(json!(1.5))), None);
        assert_eq!(token(&json!({})), None);
    }
}
