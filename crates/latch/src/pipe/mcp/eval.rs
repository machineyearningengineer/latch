//! Isolated sandboxed Luau data-plane `eval` module (`mlua`).
//!
//! Strictly data-plane (never policy). Enforces:
//! - `sandbox(true)` with `table`/`string`/`math`/`utf8`/`json` only (zero `io`/`os`/`package`/`debug`)
//! - `4 MB` RAM cap per VM
//! - `100k`-op interrupt fuel PLUS hard wall-clock timeout (catches C `string.find` backtracking)
//! - Max `32` sub-calls per `eval` and recursive meta-tool (`eval`/`call`/`search`) blocking
//! - Max `8` concurrent in-memory parked VMs (not crash-durable; inhibits daemon idle-exit)
//! - Re-verification of lease + fresh `AuthorizedHop` on resume after any `gate` yield

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use futures_util::future::{AbortHandle, Aborted, abortable};
use futures_util::stream::FuturesUnordered;
use mlua::{Lua, LuaOptions, LuaSerdeExt, StdLib, Value as LuaValue, VmState};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::Semaphore;

use super::protocol::McpCallResult;

/// Hard memory limit per Luau VM (`4 MB`).
pub const MAX_VM_MEMORY_BYTES: usize = 4 * 1024 * 1024;

/// Hard VM instruction/interrupt fuel budget (`100k` ticks).
pub const MAX_VM_FUEL_OPS: u64 = 100_000;

/// Maximum sub-tool invocations permitted in a single `eval`.
pub const MAX_SUB_CALLS: usize = 32;

/// Maximum concurrent active/parked Luau VMs across the daemon.
pub const MAX_PARKED_VMS: usize = 8;

/// Maximum Luau script source size (`64 KiB`).
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;

/// Default wall-clock execution limit (excluding time parked waiting for operator `gate` approval).
pub const DEFAULT_WALL_CLOCK_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_RESULT_BYTES: usize = 1024 * 1024;
const MAX_PARALLEL: usize = 8;

// Only time parked at the operator's gate can extend the execution deadline.
// Overlapping waits share a single allowance, also bounded by the IPC deadline.
#[derive(Clone, Copy)]
struct Timer {
    deadline: Instant,
    allowance: Duration,
    parked: Option<Instant>,
    gates: usize,
    calls: usize,
}
impl Timer {
    fn remaining(&self) -> Duration {
        let credit = self
            .parked
            .map_or(Duration::ZERO, |t| t.elapsed().min(self.allowance));
        (self.deadline + credit).saturating_duration_since(Instant::now())
    }

    fn update(&mut self, gate: bool, enter: bool) {
        let count = if gate {
            &mut self.gates
        } else {
            &mut self.calls
        };
        if enter {
            *count += 1;
        } else {
            *count -= 1;
        }
        if self.gates > 0 && self.gates == self.calls {
            self.parked.get_or_insert_with(Instant::now);
        } else if let Some(start) = self.parked.take() {
            let delta = start.elapsed().min(self.allowance);
            self.deadline += delta;
            self.allowance -= delta;
        }
    }
}
tokio::task_local! { static TIMER: tokio::sync::watch::Sender<Timer>; }
pub(crate) struct WaitGuard(bool);
impl WaitGuard {
    pub(crate) fn enter(gate: bool) -> Self {
        let _ = TIMER.try_with(|tx| tx.send_modify(|t| t.update(gate, true)));
        Self(gate)
    }
}
impl Drop for WaitGuard {
    fn drop(&mut self) {
        let _ = TIMER.try_with(|tx| tx.send_modify(|t| t.update(self.0, false)));
    }
}

async fn deadline(mut rx: tokio::sync::watch::Receiver<Timer>) {
    loop {
        let timer = *rx.borrow_and_update();
        let remaining = timer.remaining();
        if remaining.is_zero() {
            return;
        }
        let delay = if timer.parked.is_some() {
            remaining + timer.allowance
        } else {
            remaining
        };
        if tokio::time::timeout(delay, rx.changed())
            .await
            .is_ok_and(|v| v.is_err())
        {
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Default)]
struct Limits {
    calls: AtomicUsize,
    bytes: AtomicUsize,
}
impl Limits {
    fn charge(&self) -> mlua::Result<()> {
        if self.calls.fetch_add(1, Ordering::Relaxed) >= MAX_SUB_CALLS {
            return Err(mlua::Error::RuntimeError(format!(
                "eval sub-call limit ({MAX_SUB_CALLS}) exceeded"
            )));
        }
        Ok(())
    }
    fn encode(&self, lua: &Lua, v: Value) -> mlua::Result<LuaValue> {
        let size = serde_json::to_vec(&v).map_err(mlua::Error::external)?.len();
        if self
            .bytes
            .fetch_add(size, Ordering::Relaxed)
            .saturating_add(size)
            > MAX_RESULT_BYTES
        {
            return Err(mlua::Error::RuntimeError(
                "eval aggregate result exceeds 1 MiB".into(),
            ));
        }
        lua.to_value(&v)
    }
}

const BLOCKED_META_TOOLS: &[&str] = &["eval", "call", "search"];

/// Errors returned by sandboxed Luau `eval`.
#[derive(Debug, Error)]
pub enum EvalError {
    #[error("script exceeds maximum size of {MAX_SCRIPT_BYTES} bytes")]
    ScriptTooLarge,
    #[error("too many concurrent eval VMs (limit {MAX_PARKED_VMS})")]
    TooManyParkedVms,
    #[error("eval wall-clock timeout exceeded")]
    TimedOut,
    #[error("eval execution failed: {0}")]
    Runtime(String),
    /// A sub-call may have acted and its reply was lost. The script ran no call after it.
    #[error("outcome unknown: {0}")]
    OutcomeUnknown(String),
}

/// What a script's calls did, kept outside the VM so a timeout can still read it. Once a call's
/// outcome is unknown, no later call in the script is dispatched. One lock keeps the reason and
/// the count of dispatched calls consistent for a reader racing the last reply.
#[derive(Default)]
struct CallLedger(std::sync::Mutex<LedgerState>);

#[derive(Default)]
struct LedgerState {
    unknown: Option<String>,
    /// Calls dispatched upstream and not yet answered.
    dispatched: usize,
    /// The script is over: no further call may dispatch.
    stopped: bool,
}

impl CallLedger {
    fn state(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn unknown(&self) -> Option<String> {
        self.state().unknown.clone()
    }

    fn mark_unknown(&self, reason: String) {
        self.state().unknown.get_or_insert(reason);
    }

    /// Stops the script: no call dispatches after this. Returns why the script must report an
    /// unknown outcome, if it must, read under the same lock so no call slips in between.
    fn stop(&self) -> Option<String> {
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
    static DISPATCH: Arc<CallMark>;
    /// The parallel item running the current call, if any.
    static ITEM: Arc<ItemState>;
}

/// One item of a parallel batch.
#[derive(Default)]
struct ItemState {
    /// Set once any call of the item dispatches.
    dispatched: AtomicBool,
    /// The batch failed: the item may finish a call already sent, but sends no other.
    stopped: AtomicBool,
}

/// One `latch.call`: whether it has gone upstream yet.
struct CallMark {
    ledger: Arc<CallLedger>,
    dispatched: AtomicBool,
    item: Option<Arc<ItemState>>,
}

impl CallMark {
    /// Records the call as sent. False if the script or its batch item has stopped: the call must
    /// not leave.
    fn dispatch(&self) -> bool {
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
fn refuse_reason(ledger: &CallLedger) -> Option<&'static str> {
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
struct InFlightCall {
    mark: Arc<CallMark>,
    answered: bool,
}

impl Drop for InFlightCall {
    fn drop(&mut self) {
        if !self.mark.dispatched.load(Ordering::SeqCst) {
            return;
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

/// Host bridge invoked by Luau `latch.call(...)` and `latch.search(...)`.
///
/// Implementations MUST re-verify lease validity, revocation, policy, and
/// mint a fresh `AuthorizedHop` on every call (including after any `gate` yield).
pub trait EvalHost: Send + Sync + 'static {
    fn call_tool(
        &self,
        wire_tool: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>>;

    fn search_tools(
        &self,
        query: String,
        route: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>>;

    /// Whether [`call_tool`](Self::call_tool) calls [`note_dispatch`] before a call leaves. If
    /// not, every call counts as dispatched once it starts.
    fn reports_dispatch(&self) -> bool {
        false
    }
}

/// Pool bounding concurrent/parked Luau VMs (`MAX_PARKED_VMS = 8`) and tracking parked count.
#[derive(Clone)]
pub struct EvalPool {
    permits: Arc<Semaphore>,
    active_count: Arc<AtomicUsize>,
}

// A small Luau table can reference a large string or nested table many
// times. Bound expansion before serde allocates the corresponding Rust tree.
fn bounded_value(lua: &Lua, input: LuaValue) -> mlua::Result<Value> {
    fn check(value: &LuaValue, depth: usize, remaining: &mut usize) -> mlua::Result<()> {
        let size = match value {
            LuaValue::String(s) => s.as_bytes().len() + 2,
            _ => 1,
        };
        *remaining = remaining
            .checked_sub(size)
            .ok_or_else(|| mlua::Error::RuntimeError("eval value exceeds 1 MiB".into()))?;
        if let LuaValue::Table(t) = value {
            if depth == 64 {
                return Err(mlua::Error::RuntimeError(
                    "eval table nesting exceeds 64".into(),
                ));
            }
            for pair in t.clone().pairs::<LuaValue, LuaValue>() {
                let (key, v) = pair?;
                check(&key, depth + 1, remaining)?;
                check(&v, depth + 1, remaining)?;
            }
        }
        Ok(())
    }
    let mut remaining = MAX_RESULT_BYTES;
    check(&input, 0, &mut remaining)?;
    lua.from_value(input)
}

async fn evaluate(lua: &Lua, script: &str) -> Result<Value, EvalError> {
    let chunk = lua.load(script).set_name("eval");
    let result = chunk
        .eval_async::<LuaValue>()
        .await
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    let output = bounded_value(lua, result)
        .map_err(|e| EvalError::Runtime(format!("result encode failed: {e}")))?;
    if serde_json::to_vec(&output)
        .map_err(|e| EvalError::Runtime(e.to_string()))?
        .len()
        > MAX_RESULT_BYTES
    {
        return Err(EvalError::Runtime("eval output exceeds 1 MiB".into()));
    }
    Ok(output)
}

impl Default for EvalPool {
    fn default() -> Self {
        Self::new()
    }
}

impl EvalPool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_PARKED_VMS)),
            active_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Returns the number of currently active/parked VMs (inhibits daemon idle-exit while > 0).
    #[must_use]
    pub fn active_vms(&self) -> usize {
        self.active_count.load(Ordering::SeqCst)
    }

    /// Executes `script` inside a freshly sandboxed Luau VM with hard RAM, fuel, wall-clock,
    /// and sub-call bounds.
    pub async fn run_script(
        &self,
        script: &str,
        host: Arc<dyn EvalHost>,
        wall_clock_timeout: Duration,
    ) -> Result<Value, EvalError> {
        if script.len() > MAX_SCRIPT_BYTES {
            return Err(EvalError::ScriptTooLarge);
        }

        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| EvalError::TooManyParkedVms)?;
        let _active_guard = ActiveVmGuard::new(Arc::clone(&self.active_count), permit);

        let script_owned = script.to_owned();
        let rt_handle = tokio::runtime::Handle::current();
        let (tx, rx) = tokio::sync::watch::channel(Timer {
            deadline: Instant::now() + wall_clock_timeout,
            allowance: crate::gate::GATE_WAIT,
            parked: None,
            gates: 0,
            calls: 0,
        });
        let (cancel, mut cancelled) = tokio::sync::oneshot::channel::<()>();
        let ledger = Arc::new(CallLedger::default());
        let vm_ledger = Arc::clone(&ledger);
        let join = tokio::task::spawn_blocking(move || {
            let _active_guard = _active_guard;
            let local = tokio::task::LocalSet::new();
            rt_handle.block_on(local.run_until(TIMER.scope(tx.clone(), async move {
                let lua = build_sandboxed_vm(host, tx.subscribe(), Arc::clone(&vm_ledger))?;
                let res = tokio::select! {
                    biased;
                    _ = &mut cancelled => Err(EvalError::TimedOut),
                    res = evaluate(&lua, &script_owned) => res,
                };
                // Whatever the script did after, the caller must learn the call may have run.
                if let Some(reason) = vm_ledger.unknown() {
                    return Err(EvalError::OutcomeUnknown(reason));
                }
                res
            })))
        });

        tokio::select! {
            result = join => result,
            () = deadline(rx) => {
                let _ = cancel.send(());
                // A call cut off by the deadline may already have acted.
                return Err(match ledger.stop() {
                    Some(reason) => EvalError::OutcomeUnknown(reason),
                    None => EvalError::TimedOut,
                });
            }
        }
        .map_err(|e| EvalError::Runtime(format!("eval worker panicked: {e}")))?
    }
}

struct ActiveVmGuard {
    counter: Arc<AtomicUsize>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl ActiveVmGuard {
    fn new(counter: Arc<AtomicUsize>, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self {
            counter,
            _permit: permit,
        }
    }
}

impl Drop for ActiveVmGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

fn build_sandboxed_vm(
    host: Arc<dyn EvalHost>,
    timer: tokio::sync::watch::Receiver<Timer>,
    ledger: Arc<CallLedger>,
) -> Result<Lua, EvalError> {
    let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
    let lua = Lua::new_with(libs, LuaOptions::default())
        .map_err(|e| EvalError::Runtime(format!("vm init failed: {e}")))?;

    // Hard 4 MB memory cap per VM.
    lua.set_memory_limit(MAX_VM_MEMORY_BYTES)
        .map_err(|e| EvalError::Runtime(format!("memory limit setup failed: {e}")))?;

    // Hard 100k-op interrupt fuel PLUS wall-clock deadline (catches regex/string.find backtracking).
    let ops_counter = Arc::new(AtomicU64::new(0));

    let ops_ref = Arc::clone(&ops_counter);
    lua.set_interrupt(move |_lua| {
        let ticks = ops_ref.fetch_add(1, Ordering::Relaxed) + 1;
        if ticks > MAX_VM_FUEL_OPS {
            return Err(mlua::Error::RuntimeError(
                "eval fuel limit (100k ops) exceeded".to_owned(),
            ));
        }
        if timer.borrow().remaining().is_zero() {
            return Err(mlua::Error::RuntimeError(
                "eval wall-clock timeout exceeded".to_owned(),
            ));
        }
        Ok(VmState::Continue)
    });

    // Explicitly strip any non-allowlisted globals before freezing sandbox.
    let globals = lua.globals();
    for forbidden in [
        "io",
        "os",
        "package",
        "require",
        "dofile",
        "loadfile",
        "debug",
        "collectgarbage",
        "loadstring",
        "load",
    ] {
        let _ = globals.set(forbidden, LuaValue::Nil);
    }

    // Expose `json.encode` / `json.decode`.
    let json_tbl = lua
        .create_table()
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    json_tbl
        .set("null", lua.null())
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    let json_encode = lua
        .create_function(|lua, val: LuaValue| {
            let v = bounded_value(lua, val)?;
            serde_json::to_string(&v).map_err(|e| mlua::Error::RuntimeError(e.to_string()))
        })
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    let json_decode = lua
        .create_function(|lua, raw: String| {
            let v: Value =
                serde_json::from_str(&raw).map_err(|e| mlua::Error::RuntimeError(e.to_string()))?;
            lua.to_value(&v)
        })
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    json_tbl
        .set("encode", json_encode)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    json_tbl
        .set("decode", json_decode)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    globals
        .set("json", json_tbl)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    // Expose `latch.call(tool, args)` and `latch.search(query, route?)`.
    let sub_calls = Arc::new(Limits::default());
    let latch_tbl = lua
        .create_table()
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    let host_call = Arc::clone(&host);
    let sub_calls_ref = Arc::clone(&sub_calls);
    let call_ledger = Arc::clone(&ledger);
    let call_fn = lua
        .create_async_function(
            move |lua, (wire_tool, maybe_args): (String, Option<LuaValue>)| {
                let host = Arc::clone(&host_call);
                let counter = Arc::clone(&sub_calls_ref);
                let ledger = Arc::clone(&call_ledger);
                async move {
                    if is_recursive_meta_tool(&wire_tool) {
                        return Err(mlua::Error::RuntimeError(format!(
                            "recursive meta-tool call '{wire_tool}' is forbidden inside eval"
                        )));
                    }
                    if let Some(reason) = refuse_reason(&ledger) {
                        return Err(mlua::Error::RuntimeError(reason.into()));
                    }
                    counter.charge()?;
                    let _running = WaitGuard::enter(false);
                    let args_json = match maybe_args {
                        Some(v) => bounded_value(&lua, v)?,
                        None => json!({}),
                    };
                    let mark = Arc::new(CallMark {
                        ledger: Arc::clone(&ledger),
                        dispatched: AtomicBool::new(false),
                        item: ITEM.try_with(Arc::clone).ok(),
                    });
                    if !host.reports_dispatch() && !mark.dispatch() {
                        return Err(mlua::Error::RuntimeError(
                            refuse_reason(&ledger)
                                .unwrap_or("the script has stopped; no further calls run")
                                .into(),
                        ));
                    }
                    let mut in_flight = InFlightCall {
                        mark: Arc::clone(&mark),
                        answered: false,
                    };
                    let res = DISPATCH
                        .scope(mark, host.call_tool(wire_tool, args_json))
                        .await;
                    // Record an unknown outcome before the call stops counting as in flight, so
                    // a deadline in between still sees one or the other.
                    let unknown = match &res {
                        Ok(value) if McpCallResult::is_outcome_unknown(value) => Some(
                            value["structuredContent"]["reason"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned(),
                        ),
                        _ => None,
                    };
                    if let Some(reason) = &unknown {
                        ledger.mark_unknown(reason.clone());
                    }
                    in_flight.answered = true;
                    drop(in_flight);
                    if let Some(reason) = unknown {
                        return Err(mlua::Error::RuntimeError(format!(
                            "outcome unknown: {reason}"
                        )));
                    }
                    let res = res.map_err(mlua::Error::RuntimeError)?;
                    counter.encode(&lua, res)
                }
            },
        )
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    let host_search = Arc::clone(&host);
    let search_fn = lua
        .create_async_function(move |lua, (query, route): (String, Option<String>)| {
            let host = Arc::clone(&host_search);
            let counter = Arc::clone(&sub_calls);
            async move {
                counter.charge()?;
                let _running = WaitGuard::enter(false);
                let res = host
                    .search_tools(query, route)
                    .await
                    .map_err(mlua::Error::RuntimeError)?;
                counter.encode(&lua, res)
            }
        })
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    latch_tbl
        .set("call", call_fn)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    latch_tbl
        .set("search", search_fn)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    install_parallel(&lua, &latch_tbl, ledger).map_err(|e| EvalError::Runtime(e.to_string()))?;
    globals
        .set(latch_kernel::brand::APP_NAME, latch_tbl)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    // Activate Luau sandbox mode (freezes globals, metatables, and isolates script env).
    lua.sandbox(true)
        .map_err(|e| EvalError::Runtime(format!("sandbox activation failed: {e}")))?;

    Ok(lua)
}

fn install_parallel(lua: &Lua, api: &mlua::Table, ledger: Arc<CallLedger>) -> mlua::Result<()> {
    // One batch at a time per VM. Futures are polled locally, never detached.
    let busy = std::rc::Rc::new(tokio::sync::Semaphore::new(1));
    let map =
        lua.create_async_function(
            move |lua,
                  (items, callback, options): (
                mlua::Table,
                mlua::Function,
                Option<mlua::Table>,
            )| {
                let busy = busy.clone();
                let ledger = Arc::clone(&ledger);
                async move {
                    let _permit = busy.try_acquire().map_err(|_| {
                        mlua::Error::RuntimeError("nested parallel batches are disabled".into())
                    })?;
                    let concurrency = options
                        .map(|opts| opts.get::<Option<usize>>("concurrency"))
                        .transpose()?
                        .flatten()
                        .unwrap_or(4);
                    if !(1..=MAX_PARALLEL).contains(&concurrency) || items.raw_len() > MAX_SUB_CALLS
                    {
                        return Err(mlua::Error::RuntimeError(
                            "expected at most 32 items and concurrency 1..8".into(),
                        ));
                    }
                    let jobs: Vec<_> = (1..=items.raw_len())
                        .map(|i| items.raw_get::<LuaValue>(i))
                        .collect::<mlua::Result<_>>()?;
                    // Items finish in any order. An unknown outcome stops the batch at once: the
                    // rest are dropped before they dispatch. Any other error stops every item from
                    // sending another call, withdraws the items that have dispatched nothing (one
                    // waiting on a gate, say) and waits for the rest, so a call that went out is
                    // never dropped and run again.
                    let mut results = vec![LuaValue::Nil; jobs.len()];
                    let mut queued = jobs.into_iter().enumerate();
                    let mut running = FuturesUnordered::new();
                    let mut started: Vec<(Arc<ItemState>, AbortHandle)> = Vec::new();
                    let mut failed = None;
                    let mut completed = 0usize;
                    let mut withdrawn = 0usize;
                    let mut cut = 0usize;
                    loop {
                        while failed.is_none() && running.len() < concurrency {
                            let Some((i, item)) = queued.next() else {
                                break;
                            };
                            let callback = callback.clone();
                            let state = Arc::new(ItemState::default());
                            let (item_future, abort) = abortable(ITEM.scope(
                                Arc::clone(&state),
                                async move { callback.call_async::<LuaValue>(item).await },
                            ));
                            started.push((state, abort));
                            running.push(async move { (i, item_future.await) });
                        }
                        let Some((i, done)) = running.next().await else {
                            break;
                        };
                        match done {
                            Ok(Ok(value)) => {
                                results[i] = value;
                                completed += 1;
                            }
                            Ok(Err(e)) => {
                                if failed.is_none() {
                                    // Nothing polls the items between here and the next poll:
                                    // one that has not dispatched is dropped, and the others may
                                    // finish a call already sent but send no other.
                                    for (state, abort) in &started {
                                        state.stopped.store(true, Ordering::SeqCst);
                                        if !state.dispatched.load(Ordering::SeqCst) {
                                            abort.abort();
                                        }
                                    }
                                } else {
                                    cut += 1;
                                }
                                failed.get_or_insert((i + 1, e));
                            }
                            Err(Aborted) => withdrawn += 1,
                        }
                        if let Some(reason) = ledger.unknown() {
                            return Err(mlua::Error::RuntimeError(format!(
                                "outcome unknown: {reason}"
                            )));
                        }
                    }
                    if let Some((item, e)) = failed {
                        // The items that ran are not returned, so say they ran.
                        return Err(mlua::Error::RuntimeError(format!(
                            "parallel item {item} failed after {completed} other item(s) completed, {cut} stopped after a call, {withdrawn} withdrawn before dispatch: {e}"
                        )));
                    }
                    lua.create_sequence_from(
                        results
                            .into_iter()
                            .map(|v| if v.is_nil() { lua.null() } else { v }),
                    )
                }
            },
        )?;
    let parallel: mlua::Function = lua
        .load(
            r#"
        local map, call = ...
        return function(requests, options)
            return map(requests, function(r) return call(r.tool, r.arguments) end, options)
        end
    "#,
        )
        .call((map.clone(), api.get::<mlua::Function>("call")?))?;
    api.set("map", map)?;
    api.set("parallel", parallel)
}

fn is_recursive_meta_tool(wire_tool: &str) -> bool {
    let lower = wire_tool.trim().to_ascii_lowercase();
    if BLOCKED_META_TOOLS.contains(&lower.as_str()) {
        return true;
    }
    if let Some((_route, tool)) = lower.split_once("__") {
        return BLOCKED_META_TOOLS.contains(&tool);
    }
    false
}

#[cfg(test)]
mod tests;
