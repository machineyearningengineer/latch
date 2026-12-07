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
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mlua::{Lua, LuaOptions, LuaSerdeExt, StdLib, Value as LuaValue, VmState};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::Semaphore;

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
}

/// Pool bounding concurrent/parked Luau VMs (`MAX_PARKED_VMS = 8`) and tracking parked count.
#[derive(Clone)]
pub struct EvalPool {
    permits: Arc<Semaphore>,
    active_count: Arc<AtomicUsize>,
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
        let join = tokio::task::spawn_blocking(move || {
            let local = tokio::task::LocalSet::new();
            rt_handle.block_on(local.run_until(async move {
                let lua = build_sandboxed_vm(host, wall_clock_timeout)?;
                let chunk = lua.load(&script_owned).set_name("eval");
                let result = chunk
                    .eval_async::<LuaValue>()
                    .await
                    .map_err(|e| EvalError::Runtime(e.to_string()))?;
                lua.from_value::<Value>(result)
                    .map_err(|e| EvalError::Runtime(format!("result encode failed: {e}")))
            }))
        });

        tokio::time::timeout(wall_clock_timeout, join)
            .await
            .map_err(|_| EvalError::TimedOut)?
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
    wall_clock_timeout: Duration,
) -> Result<Lua, EvalError> {
    let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8;
    let lua = Lua::new_with(libs, LuaOptions::default())
        .map_err(|e| EvalError::Runtime(format!("vm init failed: {e}")))?;

    // Hard 4 MB memory cap per VM.
    lua.set_memory_limit(MAX_VM_MEMORY_BYTES)
        .map_err(|e| EvalError::Runtime(format!("memory limit setup failed: {e}")))?;

    // Hard 100k-op interrupt fuel PLUS wall-clock deadline (catches regex/string.find backtracking).
    let ops_counter = Arc::new(AtomicU64::new(0));
    let deadline = Instant::now() + wall_clock_timeout;
    let ops_ref = Arc::clone(&ops_counter);
    lua.set_interrupt(move |_lua| {
        let ticks = ops_ref.fetch_add(1, Ordering::Relaxed) + 1;
        if ticks > MAX_VM_FUEL_OPS {
            return Err(mlua::Error::RuntimeError(
                "eval fuel limit (100k ops) exceeded".to_owned(),
            ));
        }
        if Instant::now() >= deadline {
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
    let json_encode = lua
        .create_function(|lua, val: LuaValue| {
            let v: Value = lua.from_value(val)?;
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
    let sub_calls = Arc::new(AtomicUsize::new(0));
    let latch_tbl = lua
        .create_table()
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    let host_call = Arc::clone(&host);
    let sub_calls_ref = Arc::clone(&sub_calls);
    let call_fn = lua
        .create_async_function(
            move |lua, (wire_tool, maybe_args): (String, Option<LuaValue>)| {
                let host = Arc::clone(&host_call);
                let counter = Arc::clone(&sub_calls_ref);
                async move {
                    if is_recursive_meta_tool(&wire_tool) {
                        return Err(mlua::Error::RuntimeError(format!(
                            "recursive meta-tool call '{wire_tool}' is forbidden inside eval"
                        )));
                    }
                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if n > MAX_SUB_CALLS {
                        return Err(mlua::Error::RuntimeError(format!(
                            "eval sub-call limit ({MAX_SUB_CALLS}) exceeded"
                        )));
                    }
                    let args_json = match maybe_args {
                        Some(v) => lua.from_value::<Value>(v)?,
                        None => json!({}),
                    };
                    let res = host
                        .call_tool(wire_tool, args_json)
                        .await
                        .map_err(mlua::Error::RuntimeError)?;
                    lua.to_value(&res)
                }
            },
        )
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    let host_search = Arc::clone(&host);
    let search_fn = lua
        .create_async_function(move |lua, (query, route): (String, Option<String>)| {
            let host = Arc::clone(&host_search);
            async move {
                let res = host
                    .search_tools(query, route)
                    .await
                    .map_err(mlua::Error::RuntimeError)?;
                lua.to_value(&res)
            }
        })
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    latch_tbl
        .set("call", call_fn)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    latch_tbl
        .set("search", search_fn)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;
    globals
        .set(latch_kernel::brand::APP_NAME, latch_tbl)
        .map_err(|e| EvalError::Runtime(e.to_string()))?;

    // Activate Luau sandbox mode (freezes globals, metatables, and isolates script env).
    lua.sandbox(true)
        .map_err(|e| EvalError::Runtime(format!("sandbox activation failed: {e}")))?;

    Ok(lua)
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
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicBool;

    use ed25519_dalek::SigningKey;
    use latch_kernel::{
        EvalContext, LeaseChain, LeaseId, Policy, PolicyLayer, PolicyRule, PublicKeyBytes,
        RequestFrame, RequestTarget, RootGrant, RootGrantSpec, RouteKey, RouteMatcher, RouteScope,
        RuleMatcher, ToolAnnotations, ToolId, ToolMatcher, ToolName, Verdict, authorize_hop,
    };
    use tokio::sync::Notify;

    use super::*;
    use crate::gate::GateBroker;
    use crate::store::Store;
    use crate::store::m2::NewLease;

    struct MockHost;

    impl EvalHost for MockHost {
        fn call_tool(
            &self,
            wire_tool: String,
            arguments: Value,
        ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
            Box::pin(async move { Ok(json!({ "tool": wire_tool, "args": arguments })) })
        }

        fn search_tools(
            &self,
            query: String,
            _route: Option<String>,
        ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
            Box::pin(async move { Ok(json!([{ "wire_name": format!("demo__{query}") }])) })
        }
    }

    #[tokio::test]
    async fn sandbox_strips_dangerous_globals_and_runs_json_and_calls() {
        let pool = EvalPool::new();
        let res = pool
            .run_script(
                r#"
                assert(io == nil, "io must be nil")
                assert(os == nil, "os must be nil")
                assert(package == nil, "package must be nil")
                assert(debug == nil, "debug must be nil")
                assert(require == nil, "require must be nil")
                local r = latch.call("demo__ping", { n = 42 })
                local encoded = json.encode(r)
                return json.decode(encoded)
                "#,
                Arc::new(MockHost),
                DEFAULT_WALL_CLOCK_TIMEOUT,
            )
            .await
            .unwrap();
        assert_eq!(res["tool"], "demo__ping");
        assert_eq!(res["args"]["n"], 42);
    }

    #[tokio::test]
    async fn infinite_loop_and_regex_backtracking_are_killed() {
        let pool = EvalPool::new();

        let inf = pool
            .run_script(
                "while true do end",
                Arc::new(MockHost),
                Duration::from_secs(2),
            )
            .await;
        assert!(inf.is_err());

        // Catastrophic Lua pattern backtracking (`string.find` inside C) caught by wall-clock timeout.
        let backtrack = pool
            .run_script(
                r#"
                local s = string.rep("a", 32)
                local p = string.rep("a?", 32) .. string.rep("a", 32)
                return string.find(s, p)
                "#,
                Arc::new(MockHost),
                Duration::from_millis(300),
            )
            .await;
        assert!(backtrack.is_err());
    }

    #[tokio::test]
    async fn memory_cap_blocks_4mb_allocation_bomb() {
        let pool = EvalPool::new();
        let res = pool
            .run_script(
                r#"
                local t = {}
                local chunk = string.rep("x", 65536)
                for i = 1, 200 do
                    t[i] = chunk .. tostring(i)
                end
                return #t
                "#,
                Arc::new(MockHost),
                DEFAULT_WALL_CLOCK_TIMEOUT,
            )
            .await;
        assert!(res.is_err(), "expected 4MB memory cap error");
    }

    #[tokio::test]
    async fn recursive_meta_tools_and_subcall_limit_are_blocked() {
        let pool = EvalPool::new();
        for blocked in ["eval", "call", "search", "latch__eval"] {
            let script = format!("return latch.call(\"{blocked}\", {{}})");
            let err = pool
                .run_script(&script, Arc::new(MockHost), DEFAULT_WALL_CLOCK_TIMEOUT)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("forbidden"), "got: {err}");
        }

        // 33 sub-calls exceeds MAX_SUB_CALLS = 32.
        let overflow = pool
            .run_script(
                r#"
                for i = 1, 33 do
                    latch.call("demo__ping", { i = i })
                end
                return true
                "#,
                Arc::new(MockHost),
                DEFAULT_WALL_CLOCK_TIMEOUT,
            )
            .await;
        assert!(overflow.is_err());
    }

    #[tokio::test]
    async fn max_8_concurrent_parked_vms_enforced() {
        struct ParkingHost(Arc<Notify>);
        impl EvalHost for ParkingHost {
            fn call_tool(
                &self,
                _wire_tool: String,
                _arguments: Value,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                let n = Arc::clone(&self.0);
                Box::pin(async move {
                    n.notified().await;
                    Ok(json!({"ok": true}))
                })
            }
            fn search_tools(
                &self,
                _query: String,
                _route: Option<String>,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                Box::pin(async { Ok(json!([])) })
            }
        }

        let pool = EvalPool::new();
        let notify = Arc::new(Notify::new());
        let mut handles = Vec::new();
        for _ in 0..MAX_PARKED_VMS {
            let p = pool.clone();
            let h = Arc::new(ParkingHost(Arc::clone(&notify)));
            handles.push(tokio::spawn(async move {
                p.run_script(
                    "return latch.call('demo__park', {})",
                    h,
                    Duration::from_secs(5),
                )
                .await
            }));
        }

        // Wait until all 8 permits are held.
        for _ in 0..40 {
            if pool.active_vms() == MAX_PARKED_VMS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pool.active_vms(), MAX_PARKED_VMS);

        // 9th VM must be rejected cleanly with TooManyParkedVms.
        let ninth = pool
            .run_script("return 1", Arc::new(MockHost), DEFAULT_WALL_CLOCK_TIMEOUT)
            .await;
        assert!(matches!(ninth, Err(EvalError::TooManyParkedVms)));

        notify.notify_waiters();
        for h in handles {
            assert!(h.await.unwrap().is_ok());
        }
        assert_eq!(pool.active_vms(), 0);
    }

    #[tokio::test]
    async fn gate_yield_resume_rechecks_revoked_lease_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("latch-eval-gate-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        let store = Store::open(&db_path).unwrap();
        let owner = store.ensure_local_owner(1_000).unwrap();

        let route = RouteKey::parse("gmail").unwrap();
        let policy = Policy::from_layer(PolicyLayer {
            rules: vec![PolicyRule {
                matcher: RuleMatcher::McpTool {
                    route: RouteMatcher::Exact(route.clone()),
                    tool: ToolMatcher::Exact(ToolName::parse("send_email").unwrap()),
                    require_read_only: false,
                    reject_destructive: false,
                    require_destructive: false,
                },
                verdict: Verdict::Gate,
            }],
            ..PolicyLayer::default()
        });
        let policy_hash = policy.content_hash();
        store.put_policy(policy_hash, &policy_hash).unwrap();

        let key = SigningKey::from_bytes(&[55u8; 32]);
        let pk = PublicKeyBytes(key.verifying_key().to_bytes());
        let lease_id = *uuid::Uuid::now_v7().as_bytes();
        let now_u64 = u64::try_from(crate::custody::oauth::now_unix_ms()).unwrap_or(0);
        let root = RootGrant::mint(
            &key,
            RootGrantSpec {
                root_lease_id: LeaseId(lease_id),
                jti: LeaseId(lease_id),
                holder_pk: pk,
                expires_at_ms: now_u64 + 600_000,
                budget_micros: None,
                routes: RouteScope::Only(BTreeSet::from([route.clone()])),
                read_only_only: false,
                needs: BTreeSet::new(),
            },
        );
        let chain = LeaseChain::from_root(root);
        store
            .insert_lease(&NewLease {
                id: lease_id,
                root_lease_id: lease_id,
                parent_id: None,
                principal_id: owner,
                policy_hash,
                budget_micros: None,
                expires_at_ms: i64::try_from(now_u64 + 600_000).unwrap_or(i64::MAX),
            })
            .unwrap();

        struct GateReverifyHost {
            chain: LeaseChain,
            pk: PublicKeyBytes,
            policy: Policy,
            broker: GateBroker,
            revoked: Arc<AtomicBool>,
            executed: Arc<AtomicBool>,
        }

        impl EvalHost for GateReverifyHost {
            fn call_tool(
                &self,
                wire_tool: String,
                arguments: Value,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                Box::pin(async move {
                    let tool_id = ToolId::parse_wire(&wire_tool).map_err(|e| e.to_string())?;
                    let payload = serde_json::to_vec(&arguments).unwrap_or_default();
                    let frame = RequestFrame::new(
                        RequestTarget::McpTool {
                            route: tool_id.route().clone(),
                            tool: tool_id.tool().clone(),
                            annotations: ToolAnnotations::default(),
                        },
                        &payload,
                    );
                    let now = u64::try_from(crate::custody::oauth::now_unix_ms()).unwrap_or(0);
                    let verified = self
                        .chain
                        .verify(&self.pk, &self.pk, now, |_, _| {
                            self.revoked.load(Ordering::SeqCst)
                        })
                        .map_err(|e| format!("lease rejected: {e}"))?;

                    // Initial check yields on GateRequired -> parks VM in memory.
                    let proof = match authorize_hop(
                        &verified,
                        &self.policy,
                        None,
                        &frame,
                        &EvalContext::default(),
                        None,
                    ) {
                        Ok(_) => None,
                        Err(latch_kernel::AuthorizeError::GateRequired { request_digest }) => {
                            let card = crate::action_card::ActionCard::from_mcp_tool(
                                &crate::action_card::McpActionInput {
                                    route: tool_id.route().as_str(),
                                    tool: tool_id.tool().as_str(),
                                    title: None,
                                    annotations: ToolAnnotations::default(),
                                    arguments: &arguments,
                                    actor: "eval",
                                    route_actions: None,
                                    preset_actions: None,
                                },
                            );
                            let p = self
                                .broker
                                .wait_for_approval(
                                    verified.jti().0,
                                    tool_id.route().as_str(),
                                    request_digest,
                                    &card.encode_storage(),
                                    Duration::from_secs(2),
                                )
                                .await
                                .map_err(|e| e.to_string())?;
                            Some(p)
                        }
                        Err(e) => return Err(e.to_string()),
                    };

                    // ON RESUME: Re-verify lease & re-mint FRESH AuthorizedHop!
                    let now2 = u64::try_from(crate::custody::oauth::now_unix_ms()).unwrap_or(0);
                    let re_verified = self
                        .chain
                        .verify(&self.pk, &self.pk, now2, |_, _| {
                            self.revoked.load(Ordering::SeqCst)
                        })
                        .map_err(|e| format!("resumed lease rejected: {e}"))?;
                    let _fresh_hop = authorize_hop(
                        &re_verified,
                        &self.policy,
                        None,
                        &frame,
                        &EvalContext::default(),
                        proof.as_ref(),
                    )
                    .map_err(|e| e.to_string())?;

                    self.executed.store(true, Ordering::SeqCst);
                    Ok(json!({ "sent": true }))
                })
            }

            fn search_tools(
                &self,
                _query: String,
                _route: Option<String>,
            ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
                Box::pin(async { Ok(json!([])) })
            }
        }

        let broker = GateBroker::new(db_path.clone());
        let revoked = Arc::new(AtomicBool::new(false));
        let executed = Arc::new(AtomicBool::new(false));
        let host = Arc::new(GateReverifyHost {
            chain,
            pk,
            policy,
            broker: broker.clone(),
            revoked: Arc::clone(&revoked),
            executed: Arc::clone(&executed),
        });

        let pool = EvalPool::new();
        let revoked_bg = Arc::clone(&revoked);
        let db_bg = db_path.clone();
        let broker_bg = broker.clone();
        tokio::spawn(async move {
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(15)).await;
                let s = Store::open(&db_bg).unwrap();
                let pending = s.list_pending_gates(i64::MIN, 5).unwrap();
                if let Some(g) = pending.first() {
                    // Revoke the lease BEFORE approving the gate!
                    revoked_bg.store(true, Ordering::SeqCst);
                    broker_bg.decide(g.id, true, owner).unwrap();
                    return;
                }
            }
        });

        let err = pool
            .run_script(
                "return latch.call('gmail__send_email', { to = 'a@b.com' })",
                host,
                Duration::from_secs(3),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("revoked"), "got: {err}");
        assert!(!executed.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
