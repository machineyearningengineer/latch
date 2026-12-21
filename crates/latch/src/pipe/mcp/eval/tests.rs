use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;

use ed25519_dalek::SigningKey;
use latch_kernel::{
    EvalContext, LeaseChain, LeaseId, Policy, PolicyLayer, PolicyRule, PublicKeyBytes,
    RequestFrame, RequestTarget, RootGrant, RootGrantSpec, RouteKey, RouteMatcher, RouteScope,
    RuleMatcher, ToolAnnotations, ToolId, ToolMatcher, ToolName, Verdict, authorize_hop,
};
use tokio::sync::Barrier;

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
    struct ParkingHost {
        ready: Barrier,
        release: Barrier,
    }
    impl EvalHost for ParkingHost {
        fn call_tool(
            &self,
            _wire_tool: String,
            _arguments: Value,
        ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
            Box::pin(async move {
                self.ready.wait().await;
                self.release.wait().await;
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
    let host = Arc::new(ParkingHost {
        ready: Barrier::new(MAX_PARKED_VMS + 1),
        release: Barrier::new(MAX_PARKED_VMS + 1),
    });
    let mut handles = Vec::new();
    for _ in 0..MAX_PARKED_VMS {
        let p = pool.clone();
        let h = host.clone();
        handles.push(tokio::spawn(async move {
            p.run_script(
                "return latch.call('demo__park', {})",
                h,
                Duration::from_secs(5),
            )
            .await
        }));
    }

    // A permit is held before spawn_blocking starts the VM. Synchronize
    // inside the host callback so late workers cannot miss the release.
    tokio::time::timeout(Duration::from_secs(5), host.ready.wait())
        .await
        .unwrap();
    assert_eq!(pool.active_vms(), MAX_PARKED_VMS);

    // 9th VM must be rejected cleanly with TooManyParkedVms.
    let ninth = pool
        .run_script("return 1", Arc::new(MockHost), DEFAULT_WALL_CLOCK_TIMEOUT)
        .await;
    assert!(matches!(ninth, Err(EvalError::TooManyParkedVms)));

    tokio::time::timeout(Duration::from_secs(5), host.release.wait())
        .await
        .unwrap();
    for h in handles {
        h.await.unwrap().unwrap();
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
                // Park longer than the entire active execution allowance.
                tokio::time::sleep(Duration::from_millis(260)).await;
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
            Duration::from_millis(180),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("revoked"), "got: {err}");
    assert!(!executed.load(Ordering::SeqCst));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn parallel_batches_overlap_preserve_order_and_share_limits() {
    struct Concurrent(AtomicUsize, AtomicUsize);
    impl EvalHost for Concurrent {
        fn call_tool(
            &self,
            tool: String,
            _: Value,
        ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
            Box::pin(async move {
                let active = self.0.fetch_add(1, Ordering::SeqCst) + 1;
                self.1.fetch_max(active, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(if tool == "a__first" {
                    35
                } else {
                    5
                }))
                .await;
                self.0.fetch_sub(1, Ordering::SeqCst);
                Ok(json!(tool))
            })
        }
        fn search_tools(
            &self,
            _: String,
            _: Option<String>,
        ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
            Box::pin(async { Ok(json!([])) })
        }
    }
    let host = Arc::new(Concurrent(AtomicUsize::new(0), AtomicUsize::new(0)));
    let pool = EvalPool::new();
    let script = r#"
        local names=latch.parallel({{tool="a__first"},{tool="b__second"},{tool="c__third"}},{concurrency=2})
        local out=latch.map(names,function(name) if name ~= "b__second" then return name end end)
        assert(#out == 3 and out[2] == json.null)
        return out
    "#;
    let result = pool
        .run_script(script, host.clone(), DEFAULT_WALL_CLOCK_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result, json!(["a__first", null, "c__third"]));
    assert_eq!(host.1.load(Ordering::SeqCst), 2);
    for script in [
        "return latch.map({1},function(i) return i end,{concurrency=9})",
        "return latch.map({1},function(i) return latch.parallel({}) end)",
        "for i=1,32 do latch.search('x') end return latch.parallel({{tool='a__one'}})",
        "return latch.parallel({{tool='latch__eval'}})",
    ] {
        assert!(
            pool.run_script(script, host.clone(), DEFAULT_WALL_CLOCK_TIMEOUT)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn repeated_values_are_bounded_before_host_conversion() {
    for expr in ["a", "json.encode(a)", "latch.call('demo__ping',a)"] {
        let script = format!("local a=table.create(1000,string.rep('x',3000)) return {expr}");
        let err = EvalPool::new()
            .run_script(&script, Arc::new(MockHost), DEFAULT_WALL_CLOCK_TIMEOUT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("1 MiB"), "{err}");
    }
}

/// The first call's reply is lost; every call is counted.
struct LosesFirstReply(AtomicUsize);

impl EvalHost for LosesFirstReply {
    fn call_tool(
        &self,
        _wire_tool: String,
        _arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                serde_json::to_value(McpCallResult::outcome_unknown("connection reset"))
                    .map_err(|e| e.to_string())
            } else {
                Ok(json!({ "content": [] }))
            }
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

/// A script cannot swallow an unknown outcome: no later call runs and the caller is told.
#[tokio::test]
async fn unknown_outcome_stops_the_script_and_reaches_the_caller() {
    for script in [
        r#"pcall(latch.parallel, {{ tool = "demo__a" }, { tool = "demo__b" }}, { concurrency = 1 })
           return "finished""#,
        r#"pcall(latch.call, "demo__a", {})
           pcall(latch.call, "demo__b", {})
           return "finished""#,
    ] {
        let host = Arc::new(LosesFirstReply(AtomicUsize::new(0)));
        let res = EvalPool::new()
            .run_script(script, host.clone(), DEFAULT_WALL_CLOCK_TIMEOUT)
            .await;
        assert!(
            matches!(&res, Err(EvalError::OutcomeUnknown(r)) if r == "connection reset"),
            "{res:?}"
        );
        assert_eq!(
            host.0.load(Ordering::SeqCst),
            1,
            "no call runs after an unknown"
        );
    }
}

/// `demo__a` stays in flight (a gate, a slow upstream) until `release` says otherwise; `demo__b`
/// loses its reply or fails. `done` counts calls that returned.
struct Siblings {
    b_unknown: bool,
    a_returns: bool,
    done: AtomicUsize,
}

impl EvalHost for Siblings {
    fn call_tool(
        &self,
        wire_tool: String,
        _arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            if wire_tool == "demo__a" {
                if !self.a_returns {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                self.done.fetch_add(1, Ordering::SeqCst);
                return Ok(json!({ "content": [] }));
            }
            if self.b_unknown {
                return serde_json::to_value(McpCallResult::outcome_unknown("connection reset"))
                    .map_err(|e| e.to_string());
            }
            Err("denied".to_owned())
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

const BATCH: &str = r#"local ok, err = pcall(latch.parallel, {{ tool = "demo__a" }, { tool = "demo__b" }}, { concurrency = 2 })
   return tostring(err)"#;

/// A sibling still waiting (here, for ever) never dispatches once another call's outcome is unknown.
#[tokio::test]
async fn unknown_outcome_stops_a_waiting_sibling() {
    let host = Arc::new(Siblings {
        b_unknown: true,
        a_returns: false,
        done: AtomicUsize::new(0),
    });
    let res = EvalPool::new()
        .run_script(BATCH, host.clone(), DEFAULT_WALL_CLOCK_TIMEOUT)
        .await;
    assert!(
        matches!(&res, Err(EvalError::OutcomeUnknown(r)) if r == "connection reset"),
        "{res:?}"
    );
    assert_eq!(host.done.load(Ordering::SeqCst), 0);
}

/// An ordinary failure lets running siblings finish, and says they ran.
#[tokio::test]
async fn a_failed_item_waits_for_running_siblings() {
    let host = Arc::new(Siblings {
        b_unknown: false,
        a_returns: true,
        done: AtomicUsize::new(0),
    });
    let res = EvalPool::new()
        .run_script(BATCH, host.clone(), DEFAULT_WALL_CLOCK_TIMEOUT)
        .await
        .unwrap();
    let message = res.as_str().unwrap();
    assert!(
        message.contains("parallel item 2 failed after 1 other item(s) completed"),
        "{message}"
    );
    assert_eq!(host.done.load(Ordering::SeqCst), 1);
}

/// A timeout that cuts off a call in flight reports an unknown outcome, not a plain timeout.
#[tokio::test]
async fn a_timeout_during_a_call_is_unknown() {
    let host = Arc::new(Siblings {
        b_unknown: false,
        a_returns: false,
        done: AtomicUsize::new(0),
    });
    let res = EvalPool::new()
        .run_script(
            r#"return latch.call("demo__a", {})"#,
            host,
            Duration::from_millis(200),
        )
        .await;
    assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
    let idle = EvalPool::new()
        .run_script(
            "while true do end",
            Arc::new(LosesFirstReply(AtomicUsize::new(0))),
            Duration::from_millis(200),
        )
        .await;
    assert!(
        !matches!(&idle, Err(EvalError::OutcomeUnknown(_))),
        "{idle:?}"
    );
}

/// `demo__a` waits on its gate, then dispatches (when `approved`) and never replies; `demo__b`
/// fails. Like the router, it says when a call dispatches.
struct Gated {
    approved: bool,
    dispatched: AtomicUsize,
}

impl EvalHost for Gated {
    fn call_tool(
        &self,
        wire_tool: String,
        _arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            if wire_tool == "demo__a" {
                if self.approved {
                    assert!(super::note_dispatch());
                    self.dispatched.fetch_add(1, Ordering::SeqCst);
                }
                std::future::pending::<()>().await;
            }
            if wire_tool == "demo__read" {
                assert!(super::note_dispatch());
                tokio::time::sleep(Duration::from_millis(60)).await;
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__write" {
                if !super::note_dispatch() {
                    return Err("not sent".to_owned());
                }
                self.dispatched.fetch_add(1, Ordering::SeqCst);
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__slow" {
                // Holds the worker past the deadline, as a gate decided at the last moment would.
                std::thread::sleep(Duration::from_millis(300));
                if super::note_dispatch() {
                    self.dispatched.fetch_add(1, Ordering::SeqCst);
                }
                return Ok(json!({"content": []}));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            Err("denied".to_owned())
        })
    }

    fn search_tools(
        &self,
        _query: String,
        _route: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async { Ok(json!([])) })
    }

    fn reports_dispatch(&self) -> bool {
        true
    }
}

/// A sibling still waiting on its gate is withdrawn when another item fails: it never runs, and
/// the failure is an ordinary one.
#[tokio::test]
async fn a_failed_item_withdraws_a_sibling_waiting_on_its_gate() {
    let host = Arc::new(Gated {
        approved: false,
        dispatched: AtomicUsize::new(0),
    });
    let res = EvalPool::new()
        .run_script(BATCH, host.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    let message = res.as_str().unwrap();
    assert!(
        message.contains(
            "parallel item 2 failed after 0 other item(s) completed, 0 stopped after a call, 1 withdrawn before dispatch"
        ),
        "{message}"
    );
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0);
}

/// A timeout is unknown only if a call had dispatched: one still waiting on its gate never ran.
#[tokio::test]
async fn a_timeout_is_unknown_only_after_a_dispatch() {
    for approved in [false, true] {
        let res = EvalPool::new()
            .run_script(
                r#"return latch.call("demo__a", {})"#,
                Arc::new(Gated {
                    approved,
                    dispatched: AtomicUsize::new(0),
                }),
                Duration::from_millis(200),
            )
            .await;
        if approved {
            assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
        } else {
            assert!(matches!(&res, Err(EvalError::TimedOut)), "{res:?}");
        }
    }
}

/// A sibling that has dispatched is never withdrawn when another item fails: the batch waits for
/// it, so a cut-off reply is reported as unknown.
#[tokio::test]
async fn a_failed_item_never_withdraws_a_dispatched_sibling() {
    let host = Arc::new(Gated {
        approved: true,
        dispatched: AtomicUsize::new(0),
    });
    let res = EvalPool::new()
        .run_script(BATCH, host.clone(), Duration::from_millis(300))
        .await;
    assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 1);
}

/// An item whose sibling failed finishes the call it sent but sends no other: its write after a
/// slow read never leaves.
#[tokio::test]
async fn a_failed_batch_stops_an_item_from_sending_another_call() {
    let host = Arc::new(Gated {
        approved: false,
        dispatched: AtomicUsize::new(0),
    });
    let script = r#"
        local ok, err = pcall(latch.map, {1, 2}, function(i)
            if i == 1 then
                latch.call("demo__read", {})
                return latch.call("demo__write", {})
            end
            return latch.call("demo__b", {})
        end)
        return tostring(err)
    "#;
    let res = EvalPool::new()
        .run_script(script, host.clone(), Duration::from_secs(5))
        .await
        .unwrap();
    let message = res.as_str().unwrap();
    assert!(
        message.contains("1 stopped after a call, 0 withdrawn before dispatch"),
        "{message}"
    );
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0, "{message}");
}

/// A call that reaches its dispatch point after the deadline never leaves, so a timeout that
/// counted no call in flight stays an ordinary timeout.
#[tokio::test]
async fn no_call_leaves_after_the_deadline() {
    let host = Arc::new(Gated {
        approved: false,
        dispatched: AtomicUsize::new(0),
    });
    let res = EvalPool::new()
        .run_script(
            r#"return latch.call("demo__slow", {})"#,
            host.clone(),
            Duration::from_millis(100),
        )
        .await;
    assert!(matches!(&res, Err(EvalError::TimedOut)), "{res:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0);
}
