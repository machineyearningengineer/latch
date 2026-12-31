//! How a script's calls are withdrawn or stopped around their dispatch.

use super::tests::BATCH;
use super::*;

/// `demo__a` waits on its gate, then dispatches (when `approved`) and never replies; `demo__b`
/// fails. Like the router, it says when a call dispatches.
struct Gated {
    approved: bool,
    dispatched: AtomicUsize,
    /// Fired once `demo__b` fails.
    failed: tokio::sync::Notify,
    /// Fired once `demo__a` waits.
    waiting: tokio::sync::Notify,
}

fn gated(approved: bool) -> Arc<Gated> {
    Arc::new(Gated {
        approved,
        dispatched: AtomicUsize::new(0),
        failed: tokio::sync::Notify::new(),
        waiting: tokio::sync::Notify::new(),
    })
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
                    assert!(super::note_dispatch().is_ok());
                    self.dispatched.fetch_add(1, Ordering::SeqCst);
                }
                self.waiting.notify_one();
                std::future::pending::<()>().await;
            }
            if wire_tool == "demo__last" {
                // Sent, and the deadline passes before the script's thread is back from it.
                assert!(super::note_dispatch().is_ok());
                self.dispatched.fetch_add(1, Ordering::SeqCst);
                self.waiting.notify_one();
                tokio::time::advance(Duration::from_millis(200)).await;
                std::future::pending::<()>().await;
            }
            if wire_tool == "demo__read" {
                // Answered only once the sibling has failed.
                assert!(super::note_dispatch().is_ok());
                self.failed.notified().await;
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__quick" {
                assert!(super::note_dispatch().is_ok());
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__unknown" {
                // Sent, then lost: the script may catch the error, but nothing more leaves.
                assert!(super::note_dispatch().is_ok());
                tokio::time::sleep(Duration::from_millis(20)).await;
                self.failed.notify_one();
                let lost = crate::pipe::mcp::protocol::McpCallResult::outcome_unknown("lost");
                return Ok(serde_json::to_value(lost).unwrap());
            }
            if wire_tool == "demo__retry" {
                // Written once, the write fails, and the call is written again to a fresh
                // process only after the sibling has failed.
                assert!(super::note_dispatch().is_ok());
                self.failed.notified().await;
                if super::note_dispatch().is_ok() {
                    self.dispatched.fetch_add(1, Ordering::SeqCst);
                }
                return Err("stdin write failed".to_owned());
            }
            if wire_tool == "demo__queued" {
                // Marked, then queued in a real writer behind another call's line, which fills
                // the pipe until the sibling has failed.
                use tokio::io::{AsyncBufReadExt as _, BufReader};
                let (pipe, server) = tokio::io::duplex(8);
                let stdin = crate::pipe::mcp::stdio::io::Stdin::spawn(pipe);
                let first = stdin.write(b"another call's line\n".to_vec(), None, None);
                assert!(super::note_dispatch().is_ok());
                let recheck = crate::pipe::mcp::dispatch_recheck();
                let write = stdin.write(b"queued\n".to_vec(), recheck, None);
                let read = async {
                    self.failed.notified().await;
                    let mut lines = BufReader::new(server).lines();
                    assert_eq!(
                        lines.next_line().await.unwrap().unwrap(),
                        "another call's line"
                    );
                    let next = tokio::time::timeout(Duration::from_millis(200), lines.next_line());
                    if next.await.is_ok() {
                        self.dispatched.fetch_add(1, Ordering::SeqCst);
                    }
                };
                // Polled in this order, so the other line is queued first.
                let (first, written, ()) = tokio::join!(first, write, read);
                assert!(first.is_ok());
                return written.map(|()| json!({})).map_err(|e| e.to_string());
            }
            if wire_tool == "demo__late" {
                // Decided on its gate only once a sibling's outcome is unknown.
                self.failed.notified().await;
                if super::note_dispatch().is_err() {
                    return Err("not sent".to_owned());
                }
                self.dispatched.fetch_add(1, Ordering::SeqCst);
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__park" {
                // Waits on its gate for ever, never dispatching.
                std::future::pending::<()>().await;
            }
            if wire_tool == "demo__write" {
                if super::note_dispatch().is_err() {
                    return Err("not sent".to_owned());
                }
                self.dispatched.fetch_add(1, Ordering::SeqCst);
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__slow" {
                // Holds the worker past the deadline, as a gate decided at the last moment would.
                std::thread::sleep(Duration::from_millis(300));
                if super::note_dispatch().is_ok() {
                    self.dispatched.fetch_add(1, Ordering::SeqCst);
                }
                return Ok(json!({"content": []}));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.failed.notify_one();
            Err("denied".to_owned())
        })
    }

    fn search_tools(
        &self,
        _query: String,
        _route: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        // Yields, as a real search does, so a sibling runs meanwhile.
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(json!([]))
        })
    }

    fn reports_dispatch(&self) -> bool {
        true
    }
}

/// A sibling still waiting on its gate is withdrawn when another item fails: it never runs, and
/// the failure is an ordinary one.
#[tokio::test]
async fn a_failed_item_withdraws_a_sibling_waiting_on_its_gate() {
    let host = gated(false);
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
#[tokio::test(start_paused = true)]
async fn a_timeout_is_unknown_only_after_a_dispatch() {
    for approved in [false, true] {
        let host = gated(approved);
        let allowed = Duration::from_millis(200);
        let pool = EvalPool::new();
        let run = pool.run_script(r#"return latch.call("demo__a", {})"#, host.clone(), allowed);
        let (res, ()) = tokio::join!(run, async {
            host.waiting.notified().await;
            tokio::time::advance(allowed).await;
        });
        if approved {
            assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
        } else {
            // Said by the deadline, or by the VM if it was still running then.
            let message = res.unwrap_err().to_string();
            assert!(message.contains("wall-clock timeout exceeded"), "{message}");
        }
    }
}

/// A deadline that passes as a call leaves is found first by the VM, which ends the script with
/// the call still in flight: its outcome is unknown, even to a script that catches the error.
#[tokio::test(start_paused = true)]
async fn a_deadline_that_passes_as_a_call_leaves_is_unknown() {
    let caught = r#"return tostring(pcall(latch.call, "demo__last", {}))"#;
    // Which of the VM and the deadline is heard first is random: several rounds try both.
    for script in [r#"return latch.call("demo__last", {})"#, caught].repeat(8) {
        let host = gated(true);
        let pool = EvalPool::new();
        let run = pool.run_script(script, host.clone(), Duration::from_millis(200));
        let (res, ()) = tokio::join!(run, async {
            host.waiting.notified().await;
            // Holds the deadline's thread until the VM has ended and let go of its host.
            for _ in 0..5_000 {
                if Arc::strong_count(&host) == 1 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            panic!("the VM did not end");
        });
        assert_eq!(host.dispatched.load(Ordering::SeqCst), 1);
        assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
    }
}

/// A sibling that has dispatched is never withdrawn when another item fails: the batch waits for
/// it, so a cut-off reply is reported as unknown.
#[tokio::test]
async fn a_failed_item_never_withdraws_a_dispatched_sibling() {
    let host = gated(true);
    let res = EvalPool::new()
        .run_script(BATCH, host.clone(), Duration::from_secs(1))
        .await;
    assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 1);
}

/// An item whose sibling failed finishes the call it sent but sends no other: its write after a
/// slow read never leaves.
#[tokio::test]
async fn a_failed_batch_stops_an_item_from_sending_another_call() {
    let host = gated(false);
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
    let host = gated(false);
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

/// A script whose request is cancelled sends no call after, even one its VM reaches before it
/// next looks for the cancel.
#[tokio::test]
async fn no_call_leaves_after_the_script_is_cancelled() {
    let host = gated(false);
    let running = tokio::spawn({
        let host = host.clone();
        async move {
            EvalPool::new()
                .run_script(
                    r#"return latch.call("demo__slow", {})"#,
                    host,
                    Duration::from_secs(10),
                )
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    running.abort();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0);
}

/// An item that sent a call and then waits on a gate is withdrawn when its sibling fails: the
/// batch never waits on an operator for a call that may not leave, and the item is not reported
/// as one that never dispatched.
#[tokio::test]
async fn a_failed_batch_withdraws_an_item_parked_after_a_call() {
    let host = gated(false);
    let script = r#"
        local ok, err = pcall(latch.map, {1, 2}, function(i)
            if i == 1 then
                latch.call("demo__quick", {})
                return latch.call("demo__park", {})
            end
            return latch.call("demo__b", {})
        end)
        return tostring(err)
    "#;
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        EvalPool::new().run_script(script, host.clone(), Duration::from_secs(30)),
    )
    .await
    .expect("the batch waited on the parked item")
    .unwrap();
    let message = res.as_str().unwrap();
    assert!(
        message.contains("1 stopped after a call, 0 withdrawn before dispatch"),
        "{message}"
    );
}

/// A sibling's unknown outcome stops a call still waiting on its gate, even while the script that
/// caught the unknown result yields: nothing leaves after a call that may have acted.
#[tokio::test]
async fn an_unknown_outcome_stops_a_sibling_waiting_on_its_gate() {
    let host = gated(false);
    let script = r#"
        return latch.map({1, 2}, function(i)
            if i == 1 then
                pcall(latch.call, "demo__unknown", {})
                latch.search("x")
                return 1
            end
            return latch.call("demo__late", {})
        end)
    "#;
    let res = EvalPool::new()
        .run_script(script, host.clone(), Duration::from_secs(5))
        .await;
    assert!(matches!(&res, Err(EvalError::OutcomeUnknown(_))), "{res:?}");
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0);
}

/// A transport that writes a call again (to a fresh process after a failed write) asks again: a
/// batch that failed in between sends nothing more.
#[tokio::test]
async fn a_second_write_after_the_batch_failed_never_leaves() {
    let host = gated(false);
    let script = r#"
        local ok, err = pcall(latch.map, {1, 2}, function(i)
            if i == 1 then
                return latch.call("demo__retry", {})
            end
            return latch.call("demo__b", {})
        end)
        return tostring(err)
    "#;
    let res = EvalPool::new()
        .run_script(script, host.clone(), Duration::from_secs(5))
        .await;
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0);
}

/// A call marked as leaving, then queued behind another's write while a sibling fails, is
/// refused where its line would start: it never goes.
#[tokio::test]
async fn a_call_queued_when_its_sibling_fails_never_leaves() {
    let host = gated(false);
    let script = r#"
        local ok, err = pcall(latch.map, {1, 2}, function(i)
            if i == 1 then
                return latch.call("demo__queued", {})
            end
            return latch.call("demo__b", {})
        end)
        return tostring(err)
    "#;
    let res = EvalPool::new()
        .run_script(script, host.clone(), Duration::from_secs(5))
        .await;
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(host.dispatched.load(Ordering::SeqCst), 0);
}

/// Its one call never answers, and dropping the call takes a while, as an HTTP call's does.
#[derive(Default)]
struct SlowToDrop {
    called: tokio::sync::Notify,
    dropped: Arc<AtomicBool>,
}

struct Dropping(Arc<AtomicBool>);

impl Drop for Dropping {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(200));
        self.0.store(true, Ordering::SeqCst);
    }
}

impl EvalHost for SlowToDrop {
    fn call_tool(
        &self,
        _wire_tool: String,
        _arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move {
            let _call = Dropping(Arc::clone(&self.dropped));
            self.called.notify_one();
            std::future::pending().await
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

/// A drain before exit waits for a cancelled script's worker to drop its call, so the cancel
/// that drop sends is not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drain_waits_for_a_cancelled_scripts_call_to_drop() {
    let host = Arc::new(SlowToDrop::default());
    let run = tokio::spawn({
        let host = Arc::clone(&host);
        async move {
            let script = r#"return latch.call("demo__a", {})"#;
            EvalPool::new()
                .run_script(script, host, Duration::from_secs(30))
                .await
        }
    });
    host.called.notified().await;
    run.abort();
    assert!(crate::pipe::mcp::http::drain_cancels(Duration::from_secs(5)).await);
    assert!(host.dropped.load(Ordering::SeqCst));
}
