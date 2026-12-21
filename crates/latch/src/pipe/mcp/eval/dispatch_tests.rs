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
}

fn gated(approved: bool) -> Arc<Gated> {
    Arc::new(Gated {
        approved,
        dispatched: AtomicUsize::new(0),
        failed: tokio::sync::Notify::new(),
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
                    assert!(super::note_dispatch());
                    self.dispatched.fetch_add(1, Ordering::SeqCst);
                }
                std::future::pending::<()>().await;
            }
            if wire_tool == "demo__read" {
                // Answered only once the sibling has failed.
                assert!(super::note_dispatch());
                self.failed.notified().await;
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__quick" {
                assert!(super::note_dispatch());
                return Ok(json!({"content": []}));
            }
            if wire_tool == "demo__park" {
                // Waits on its gate for ever, never dispatching.
                std::future::pending::<()>().await;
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
            self.failed.notify_one();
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
#[tokio::test]
async fn a_timeout_is_unknown_only_after_a_dispatch() {
    for approved in [false, true] {
        let res = EvalPool::new()
            .run_script(
                r#"return latch.call("demo__a", {})"#,
                gated(approved),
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
    let host = gated(true);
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
