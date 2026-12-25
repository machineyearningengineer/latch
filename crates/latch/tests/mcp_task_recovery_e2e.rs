#![allow(clippy::unwrap_used)]
//! Real-binary checks that a durable MCP task found at daemon start runs at most once, and only
//! on an approval this daemon saw: resumed, settled as unknown, or failed with its gates closed.

use std::time::Duration;

use latch::store::Store;

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

/// A task gated because the ungated allowance was spent still needs the operator after a restart
/// resets that allowance, and a denied task never reaches the upstream.
#[test]
fn a_resumed_task_runs_only_on_approval() {
    let env = Env::new();
    env.write_gated_tool(
        "ungated_operations.write_thing = [\"list\"]\nungated_limits.write_thing = { per_day = 1 }\n",
    );
    let up = env.run(&["up"]);
    assert!(
        up.status.success(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    let mut serve = Serve::spawn(&env, "");
    let list = serde_json::json!({"name": "mock__write_thing", "arguments": {"operation": "list"}});
    let first = serve.modern("tools/call", list.clone());
    assert_eq!(first["result"]["resultType"], "complete", "{first}");
    assert_eq!(env.upstream_count(), 1);
    let second = serve.modern("tools/call", list);
    assert_eq!(second["result"]["resultType"], "task", "{second}");
    let task_id = second["result"]["taskId"].as_str().unwrap().to_owned();
    let gate = env.wait_pending(1).remove(0);
    serve.close();

    env.restart();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        env.upstream_count(),
        1,
        "a resumed task ran without approval"
    );
    let mut serve = Serve::spawn(&env, "");
    assert_eq!(serve.task(&task_id)["status"], "working");
    let deny = env.run(&[
        "approve",
        &uuid::Uuid::from_bytes(gate.id).to_string(),
        "--deny",
    ]);
    assert!(
        deny.status.success(),
        "{}",
        String::from_utf8_lossy(&deny.stderr)
    );
    let done = serve.settled(&task_id);
    assert_eq!(done["status"], "failed", "{done}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        env.upstream_count(),
        1,
        "a denied task reached the upstream"
    );
    serve.close();
}

/// An older daemon matches only tasks stored as `working`, and may have run one without a claim
/// (an ungated allowance, a spent approval). A task this daemon stores is never `working`, so an
/// older daemon never resumes it. A `working` task reports an unknown outcome after the upgrade,
/// whether its gate was spent or still pending, and a later approval never runs it.
#[test]
fn a_task_from_an_older_daemon_is_unknown_and_never_runs() {
    for spent in [true, false] {
        let env = Env::new();
        env.up_with_gated_tool();
        let mut serve = Serve::spawn(&env, "");
        let call = serve.modern(
            "tools/call",
            serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
        );
        let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
        let gate = env.wait_pending(1).remove(0);
        serve.close();

        let stop = env.run(&["up", "--stop"]);
        assert!(
            stop.status.success(),
            "{}",
            String::from_utf8_lossy(&stop.stderr)
        );
        let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
        let id = *uuid::Uuid::parse_str(&task_id).unwrap().as_bytes();
        let older_daemon_sees: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM mcp_tasks WHERE id = ?1 AND status = 'working'",
                [id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            older_daemon_sees, 0,
            "an older daemon could resume the task"
        );
        // What an older daemon leaves: a `working` task, its gate spent or still pending. A
        // #56-era daemon kept the task's tool selection in `outcome`.
        let legacy = db
            .execute(
                "UPDATE mcp_tasks SET status = 'working', outcome = 'selection-digest' WHERE id = ?1",
                [id.as_slice()],
            )
            .unwrap();
        assert_eq!(legacy, 1);
        if spent {
            let consumed = db
                .execute(
                    "UPDATE gates SET status = 3 WHERE id = ?1",
                    [gate.id.as_slice()],
                )
                .unwrap();
            assert_eq!(consumed, 1);
        }
        drop(db);
        let up = env.run(&["up"]);
        assert!(
            up.status.success(),
            "{}",
            String::from_utf8_lossy(&up.stderr)
        );

        let mut serve = Serve::spawn(&env, "");
        let done = serve.settled(&task_id);
        assert_eq!(done["status"], "completed", "spent={spent}: {done}");
        assert_eq!(
            done["result"]["structuredContent"]["outcome"], "unknown",
            "spent={spent}: {done}"
        );
        if !spent {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis();
            let open = Store::open(&env.state.join("state.db"))
                .unwrap()
                .list_pending_gates(i64::try_from(now).unwrap(), 50)
                .unwrap();
            assert!(open.is_empty(), "the gate is still open");
            // Approving the closed gate fails, and runs nothing either way.
            let _ = env.run(&[
                "approve",
                &uuid::Uuid::from_bytes(gate.id).to_string(),
                "--yes",
            ]);
        }
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(env.upstream_count(), 0, "spent={spent}: the task ran");
        assert_eq!(serve.task(&task_id)["status"], "completed");
        // The audit log says the call may have run, once.
        let unknown: i64 = rusqlite::Connection::open(env.state.join("state.db"))
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM events WHERE lease_id = ?1 AND status = 504",
                [id.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            unknown, 1,
            "spent={spent}: no unknown outcome in the audit log"
        );
        serve.close();
    }
}

/// What the stopped daemon left, changed by hand: a task whose gate was approved while no
/// daemon of this version ran (an older one after a downgrade does not stop the task's own agent
/// approving), or whose tool selection no longer matches, or whose approved gate sits beside a
/// pending gate for another request under the same lease. None runs, and none leaves a gate to
/// decide.
#[test]
fn a_task_changed_while_the_daemon_was_stopped_never_runs() {
    let approved = ["UPDATE gates SET status = 1, decided_at_ms = 1 WHERE lease_id = ?1"];
    let reselected = ["UPDATE mcp_tasks SET selection = 'another-selection' WHERE id = ?1"];
    let beside_another = [
        approved[0],
        "INSERT INTO gates (id, lease_id, route, request_digest, display_summary, status, expires_at_ms) \
         SELECT randomblob(16), lease_id, route, randomblob(32), display_summary, 0, expires_at_ms \
         FROM gates WHERE lease_id = ?1",
    ];
    for change in [&approved[..], &reselected[..], &beside_another[..]] {
        let env = Env::new();
        env.up_with_gated_tool();
        let mut serve = Serve::spawn(&env, "");
        let call = serve.modern(
            "tools/call",
            serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
        );
        let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
        env.wait_pending(1);
        serve.close();
        let stop = env.run(&["up", "--stop"]);
        assert!(stop.status.success());
        let id = *uuid::Uuid::parse_str(&task_id).unwrap().as_bytes();
        let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
        for statement in change {
            assert_eq!(
                db.execute(statement, [id.as_slice()]).unwrap(),
                1,
                "{statement}"
            );
        }
        drop(db);
        let up = env.run(&["up"]);
        assert!(up.status.success());

        let mut serve = Serve::spawn(&env, "");
        let done = serve.settled(&task_id);
        assert_eq!(done["status"], "failed", "{change:?}: {done}");
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(env.upstream_count(), 0, "{change:?}: the task ran");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let open = Store::open(&env.state.join("state.db"))
            .unwrap()
            .list_pending_gates(i64::try_from(now).unwrap(), 50)
            .unwrap();
        assert!(open.is_empty(), "{change:?}: a gate is still open");
        serve.close();
    }
}

/// An approval written to the store by anything but the daemon's checked decision (the CLI's
/// fallback when it found no daemon, an older daemon) is never consumed by a task, even one
/// waiting now under a live daemon.
#[test]
fn a_task_never_takes_an_approval_the_daemon_did_not_check() {
    let env = Env::new();
    env.up_with_gated_tool();
    let mut serve = Serve::spawn(&env, "");
    let call = serve.modern(
        "tools/call",
        serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
    );
    let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
    let gate = env.wait_pending(1).remove(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let db = rusqlite::Connection::open(env.state.join("state.db")).unwrap();
    let approved = db
        .execute(
            "UPDATE gates SET status = 1, decided_at_ms = ?2 WHERE id = ?1",
            rusqlite::params![gate.id.as_slice(), i64::try_from(now).unwrap()],
        )
        .unwrap();
    assert_eq!(approved, 1);
    drop(db);

    let done = serve.settled(&task_id);
    assert_eq!(done["status"], "failed", "{done}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        env.upstream_count(),
        0,
        "an unchecked approval ran the task"
    );
    serve.close();
}

/// Revoking a route ends a task that waits for approval, whether a daemon runs or not. After a
/// restart, an approval of its gate runs nothing.
#[test]
fn a_revoked_task_stays_revoked_after_a_restart() {
    for daemon in [true, false] {
        let env = Env::new();
        env.up_with_gated_tool();
        let mut serve = Serve::spawn(&env, "");
        let call = serve.modern(
            "tools/call",
            serde_json::json!({"name": "mock__write_thing", "arguments": {"x": 1}}),
        );
        let task_id = call["result"]["taskId"].as_str().unwrap().to_owned();
        let gate = env.wait_pending(1).remove(0);
        serve.close();
        let steps = if daemon {
            [&["revoke", "mock"][..], &["up", "--stop"], &["up"]]
        } else {
            [&["up", "--stop"][..], &["revoke", "mock"], &["up"]]
        };
        for args in steps {
            let out = env.run(args);
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{args:?}: {said}");
        }
        let gate = uuid::Uuid::from_bytes(gate.id).to_string();
        let _ = env.run(&["approve", &gate, "--yes"]);
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(env.upstream_count(), 0, "daemon={daemon}: the task ran");
        let mut serve = Serve::spawn(&env, "");
        let done = serve.task(&task_id);
        assert_eq!(done["status"], "cancelled", "daemon={daemon}: {done}");
        serve.close();
    }
}
