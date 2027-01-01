#![allow(clippy::unwrap_used, clippy::panic)]
//! Events from a server shaped like Browser Relay's adapter: it answers requests in turn, sends
//! events while a call runs, and keeps its history, with its cursors, outside the process.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use latch_kernel::RouteScope;

use super::*;
use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;
use crate::pipe::mcp::session::SessionKey;
use crate::store::Store;

const RELAY: &str = include_str!("../../../tests/fixtures/relay_events.py");

struct Fixture {
    router: Arc<McpRouter>,
    root: PathBuf,
}

impl Fixture {
    fn new(extra: &str) -> Self {
        let root = std::env::temp_dir().join(format!("latch-events-{}", uuid::Uuid::now_v7()));
        let paths = StatePaths::from_root(root.clone(), None);
        paths.ensure_dirs().unwrap();
        std::fs::write(root.join("relay.py"), RELAY).unwrap();
        let config = format!(
            "[routes.browser]\nkind = \"stdio\"\ncommand = \"python3\"\nlifecycle = \"keep-alive\"\n\
             args = [\"{0}/relay.py\", \"{0}\"]\n{extra}",
            root.display()
        );
        std::fs::write(&paths.config_file, config).unwrap();
        let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
        Self { router, root }
    }

    fn session(&self) -> SessionGrant {
        let key = SessionKey::generate().unwrap();
        self.router
            .open_session(key.public(), RouteScope::All, None)
            .unwrap()
    }

    fn happens(&self, word: &str) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("history"))
            .unwrap();
        writeln!(file, "{word}").unwrap();
    }

    fn stream(&self, session: &SessionGrant, cursor: Value) -> Stream {
        let (tx, notes) = mpsc::channel(64);
        let (router, session) = (Arc::clone(&self.router), session.clone());
        let task = tokio::spawn(async move {
            let params = json!({"cursor": cursor, "_meta": {"secret": 1}});
            router
                .stream_events("browser", "browser.control", &params, &session, tx, ())
                .await
        });
        Stream { notes, task }
    }

    async fn call(&self, session: &SessionGrant, arguments: Value) -> Result<String, McpError> {
        let reply = self
            .router
            .call_as("browser", "act", arguments, None, None, None, Some(session))
            .await?;
        Ok(reply.content[0]["text"].as_str().unwrap().to_owned())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct Stream {
    notes: mpsc::Receiver<EventNote>,
    task: tokio::task::JoinHandle<Result<(), Refused>>,
}

impl Stream {
    async fn next(&mut self, kind: &str) -> Value {
        let note = tokio::time::timeout(Duration::from_secs(10), self.notes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(note.kind, kind, "{note:?}");
        assert!(note.params.get("_meta").is_none(), "{note:?}");
        note.params
    }

    async fn word(&mut self) -> String {
        self.next("event").await["data"]["word"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn ended(self) -> Result<(), Refused> {
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .unwrap()
            .unwrap()
    }
}

async fn logged(root: &Path, what: &str) {
    for _ in 0..200 {
        if std::fs::read_to_string(root.join("log")).is_ok_and(|log| log.contains(what)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the server never logged {what:?}");
}

/// Events reach an open stream while a call runs, before one and after one, and the stream
/// never holds up a call. Both use the session's one process.
#[tokio::test]
async fn events_arrive_during_and_between_calls() {
    let fix = Fixture::new("");
    let session = fix.session();
    let pid = fix.call(&session, json!({})).await.unwrap();
    let mut stream = fix.stream(&session, Value::Null);
    assert_eq!(stream.next("active").await["truncated"], false);
    fix.happens("idle");
    let first = stream.next("event").await;
    assert_eq!(first["data"]["word"], "idle");
    assert_eq!(first["cursor"], "1");
    assert_eq!(first["data"]["pid"].to_string(), pid, "another process");

    let args = json!({"sleep": 3});
    let calling = fix.call(&session, args);
    tokio::pin!(calling);
    tokio::select! {
        _ = &mut calling => panic!("the call ended first"),
        () = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            fix.happens("during");
            assert_eq!(stream.word().await, "during");
        } => {}
    }
    assert_eq!(calling.await.unwrap(), pid);
    fix.happens("after");
    assert_eq!(stream.word().await, "after");
    // An idle stream gives the process up at once.
    for _ in 0..5 {
        let call = fix.call(&session, json!({}));
        let called = tokio::time::timeout(Duration::from_secs(2), call).await;
        assert_eq!(called.unwrap().unwrap(), pid);
    }
}

/// A stream opens while a long call holds the process: it never waits behind the call.
#[tokio::test]
async fn a_stream_opens_while_a_call_runs() {
    let fix = Fixture::new("");
    let session = fix.session();
    fix.call(&session, json!({})).await.unwrap();
    let calling = fix.call(&session, json!({"workflow": 5}));
    tokio::pin!(calling);
    tokio::select! {
        _ = &mut calling => panic!("the call ended first"),
        () = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut stream = fix.stream(&session, Value::Null);
            stream.next("active").await;
            fix.happens("early");
            assert_eq!(stream.word().await, "early");
        } => {}
    }
    assert_eq!(calling.await.unwrap(), "done");
}

/// The server's process stops: the stream ends, and opened again from its last cursor on a new
/// process it carries what happened in between. A cursor the server no longer knows is
/// reported as a gap, by a poll too.
#[tokio::test]
async fn a_stream_goes_on_from_its_cursor_after_the_process_restarts() {
    let fix = Fixture::new("");
    let session = fix.session();
    let mut stream = fix.stream(&session, Value::Null);
    stream.next("active").await;
    fix.happens("before");
    let seen = stream.next("event").await;
    let lost = fix.call(&session, json!({"quit": true})).await.unwrap();
    assert!(lost.starts_with("Outcome unknown"), "{lost}");
    assert_eq!(stream.ended().await, Ok(()));
    fix.happens("missed");

    let mut again = fix.stream(&session, seen["cursor"].clone());
    let active = again.next("active").await;
    assert_eq!(
        (&active["truncated"], &active["cursor"]),
        (&json!(false), &json!("1"))
    );
    let missed = again.next("event").await;
    assert_eq!(missed["data"]["word"], "missed");
    assert_ne!(missed["data"]["pid"], seen["data"]["pid"]);

    let mut gap = fix.stream(&session, json!("900"));
    let active = gap.next("active").await;
    assert_eq!(
        (&active["truncated"], &active["cursor"]),
        (&json!(true), &json!("2"))
    );
    let router = &fix.router;
    let poll = |cursor: &str| {
        let params = json!({ "cursor": cursor });
        let session = &session;
        async move {
            router
                .poll_events("browser", "browser.control", &params, session)
                .await
                .unwrap()
        }
    };
    let polled = poll("1").await;
    assert_eq!(polled["events"][0]["data"]["word"], "missed");
    assert_eq!(polled["truncated"], false);
    assert_eq!(poll("900").await["truncated"], true);
}

/// A server that died while nothing read it is started again for the stream.
#[tokio::test]
async fn a_stream_starts_a_server_that_died_while_idle() {
    let fix = Fixture::new("");
    let session = fix.session();
    let args = json!({"quit_later": true});
    fix.call(&session, args).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut stream = fix.stream(&session, Value::Null);
    stream.next("active").await;
}

/// Revoking the session ends its stream, says why, and lets the server go. It opens no other.
#[tokio::test]
async fn revoking_the_session_ends_its_stream() {
    let fix = Fixture::new("");
    let (session, other) = (fix.session(), fix.session());
    let mut stream = fix.stream(&session, Value::Null);
    let mut kept = fix.stream(&other, Value::Null);
    stream.next("active").await;
    kept.next("active").await;
    Store::open(&fix.root.join("state.db"))
        .unwrap()
        .revoke_lease_by_root(session.lease_id(), now_unix_ms())
        .unwrap();
    // Already revoked when it happens: only the other session hears it.
    fix.happens("private");
    let why = stream.next("terminated").await;
    assert_eq!(why["error"]["code"], FORBIDDEN, "{why}");
    assert_eq!(stream.ended().await, Ok(()));
    logged(&fix.root, "cancelled").await;
    assert_eq!(kept.word().await, "private");
    let refused = fix.stream(&session, Value::Null).ended().await;
    assert_eq!(refused.unwrap_err().code, FORBIDDEN);
}

/// A lease that lapsed, as over a day's idling, stops neither the session's calls nor its
/// stream, whose lease lapses while it is open.
#[tokio::test]
async fn a_session_goes_on_past_its_first_lease() {
    let fix = Fixture::new("");
    let key = SessionKey::generate().unwrap();
    let open = |ttl| {
        fix.router
            .open_session_for(key.public(), RouteScope::All, None, ttl)
            .unwrap()
    };
    let idle = open(1);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert!(fix.call(&idle, json!({})).await.is_ok());

    let session = open(50);
    let mut stream = fix.stream(&session, Value::Null);
    stream.next("active").await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    fix.happens("later");
    assert_eq!(stream.word().await, "later");
}

/// An event policy blocks is neither listed nor heard, and one the server lacks is its error.
#[tokio::test]
async fn policy_decides_which_events_are_heard() {
    let fix = Fixture::new("blocked_tools = [\"private_notes\"]\ngate_tools = [\"gated_one\"]\n");
    let session = fix.session();
    let listed = fix.router.list_events("browser", None).await;
    let names: Vec<_> = listed.iter().map(|e| e["name"].clone()).collect();
    assert_eq!(names, ["browser.control"]);
    for (event, code) in [
        ("private.notes", FORBIDDEN),
        ("gated.one", FORBIDDEN),
        ("no.such", NOT_FOUND),
        ("", INVALID_PARAMS),
    ] {
        let (tx, _rx) = mpsc::channel(8);
        let params = json!({});
        let refused = (fix.router).stream_events("browser", event, &params, &session, tx, ());
        assert_eq!(refused.await.unwrap_err().code, code, "{event}");
    }
    let params = json!({});
    let missing = (fix.router).poll_events("nope", "browser.control", &params, &session);
    assert_eq!(missing.await.unwrap_err().code, NOT_FOUND);
}

/// A stream its agent closes is cancelled upstream, and nothing of the agent's `_meta` went.
#[tokio::test]
async fn closing_a_stream_cancels_it_upstream() {
    let fix = Fixture::new("");
    let session = fix.session();
    let mut stream = fix.stream(&session, Value::Null);
    stream.next("active").await;
    stream.task.abort();
    logged(&fix.root, "cancelled").await;
    let log = std::fs::read_to_string(fix.root.join("log")).unwrap();
    assert!(log.contains("stream") && !log.contains("secret"), "{log}");
    fix.call(&session, json!({})).await.unwrap();
}

fn move_home(root: &Path) {
    let home = r#"{"home":"moved","to":"box","machine_id":"m"}"#;
    std::fs::write(root.join("home.json"), home).unwrap();
}

/// An agent that runs its own router, without a daemon, was started before home moved.
#[tokio::test]
async fn nothing_is_answered_or_heard_once_home_is_elsewhere() {
    let fix = Fixture::new("");
    let session = fix.session();
    fix.call(&session, json!({})).await.unwrap();
    let mut stream = fix.stream(&session, Value::Null);
    stream.next("active").await;
    move_home(&fix.root);
    fix.happens("private");
    let why = stream.next("terminated").await.to_string();
    assert!(why.contains("moved from here to box"), "{why}");
    assert_eq!(stream.ended().await, Ok(()));
    assert!(fix.stream(&session, Value::Null).ended().await.is_err());
    let router = &fix.router;
    let polled = router
        .poll_events("browser", "browser.control", &json!({}), &session)
        .await;
    assert_eq!(polled.unwrap_err().code, FORBIDDEN);
    let caller = crate::pipe::mcp::session::Caller {
        acp_session: None,
        session: None,
    };
    let script = "return 1";
    let run = router.eval_luau_as(script, None, vec![], caller, Default::default());
    assert!(matches!(run.await, Err(McpError::Home(_))));
    let called = fix.call(&session, json!({})).await;
    assert!(matches!(called, Err(McpError::Home(_))), "{called:?}");
}

/// A call or a task that waits for its approval runs on no machine that home has left.
#[tokio::test]
async fn an_approval_that_comes_after_home_moved_runs_nothing() {
    let fix = Fixture::new("gate_tools = [\"act\"]\n");
    let store = Store::open(&fix.root.join("state.db")).unwrap();
    // As a daemon does when it starts.
    store.cancel_route_tasks("browser", now_unix_ms()).unwrap();
    let session = fix.session();
    let started = fix.router.call_selected_task(
        "browser",
        "act",
        json!({"task": 1}),
        None,
        None,
        None,
        None,
        Some(&session),
    );
    let crate::pipe::mcp::tasks::CallOrTask::Task(task) = started.await.unwrap() else {
        panic!("not gated");
    };
    let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
    let approve = async {
        let mut approved = 0;
        for _ in 0..200 {
            let gates = store.list_pending_gates(now_unix_ms(), 9).unwrap();
            if approved == 0 && gates.len() < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            move_home(&fix.root);
            for gate in gates {
                assert!(
                    store
                        .decide_gate(gate.id, true, owner, now_unix_ms())
                        .unwrap()
                );
                approved += 1;
            }
            fix.router.gates.notify_update();
            return approved;
        }
        panic!("no gate was opened");
    };
    let (called, approved) = tokio::join!(fix.call(&session, json!({"call": 1})), approve);
    assert_eq!(approved, 2);
    assert!(matches!(called, Err(McpError::Home(_))), "{called:?}");
    let id = task["taskId"].as_str().unwrap();
    for _ in 0..200 {
        let now = fix.router.get_task(id).unwrap();
        if now["status"] != "working" {
            assert_eq!(now["status"], "failed", "{now}");
            assert!(now.to_string().contains("moved from here"), "{now}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the task still waits");
}
