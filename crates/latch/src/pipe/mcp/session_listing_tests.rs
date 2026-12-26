#![allow(clippy::unwrap_used)]
//! Tool lists of a server that serves one agent session alone, as Browser Relay's adapter does:
//! it cannot start without its session's lease, so nothing else may stand in for it.

use latch_kernel::RouteScope;

use super::*;
use crate::pipe::mcp::session::{SessionGrant, SessionKey};

/// Notes each start, and names itself in the tool it lists. `wait` is answered only once the
/// tools were listed during it; `stop` ends the server.
const ADAPTER: &str = r#"
import json, os, sys
root = sys.argv[1]
def note(word):
    with open(os.path.join(root, "log"), "a") as log: log.write(word + "\n")
note("start")
def reply(msg, result):
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
done = {"content": [{"type": "text", "text": str(os.getpid())}]}
waiting = None
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None: continue
    if msg["method"] == "initialize":
        reply(msg, {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "a", "version": "1"}})
    elif msg["method"] == "tools/list":
        tools = [{"name": n, "description": str(os.getpid()), "inputSchema": {"type": "object"}} for n in ("run", "wait", "stop")]
        reply(msg, {"tools": tools})
        if waiting: reply(waiting, done)
        waiting = None
    elif msg["params"]["name"] == "wait":
        waiting = msg
        note("waiting")
    else:
        reply(msg, done)
        if msg["params"]["name"] == "stop": sys.exit()
"#;

struct Fixture {
    dir: tempfile::TempDir,
    router: Arc<McpRouter>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = StatePaths::from_root(dir.path().to_owned(), None);
        paths.ensure_dirs().unwrap();
        let script = dir.path().join("adapter.py");
        std::fs::write(&script, ADAPTER).unwrap();
        let route = |name: &str, extra: &str| {
            format!(
                "[routes.{name}]\nkind = \"stdio\"\ncommand = \"python3\"\nlifecycle = \"keep-alive\"\n\
                 args = [\"{}\", \"{}\"]\n{extra}\n",
                script.display(),
                dir.path().display()
            )
        };
        let config = route("browser", "lease_channel = true")
            + &route("revoked", "lease_channel = true")
            + &route("shared", "");
        std::fs::write(&paths.config_file, config).unwrap();
        let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
        Self { dir, router }
    }

    fn session(&self) -> SessionGrant {
        let key = SessionKey::generate().unwrap();
        self.router
            .open_session(key.public(), RouteScope::All, None)
            .unwrap()
    }

    fn noted(&self, word: &str) -> usize {
        let log = std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default();
        log.lines().filter(|line| *line == word).count()
    }

    /// The process that listed `route` for `session`.
    async fn lister(&self, route: &str, session: Option<&SessionGrant>) -> String {
        let session = session.map(SessionGrant::lease_id);
        let (tools, missing) = self.router.discover("", Some(route), None, session).await;
        assert!(missing.is_empty(), "{missing:?}");
        tools[0].description.clone().unwrap()
    }

    async fn call(&self, tool: &str, session: &SessionGrant) -> String {
        let reply = self
            .router
            .call_as("browser", tool, json!({}), None, None, None, Some(session))
            .await
            .unwrap();
        reply.content[0]["text"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn each_session_lists_from_the_process_that_runs_its_calls() {
    let fix = Fixture::new();
    let (a, b) = (fix.session(), fix.session());
    let (by_a, by_b) = (
        fix.lister("browser", Some(&a)).await,
        fix.lister("browser", Some(&b)).await,
    );
    assert_ne!(by_a, by_b);
    assert_eq!(fix.call("run", &a).await, by_a);
    assert_eq!(fix.lister("browser", Some(&a)).await, by_a);
    assert_eq!(fix.noted("start"), 2);
    // Outside a session it is another process again.
    let by_none = fix.lister("browser", None).await;
    assert!(by_none != by_a && by_none != by_b);

    // Any other route is still listed once for everyone.
    let shared = fix.lister("shared", Some(&a)).await;
    assert_eq!(fix.lister("shared", Some(&b)).await, shared);
    assert_eq!(fix.noted("start"), 4);
}

#[tokio::test]
async fn a_session_that_ends_takes_its_process_and_listing_with_it() {
    let fix = Fixture::new();
    let session = fix.session();
    let id = session.lease_id();
    let attached = fix.router.attach_session(id).await;
    let first = fix.lister("browser", Some(&session)).await;
    fix.router
        .slow_routes
        .mark(&("browser".to_owned(), Some(id)));
    fix.router.detach_session(id).await;
    assert!(fix.router.catalog.lock().await.is_empty());
    assert!(fix.router.slow_routes.with(|slow| slow.is_empty()));
    assert_ne!(fix.lister("browser", Some(&session)).await, first);
    drop(attached);
}

/// A call may wait minutes for a person; the agent's tool list does not wait with it.
#[tokio::test]
async fn a_session_lists_its_tools_during_a_call() {
    let fix = Fixture::new();
    let session = fix.session();
    let by = fix.lister("browser", Some(&session)).await;
    let listed = async {
        while fix.noted("waiting") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        fix.router.refresh_catalog("browser").await;
        fix.lister("browser", Some(&session)).await
    };
    let both = async { tokio::join!(fix.call("wait", &session), listed) };
    let (called, listed) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .unwrap();
    assert_eq!((called, listed), (by.clone(), by));
}

#[tokio::test]
async fn a_server_that_stopped_is_started_again_to_list() {
    let fix = Fixture::new();
    let session = fix.session();
    let first = fix.call("stop", &session).await;
    fix.router.refresh_catalog("browser").await;
    assert_ne!(fix.lister("browser", Some(&session)).await, first);
    assert_eq!(fix.noted("start"), 2);
}

#[tokio::test]
async fn revoking_the_route_ends_every_sessions_listing() {
    // Its own route: revokes are counted for the whole process.
    let fix = Fixture::new();
    let session = fix.session();
    let first = fix.lister("revoked", Some(&session)).await;
    assert!(fix.router.revoke_route("revoked").await.unwrap());
    assert_ne!(fix.lister("revoked", Some(&session)).await, first);
}
