#![allow(clippy::unwrap_used, clippy::panic)]
//! What revoking a route does to calls that are running, waiting or not yet sent.

use std::path::PathBuf;
use std::sync::Arc;

use latch_kernel::RouteScope;
use tokio::task::JoinHandle;

use super::*;
use crate::custody::OAuthTokenSet;
use crate::pipe::mcp::http::pin_tests::{listen, result_of, serve};
use crate::pipe::mcp::session::{SessionGrant, SessionKey};
use crate::pipe::revoking;

#[path = "../../../tests/support/held_server.rs"]
mod held_server;

const SERVER: &str = include_str!("../../../tests/fixtures/held_server.py");
/// The process latch starts is the server itself, or a launcher that waits for it, as npx does.
const DIRECT: &str = "command = \"python3\"\nargs = [\"ROOT/server.py\", \"ROOT\"]\n";
const LAUNCHED: &str =
    "command = \"sh\"\nargs = [\"-c\", \"python3 ROOT/server.py ROOT; exit $?\"]\n";
const KEPT: &str = "lifecycle = \"keep-alive\"\n";
const ON_DEMAND: &str = "lifecycle = \"on-demand\"\n";

type Called = JoinHandle<Result<McpCallResult, McpError>>;

struct Fixture {
    router: Arc<McpRouter>,
    key: MasterKey,
    root: PathBuf,
    /// Its own name in each test: revokes are counted for the whole process.
    route: String,
}

impl Fixture {
    fn new(settings: &str) -> Self {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let root = std::env::temp_dir().join(format!("latch-revoke-{id}"));
        let paths = StatePaths::from_root(root.clone(), None);
        paths.ensure_dirs().unwrap();
        std::fs::write(root.join("server.py"), SERVER).unwrap();
        let route = format!("r{}", &id[20..]);
        let settings = settings.replace("ROOT", &root.display().to_string());
        std::fs::write(&paths.config_file, format!("[routes.{route}]\n{settings}")).unwrap();
        let key = MasterKey::generate().unwrap();
        // The daemon's router: each server leads a group of its own.
        let gates = GateBroker::new(paths.db_file.clone());
        let router = McpRouter::new_with_gates(paths, key.clone(), gates).unwrap();
        Self {
            router,
            key,
            root,
            route,
        }
    }

    fn stdio(launch: &str, lifecycle: &str) -> Self {
        Self::new(&format!("kind = \"stdio\"\n{launch}{lifecycle}"))
    }

    /// The settings that serve this one's server to another fixture, as its route `beside`.
    fn as_route(&self) -> String {
        let root = self.root.display().to_string();
        format!("[routes.beside]\nkind = \"stdio\"\n{DIRECT}{KEPT}").replace("ROOT", &root)
    }

    fn session(&self) -> SessionGrant {
        let key = SessionKey::generate().unwrap();
        self.router
            .open_session(key.public(), RouteScope::All, None)
            .unwrap()
    }

    fn call(&self, session: &SessionGrant, name: &str) -> Called {
        let (router, session) = (Arc::clone(&self.router), session.clone());
        let (route, arguments) = (self.route.clone(), json!({ "name": name }));
        tokio::spawn(async move {
            router
                .call_as(&route, "ping", arguments, None, None, None, Some(&session))
                .await
        })
    }

    /// Stores a login for the route, as `latch login` does.
    fn log_in(&self, url: &str) {
        let mut store = Store::open(&self.root.join("state.db")).unwrap();
        let account = store.get_account(self.router.owner_id, &self.route);
        let account = account.unwrap().unwrap().id;
        let tokens = OAuthTokenSet {
            access_token: "token".to_owned(),
            refresh_token: None,
            expires_at_ms: None,
            token_type: "Bearer".to_owned(),
            scope: None,
            client_id: "client".to_owned(),
            client_secret: None,
            token_endpoint: format!("{url}/token"),
            token_endpoint_auth_method: "none".to_owned(),
            issuer: url.to_owned(),
            resource: None,
        };
        let sealed = self
            .key
            .seal(&account, &serde_json::to_vec(&tokens).unwrap());
        let put = store.put_or_cas_secret(account, None, &sealed.unwrap(), now_unix_ms());
        put.unwrap().stored().unwrap();
    }

    /// Revokes the route, which never waits for the server.
    async fn revoke(&self) -> bool {
        soon(self.router.revoke_route(&self.route)).await.unwrap()
    }

    fn hold(&self, name: &str) {
        std::fs::write(self.root.join(format!("hold-{name}")), "").unwrap();
    }

    fn let_go(&self, name: &str) {
        std::fs::remove_file(self.root.join(format!("hold-{name}"))).unwrap();
    }

    /// How often the server logged `line`.
    fn logged(&self, line: &str) -> usize {
        let log = std::fs::read_to_string(self.root.join("log")).unwrap_or_default();
        log.lines().filter(|l| *l == line).count()
    }

    async fn logs(&self, line: &str, times: usize) {
        for _ in 0..500 {
            if self.logged(line) >= times {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the server never logged {line:?} {times} times");
    }

    /// Allow two seconds for all servers to exit.
    async fn stops(&self) -> bool {
        let start = tokio::time::Instant::now();
        while held_server::running(&self.root) {
            if start.elapsed() >= Duration::from_secs(2) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn soon<T>(work: impl Future<Output = T>) -> T {
    let ended = tokio::time::timeout(Duration::from_secs(5), work).await;
    ended.unwrap_or_else(|_| panic!("still waiting after 5 s"))
}

/// The call may have run, and its agent is told so.
async fn outcome_unknown(call: Called) {
    let result = soon(call).await.unwrap().unwrap();
    let wire = serde_json::to_value(&result).unwrap();
    assert!(McpCallResult::is_outcome_unknown(&wire), "{wire}");
}

/// The call was never sent, and its agent is told why.
async fn not_sent(call: Called) {
    let err = soon(call).await.unwrap().unwrap_err().to_string();
    assert!(err.contains("route revoked"), "{err}");
}

async fn answered(call: Called) {
    let result = soon(call).await.unwrap().unwrap();
    assert!(!result.is_error, "{result:?}");
}

/// Runs a script that makes the call `running` on `fix`'s route, and `sibling`, which is held, on
/// `beside`'s.
fn running_beside(fix: &Fixture, beside: &Fixture) -> JoinHandle<Result<Value, McpError>> {
    beside.hold("sibling");
    let script = format!(
        "return latch.map({{1, 2}}, function(i)
            if i == 1 then return latch.call('{}__ping', {{name = 'running'}}) end
            return latch.call('beside__ping', {{name = 'sibling'}})
        end)",
        fix.route
    );
    let router = Arc::clone(&fix.router);
    tokio::spawn(async move { router.eval_luau(&script, None, vec![]).await })
}

/// Holds the store, which stops the script's thread, and revokes the route.
async fn revoke_while_the_script_waits(
    fix: &Fixture,
    beside: &Fixture,
) -> (rusqlite::Connection, JoinHandle<Result<bool, McpError>>) {
    let db = rusqlite::Connection::open(fix.root.join("state.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    // Answered now, it has an audit record to write.
    beside.let_go("sibling");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (router, route) = (Arc::clone(&fix.router), fix.route.clone());
    let revoke = tokio::spawn(async move { router.revoke_route(&route).await });
    (db, revoke)
}

/// A call whose server is still starting is never sent, and nothing starts the server again.
#[tokio::test]
async fn revoke_before_write_never_respawns() {
    for lifecycle in [KEPT, ON_DEMAND] {
        let fix = Fixture::stdio(DIRECT, lifecycle);
        answered(fix.call(&fix.session(), "first")).await;
        let starts = fix.logged("start");
        fix.hold("initialize");
        let call = fix.call(&fix.session(), "second");
        fix.logs("held initialize", 1).await;
        fix.revoke().await;
        not_sent(call).await;
        fix.let_go("initialize");
        assert!(fix.stops().await, "the server still runs");
        assert_eq!(fix.logged("start"), starts + 1);
        assert_eq!(fix.logged("call second"), 0);
    }
}

/// A running call ends at once as one that may have run; one queued behind it is never sent.
#[tokio::test]
async fn revoke_after_write_is_outcome_unknown() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    let session = fix.session();
    fix.hold("running");
    let running = fix.call(&session, "running");
    fix.logs("held running", 1).await;
    let queued = fix.call(&session, "queued");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(fix.revoke().await);
    outcome_unknown(running).await;
    not_sent(queued).await;
    assert!(fix.stops().await, "the server still runs");
    assert_eq!(fix.logged("start"), 1);
    assert_eq!(fix.logged("call queued"), 0);
}

/// Another process may hold the store for seconds. With threads to spare, as the daemon has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_ends_a_call_while_the_store_is_held() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    fix.hold("running");
    let running = fix.call(&fix.session(), "running");
    fix.logs("held running", 1).await;
    let db = rusqlite::Connection::open(fix.root.join("state.db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (router, route) = (Arc::clone(&fix.router), fix.route.clone());
    let revoke = tokio::spawn(async move { router.revoke_route(&route).await });
    assert!(fix.stops().await, "the server still runs");
    assert!(!revoke.is_finished(), "the store was not held");
    db.execute_batch("ROLLBACK").unwrap();
    outcome_unknown(running).await;
    assert!(soon(revoke).await.unwrap().unwrap());
}

/// A script's calls share a thread. While one of them waits for the store, another cannot let go
/// of its server: one for many calls, one for a single call, and one still starting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_stops_a_server_whose_script_waits_for_the_store() {
    for (lifecycle, held) in [
        (KEPT, "running"),
        (ON_DEMAND, "running"),
        (KEPT, "initialize"),
    ] {
        let beside = Fixture::stdio(DIRECT, KEPT);
        let fix = Fixture::stdio(DIRECT, &format!("{lifecycle}{}", beside.as_route()));
        // Listed first, so that only the call starts a server.
        fix.router.list_tools(&fix.route).await.unwrap();
        fix.router.list_tools("beside").await.unwrap();
        fix.router.stdio_pool.shutdown_all().await;
        fix.hold(held);
        let script = running_beside(&fix, &beside);
        fix.logs(&format!("held {held}"), 1).await;
        beside.logs("held sibling", 1).await;
        let (db, revoke) = revoke_while_the_script_waits(&fix, &beside).await;
        assert!(fix.stops().await, "{held}: the server still runs");
        assert!(!script.is_finished() && !revoke.is_finished());
        db.execute_batch("ROLLBACK").unwrap();
        assert!(soon(revoke).await.unwrap().unwrap());
        // Nothing stops its thread, which would write its records to a folder that is gone.
        let _ = soon(script).await.unwrap();
    }
}

/// The same over HTTP: the connection closes while the script's thread is stopped, whether the
/// server has yet to answer, streams its answer, or has yet to open the call's session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_closes_the_connection_of_a_script_that_waits_for_the_store() {
    for held in [
        "tools/call",
        "streamed",
        "initialize",
        "notifications/initialized",
    ] {
        let (heard, mut on) = tokio::sync::mpsc::unbounded_channel();
        let holding = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hold = Arc::clone(&holding);
        let port = listen(move |asked, mut stream| {
            use std::io::{Read as _, Write as _};
            let method = asked["method"].as_str().unwrap().to_owned();
            if method == "notifications/cancelled" {
                heard.send("cancelled").unwrap();
            }
            let waits = method == held || held == "streamed" && method == "tools/call";
            if !(waits && hold.load(std::sync::atomic::Ordering::SeqCst)) {
                let result = result_of(&asked);
                let body = json!({"jsonrpc": "2.0", "id": asked["id"], "result": result});
                let body = body.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                return;
            }
            if held == "streamed" {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n: open\n\n",
                );
            }
            heard.send("held").unwrap();
            // Ends once the connection is closed.
            let _ = stream.read(&mut [0]);
            heard.send("closed").unwrap();
        });
        let beside = Fixture::stdio(DIRECT, KEPT);
        let fix = Fixture::new(&format!(
            "kind = \"http\"\nurl = \"http://127.0.0.1:{port}/mcp\"\n{}",
            beside.as_route()
        ));
        fix.router.list_tools(&fix.route).await.unwrap();
        fix.router.list_tools("beside").await.unwrap();
        holding.store(true, std::sync::atomic::Ordering::SeqCst);
        let script = running_beside(&fix, &beside);
        assert_eq!(soon(on.recv()).await, Some("held"));
        beside.logs("held sibling", 1).await;
        let (db, revoke) = revoke_while_the_script_waits(&fix, &beside).await;
        let closed = tokio::time::timeout(Duration::from_secs(1), on.recv()).await;
        assert_eq!(closed, Ok(Some("closed")), "{held}: still open");
        assert!(!script.is_finished() && !revoke.is_finished(), "{held}");
        db.execute_batch("ROLLBACK").unwrap();
        assert!(soon(revoke).await.unwrap().unwrap());
        let ended = soon(script).await.unwrap();
        let unknown = matches!(&ended, Err(McpError::OutcomeUnknown(_)));
        assert_eq!(unknown, !held.contains("initialize"), "{held}: {ended:?}");
        // No cancel goes out after the revoke.
        let more = tokio::time::timeout(Duration::from_millis(300), on.recv()).await;
        assert!(more.is_err(), "{held}: {more:?}");
    }
}

/// A revoke that comes just as a server is started finds it, or the server finds the revoke.
#[tokio::test]
async fn a_server_started_as_its_route_is_revoked_is_stopped() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    let revoked = http::watch_route(&fix.route);
    http::note_route_revoked(&fix.route);
    let cfg = fix.router.config.read().await.routes[&fix.route].clone();
    let start = fix.router.stdio_pool.list_tools(&fix.route, None, &cfg);
    let refused = REVOKED.scope(revoked, start).await.unwrap_err();
    assert!(matches!(refused, McpError::RouteRevoked), "{refused}");
    assert_eq!(fix.logged("start"), 0);
}

/// Also once its login is cleared, and before it clears what was pinned since.
#[tokio::test]
async fn a_process_that_ends_waits_for_all_of_a_revoke() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    let db = rusqlite::Connection::open(fix.root.join("state.db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (router, route) = (Arc::clone(&fix.router), fix.route.clone());
    let revoke = tokio::spawn(async move { router.revoke_route(&route).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The second cut needs this.
    let catalog = fix.router.catalog.lock().await;
    db.execute_batch("ROLLBACK").unwrap();
    assert!(!revoking::all_stored(Duration::from_secs(1)).await);
    assert!(!revoke.is_finished());
    drop(catalog);
    soon(revoke).await.unwrap().unwrap();
}

/// A server started for one call is in no pool, and is stopped all the same.
#[tokio::test]
async fn revoke_kills_on_demand_child() {
    let fix = Fixture::stdio(DIRECT, ON_DEMAND);
    fix.hold("running");
    let running = fix.call(&fix.session(), "running");
    fix.logs("held running", 1).await;
    assert!(fix.revoke().await, "revoke said it changed nothing");
    outcome_unknown(running).await;
    assert!(fix.stops().await, "the server still runs");
}

/// The server a launcher started stops with the launcher.
#[tokio::test]
async fn revoke_kills_npx_grandchild() {
    for lifecycle in [KEPT, ON_DEMAND] {
        let fix = Fixture::stdio(LAUNCHED, lifecycle);
        fix.hold("running");
        let running = fix.call(&fix.session(), "running");
        fix.logs("held running", 1).await;
        fix.revoke().await;
        outcome_unknown(running).await;
        assert!(fix.stops().await, "the server outlived its launcher");
    }
}

/// The lease channel closes with its server, even for a helper that left the server's group. That
/// helper is not killed: it logs the end.
#[tokio::test]
async fn revoke_closes_the_lease_channel() {
    let fix = Fixture::stdio(DIRECT, "lifecycle = \"keep-alive\"\nlease_channel = true\n");
    fix.hold("running");
    let running = fix.call(&fix.session(), "running");
    fix.logs("held running", 1).await;
    assert_eq!(fix.logged("channel closed"), 0);
    fix.revoke().await;
    outcome_unknown(running).await;
    fix.logs("channel closed", 1).await;
    assert!(fix.stops().await, "the server still runs");
}

/// A listing under way is dropped, and its server with it. The next one starts afresh.
#[tokio::test]
async fn revoke_ends_a_listing() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    fix.hold("tools-list");
    let (router, route) = (Arc::clone(&fix.router), fix.route.clone());
    let listing = tokio::spawn(async move { router.list_tools(&route).await });
    fix.logs("held tools-list", 1).await;
    fix.revoke().await;
    assert!(soon(listing).await.unwrap().is_err());
    assert!(fix.stops().await, "the server still runs");
    fix.let_go("tools-list");
    assert_eq!(fix.router.list_tools(&fix.route).await.unwrap().len(), 1);
}

/// An event stream being opened is dropped, and its server with it.
#[tokio::test]
async fn revoke_ends_a_stream_being_opened() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    fix.hold("server-discover");
    let (router, route, session) = (Arc::clone(&fix.router), fix.route.clone(), fix.session());
    let polled = tokio::spawn(async move {
        let params = json!({});
        router.poll_events(&route, "ping", &params, &session).await
    });
    fix.logs("held server-discover", 1).await;
    fix.revoke().await;
    assert!(soon(polled).await.unwrap().is_err());
    assert!(fix.stops().await, "the server still runs");
    assert_eq!(fix.logged("start"), 1);
}

/// A revoke cuts a running HTTP call and drops the login; a new login serves calls again.
#[tokio::test]
async fn route_works_after_revoke_and_login() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let arrived = Arc::clone(&calls);
    let port = serve(move |asked| {
        if asked["method"] == "tools/call" {
            arrived.fetch_add(1, Ordering::SeqCst);
        }
        if asked["params"]["arguments"]["name"] == "running" {
            // Never answered: its caller is long gone.
            std::thread::sleep(Duration::from_secs(60));
        }
        (result_of(asked), None)
    });
    let url = format!("http://127.0.0.1:{port}/mcp");
    let fix = Fixture::new(&format!("kind = \"oauth2\"\nurl = \"{url}\"\n"));
    fix.log_in(&url);
    let session = fix.session();
    let running = fix.call(&session, "running");
    soon(async {
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(fix.revoke().await);
    outcome_unknown(running).await;

    let refused = soon(fix.call(&session, "after")).await.unwrap();
    let wanted = matches!(
        refused,
        Err(McpError::Custody(CustodyError::AuthRequired { .. }))
    );
    assert!(wanted, "{refused:?}");
    fix.log_in(&url);
    answered(fix.call(&session, "again")).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// A stdio route needs no login: a call made after the revoke starts its server again.
#[tokio::test]
async fn a_call_after_the_revoke_starts_the_server_again() {
    let fix = Fixture::stdio(DIRECT, KEPT);
    let session = fix.session();
    answered(fix.call(&session, "first")).await;
    assert!(fix.revoke().await);
    answered(fix.call(&session, "second")).await;
    assert_eq!(fix.logged("start"), 2);
}

/// A call that waits for approval is refused by the revoke itself. An approval given after it
/// neither starts the server nor sends the call, also when the tool list is due to be read again.
#[tokio::test]
async fn an_approval_after_the_revoke_starts_nothing() {
    let fix = Fixture::stdio(
        DIRECT,
        "lifecycle = \"keep-alive\"\ngate_tools = [\"ping\"]\n",
    );
    let waiting = fix.call(&fix.session(), "waiting");
    let store = Store::open(&fix.root.join("state.db")).unwrap();
    let gate = soon(async {
        loop {
            if let Some(gate) = store.list_pending_gates(now_unix_ms(), 9).unwrap().pop() {
                return gate.id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    fix.router.refresh_catalog(&fix.route).await;
    assert!(fix.revoke().await, "revoke said it changed nothing");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let owner = fix.router.owner_id;
    let decided = store.decide_gate(gate, true, owner, now_unix_ms()).unwrap();
    not_sent(waiting).await;
    assert_eq!(fix.logged("start"), 1, "the server was started again");
    assert_eq!(fix.logged("call waiting"), 0);
    assert!(!decided, "the revoked call could still be approved");
}

/// A task row that cannot be read fails the revoke, which still removes the login.
#[tokio::test]
async fn a_revoke_that_cannot_read_the_tasks_still_removes_the_login() {
    let fix = Fixture::new("kind = \"oauth2\"\nurl = \"http://127.0.0.1:1/mcp\"\n");
    fix.log_in("http://127.0.0.1:1/mcp");
    let store = Store::open(&fix.root.join("state.db")).unwrap();
    store.cancel_route_tasks(&fix.route, 0).unwrap();
    let raw = rusqlite::Connection::open(fix.root.join("state.db")).unwrap();
    let row = rusqlite::params![
        b"short",
        "other",
        "t",
        "{}",
        rusqlite::types::Null,
        0,
        0,
        rusqlite::types::Null,
        rusqlite::types::Null
    ];
    raw.execute(crate::store::queries::INSERT_TASK, row)
        .unwrap();
    let account = store.get_account(fix.router.owner_id, &fix.route);
    let account = account.unwrap().unwrap().id;
    assert!(store.get_secret(account).unwrap().is_some());

    assert!(fix.router.revoke_route(&fix.route).await.is_err());
    assert!(store.get_secret(account).unwrap().is_none());
}

/// Approved later, it would list the tools again at the old URL, with the login stored for the new.
#[tokio::test]
async fn a_waiting_call_ends_once_its_route_has_another_url() {
    ends_a_waiting_call(|config| config.replace("/mcp", "/new")).await;
}

/// The route may come back with another URL before the call is approved.
#[tokio::test]
async fn a_waiting_call_ends_once_its_route_is_gone() {
    ends_a_waiting_call(|_| String::new()).await;
}

async fn ends_a_waiting_call(change: impl Fn(&str) -> String) {
    let port = serve(|asked| (result_of(asked), None));
    let url = format!("http://127.0.0.1:{port}/mcp");
    let settings = format!("kind = \"http\"\nurl = \"{url}\"\ngate_tools = [\"ping\"]\n");
    let fix = Fixture::new(&settings);
    let waiting = fix.call(&fix.session(), "waiting");
    let store = Store::open(&fix.root.join("state.db")).unwrap();
    let gates = || store.list_pending_gates(now_unix_ms(), 9).unwrap().len();
    soon(async {
        while gates() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    fix.router.reload_config().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !waiting.is_finished(),
        "a reload that moves nothing ended it"
    );
    let file = &fix.router.paths.config_file;
    let config = std::fs::read_to_string(file).unwrap();
    std::fs::write(file, change(&config)).unwrap();
    fix.router.reload_config().await.unwrap();
    not_sent(waiting).await;
    assert_eq!(gates(), 0, "it could still be approved");
}

/// A reload that read the file before another one must not put the old config back after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_config_saved_last_is_the_one_in_use() {
    let fix = Fixture::new("kind = \"http\"\nurl = \"http://127.0.0.1:1/0\"\n");
    let file = &fix.router.paths.config_file;
    let first = std::fs::read_to_string(file).unwrap();
    for n in 1..=100 {
        let reload = || {
            let router = Arc::clone(&fix.router);
            tokio::spawn(async move { router.reload_config().await })
        };
        let earlier = [reload(), reload(), reload()];
        let url = format!("http://127.0.0.1:1/{n}");
        let next = file.with_extension("next");
        std::fs::write(&next, first.replace("http://127.0.0.1:1/0", &url)).unwrap();
        std::fs::rename(&next, file).unwrap();
        fix.router.reload_config().await.unwrap();
        for reload in earlier {
            reload.await.unwrap().unwrap();
        }
        let now = fix.router.config.read().await;
        assert_eq!(now.routes[&fix.route].url.as_ref(), Some(&url));
    }
}

/// The route ends, and the next login is stored, while one step of the call reads the store. It is
/// cut only at its next step, so the login read is not used.
#[tokio::test]
async fn a_login_read_after_the_route_ended_is_not_sent() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let port = serve(move |asked| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (result_of(asked), None)
    });
    let url = format!("http://127.0.0.1:{port}/mcp");
    let fix = Fixture::new(&format!("kind = \"oauth2\"\nurl = \"{url}\"\n"));
    let (cfg, _, watched) = fix.router.route_snapshot(&fix.route, None).await.unwrap();
    let router = &fix.router;
    let listed = unless_revoked(watched, async {
        http::note_route_revoked(&fix.route);
        fix.log_in(&url);
        let (db, key) = (&router.paths.db_file, &router.master_key);
        let client = &router.http_client;
        client
            .list_tools(db, key, router.owner_id, &fix.route, &cfg)
            .await
    });
    let listed = soon(listed).await;
    assert!(
        matches!(listed, Some(Err(McpError::RouteRevoked))),
        "{listed:?}"
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
}
