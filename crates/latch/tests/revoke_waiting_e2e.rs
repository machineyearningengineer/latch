//! A daemon waiting for its store still hears a revoke, on however few threads it runs (#287).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch::config::{RouteConfig, StatePaths, UserConfig};
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::load_or_create_master_key;
use latch::daemon::ipc::{CtlRequest, CtlResponse, DataRequest, DataResponse, send_ctl, send_data};
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

#[path = "support/held_store.rs"]
mod held_store;
#[path = "support/serve_env.rs"]
mod serve_env;
use held_store::{
    Daemon, Held, SOON, config, ends, is_revoked, lease_request, mint, mint_as, stream,
};
use serve_env::{Env, Serve};

/// What the upstream server was asked by anyone who came with the login.
type Asked = Arc<Mutex<Vec<String>>>;

/// An MCP server whose one tool is `send`.
fn mcp_server() -> (String, Asked) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let asked = Asked::default();
    let seen = Arc::clone(&asked);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (stream, seen) = (stream.unwrap(), Arc::clone(&seen));
            std::thread::spawn(move || answer(stream, &seen));
        }
    });
    (url, asked)
}

fn answer(mut stream: std::net::TcpStream, seen: &Asked) {
    let mut read = BufReader::new(stream.try_clone().unwrap());
    loop {
        let (mut length, mut login) = (0, false);
        loop {
            let mut line = String::new();
            if read.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let line = line.trim().to_ascii_lowercase();
            if line.is_empty() {
                break;
            }
            if let Some(n) = line.strip_prefix("content-length:") {
                length = n.trim().parse().unwrap();
            }
            login |= line == "authorization: bearer the-login";
        }
        let mut body = vec![0; length];
        read.read_exact(&mut body).unwrap();
        let asked: Value = serde_json::from_slice(&body).unwrap_or_default();
        let method = asked["method"].as_str().unwrap_or_default();
        if login {
            seen.lock().unwrap().push(method.to_owned());
        }
        let result = match method {
            "initialize" => json!({"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}),
            "tools/list" => json!({"tools": [{"name": "send",
                "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}}]}),
            _ => json!({"content": [{"type": "text", "text": "sent"}], "isError": false}),
        };
        let (status, body) = if asked["id"].is_null() {
            ("202 Accepted", String::new())
        } else {
            let reply = json!({"jsonrpc": "2.0", "id": asked["id"], "result": result});
            ("200 OK", reply.to_string())
        };
        let length = body.len();
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
        );
        let _ = stream.write_all((head + &body).as_bytes());
    }
}

/// A daemon that runs on this many threads, with the MCP routes `tools` and `login`.
struct Few {
    _daemon: Daemon,
    env: Arc<Env>,
    paths: StatePaths,
    server: String,
    asked: Asked,
}

impl Few {
    async fn start(threads: usize) -> Self {
        let env = Env::new();
        let paths = StatePaths::from_root(env.state.clone(), Some(env.key.clone()));
        config(&paths);
        let (server, asked) = mcp_server();
        let mut config = UserConfig::load(&paths.config_file).unwrap();
        for (name, kind) in [("tools", "http"), ("login", "oauth2")] {
            let route = json!({"kind": kind, "url": server});
            let route: RouteConfig = serde_json::from_value(route).unwrap();
            config.routes.insert(name.to_owned(), route);
        }
        config.save(&paths.config_file).unwrap();
        let mut daemon = env.cmd();
        daemon.args(["up", "--foreground"]).stderr(Stdio::null());
        daemon.env("LATCH_HTTP_PORT", "0");
        daemon.env("TOKIO_WORKER_THREADS", threads.to_string());
        let daemon = Daemon(daemon.spawn().unwrap());
        let start = Instant::now();
        while send_ctl(&paths.ctl_sock, &CtlRequest::Ping).await.is_err() {
            assert!(start.elapsed() < Duration::from_secs(40));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            _daemon: daemon,
            env: Arc::new(env),
            paths,
            server,
            asked,
        }
    }

    fn ctl(&self, request: CtlRequest) -> JoinHandle<CtlResponse> {
        let sock = self.paths.ctl_sock.clone();
        tokio::spawn(async move { send_ctl(&sock, &request).await.unwrap() })
    }

    fn revoke(&self, target: &str) -> JoinHandle<CtlResponse> {
        let target = target.to_owned();
        self.ctl(CtlRequest::Revoke { target })
    }

    fn data(&self, request: DataRequest) -> JoinHandle<DataResponse> {
        let sock = self.paths.data_sock.clone();
        tokio::spawn(async move { send_data(&sock, &request).await.unwrap() })
    }

    fn call(&self, route: &str) -> JoinHandle<DataResponse> {
        self.data(DataRequest::CallTool {
            selection: None,
            listed_as: None,
            acp_session: None,
            route: route.to_owned(),
            tool: "send".to_owned(),
            arguments: json!({}),
        })
    }

    fn log_in(&self) {
        let key = load_or_create_master_key(&self.paths.root, Some(&self.env.key)).unwrap();
        let mut store = Store::open(&self.paths.db_file).unwrap();
        let account = store.upsert_account(&UpsertAccount {
            owner_id: store.ensure_local_owner(1).unwrap(),
            route_key: "login",
            kind: "oauth2",
            destination_origin: &self.server,
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: 1,
        });
        let account = account.unwrap().id;
        let login = OAuthTokenSet {
            access_token: "the-login".to_owned(),
            refresh_token: None,
            expires_at_ms: None,
            token_type: "Bearer".to_owned(),
            scope: None,
            client_id: "cid".to_owned(),
            client_secret: None,
            token_endpoint: format!("{}/token", self.server),
            token_endpoint_auth_method: "none".to_owned(),
            issuer: self.server.clone(),
            resource: None,
        };
        let sealed = key.seal(&account, &serde_json::to_vec(&login).unwrap());
        let stored = store.put_or_cas_secret(account, None, &sealed.unwrap(), 1);
        stored.unwrap().stored().unwrap();
    }

    /// Asks for what needs the store, of the lease at `url` if it is asked of one. What this
    /// returns ends with the answer: true if it is what it would be with the store free.
    fn ask(&self, what: Needs, url: &str, n: usize) -> JoinHandle<bool> {
        let get = |path: &str| {
            let url = format!("{}{path}", url.strip_suffix('x').unwrap());
            tokio::spawn(async move { reqwest::get(url).await.unwrap().status() })
        };
        match what {
            Needs::Gate => {
                let refused = get(&format!("gated/{n}"));
                tokio::spawn(async { refused.await.unwrap() == 403 })
            }
            Needs::BudgetAndStatus => {
                let (refused, sock) = (get("y"), self.paths.data_sock.clone());
                tokio::spawn(async move {
                    // Once the request waits, with what it takes from the lease held.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let top = send_data(&sock, &DataRequest::Top).await.unwrap();
                    let refused = refused.await.unwrap() == 403;
                    refused && matches!(top, DataResponse::Top { .. })
                })
            }
            Needs::Call => {
                let call = self.call("tools");
                tokio::spawn(async {
                    matches!(call.await.unwrap(), DataResponse::CallResult { .. })
                })
            }
            Needs::Script => {
                let script = self.data(DataRequest::EvalLuau {
                    script: "return latch.call('tools__send', {})".to_owned(),
                    allowed_routes: None,
                    blocked_tools: Vec::new(),
                    seen: std::collections::BTreeMap::new(),
                    acp_session: None,
                });
                tokio::spawn(async {
                    matches!(script.await.unwrap(), DataResponse::EvalResult { .. })
                })
            }
            Needs::Session => {
                let env = Arc::clone(&self.env);
                tokio::task::spawn_blocking(move || {
                    let mut serve = Serve::spawn(&env, "");
                    let call = json!({"name": "tools__send", "arguments": {}});
                    let said = serve.modern("tools/call", call).to_string();
                    serve.close();
                    said.contains("sent")
                })
            }
            Needs::Lease => {
                let lease = self.ctl(lease_request());
                tokio::spawn(async {
                    matches!(lease.await.unwrap(), CtlResponse::LeaseMinted { .. })
                })
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Needs {
    Gate,
    BudgetAndStatus,
    Call,
    Script,
    Session,
    Lease,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_waits_for_its_store_still_hears_a_revoke() {
    use Needs::{BudgetAndStatus, Call, Gate, Lease, Script, Session};
    for threads in [1, 2] {
        let few = Few::start(threads).await;
        for what in [Gate, BudgetAndStatus, Call, Script, Session, Lease] {
            let mut asked = lease_request();
            if let CtlRequest::MintLease {
                gate_paths,
                budget_micros,
                ..
            } = &mut asked
            {
                *gate_paths = vec!["GET /gated".to_owned()];
                *budget_micros = matches!(what, BudgetAndStatus).then_some(1_000_000);
            }
            let (lease, id, url) = mint_as(&few.paths, &asked).await;
            let open = stream(&url).await;
            let held = Held::new(&few.paths.db_file);
            // More than would keep each thread waiting.
            let waiting: Vec<_> = (0..2 * threads).map(|n| few.ask(what, &url, n)).collect();
            tokio::time::sleep(Duration::from_millis(500)).await;
            let start = Instant::now();
            let revoke = few.revoke(&id);
            let took = ends(open).await - start;
            let gates = if matches!(what, Gate) { 2 * threads } else { 0 };
            let what = format!("{what:?} on {threads}");
            assert!(took < Duration::from_secs(1), "{what} took {took:?}");
            assert!(waiting.iter().all(|asked| !asked.is_finished()), "{what}");
            assert!(!is_revoked(&few.paths.db_file, lease));
            drop(held);
            let said = revoke.await.unwrap();
            assert!(matches!(said, CtlResponse::Ok { .. }), "{said:?}");
            assert!(is_revoked(&few.paths.db_file, lease));
            // One that is approved after all is still refused.
            let gates = few.env.wait_pending(gates);
            let store = Store::open(&few.paths.db_file).unwrap();
            let owner = store.ensure_local_owner(1).unwrap();
            for gate in gates {
                assert!(store.decide_gate(gate.id, true, owner, 1).unwrap());
            }
            for asked in waiting {
                let answer = tokio::time::timeout(SOON, asked).await;
                assert!(answer.is_ok_and(Result::unwrap), "{what}: no answer");
            }
        }
    }
}

/// Calls that wait for the store when a revoke of their route's login comes, and calls made while
/// that revoke waits for it: the login is still there, and none is sent with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_call_leaves_with_a_login_that_is_being_revoked() {
    for (threads, calls_first) in [(1, true), (1, false), (4, true), (4, false)] {
        let few = Few::start(threads).await;
        let (_, _, url) = mint(&few.paths).await;
        few.log_in();
        let sent = few.call("login").await.unwrap();
        assert!(matches!(sent, DataResponse::CallResult { .. }), "{sent:?}");
        let asked = std::mem::take(&mut *few.asked.lock().unwrap());
        assert!(asked.contains(&"tools/call".to_owned()), "{asked:?}");

        let held = Held::new(&few.paths.db_file);
        let call = || (0..44).map(|_| few.call("login")).collect::<Vec<_>>();
        let pause = || tokio::time::sleep(Duration::from_millis(500));
        let mut calls = Vec::new();
        if calls_first {
            calls = call();
            pause().await;
        }
        let revoke = few.revoke("login");
        pause().await;
        if !calls_first {
            calls = call();
            pause().await;
        }
        assert!(!revoke.is_finished());
        drop(held);
        let said = revoke.await.unwrap();
        assert!(matches!(said, CtlResponse::Ok { .. }), "{said:?}");
        for call in calls {
            let answer = tokio::time::timeout(Duration::from_secs(10), call).await;
            let answer = answer.expect("no answer").unwrap();
            assert!(matches!(answer, DataResponse::Error { .. }), "{answer:?}");
        }
        let asked = few.asked.lock().unwrap().clone();
        assert!(asked.is_empty(), "sent after the revoke: {asked:?}");
        // Another route's leases are not touched.
        stream(&url).await.abort();
    }
}
