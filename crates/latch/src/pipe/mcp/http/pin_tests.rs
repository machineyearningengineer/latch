#![allow(clippy::unwrap_used)]
//! How calls share a route's upstream session, and which session stays pinned.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::pipe::mcp::McpRouter;
use crate::store::Store;

/// Serves MCP over HTTP. `answer` gives each request's result and its `Mcp-Session-Id`, if any.
pub(in crate::pipe::mcp) fn serve(
    answer: impl Fn(&Value) -> (Value, Option<&'static str>) + Send + Sync + 'static,
) -> u16 {
    listen(move |asked, mut stream| {
        let (result, session) = answer(&asked);
        let session = session.map_or(String::new(), |s| format!("mcp-session-id: {s}\r\n"));
        let body = json!({"jsonrpc": "2.0", "id": asked["id"], "result": result});
        let body = body.to_string();
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n{session}\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
    })
}

/// Gives each HTTP request's message to `answer`, on a thread of its own, with its connection.
pub(in crate::pipe::mcp) fn listen(
    answer: impl Fn(Value, std::net::TcpStream) + Send + Sync + 'static,
) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (stream, answer) = (stream.unwrap(), Arc::clone(&answer));
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut len = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                answer(serde_json::from_slice(&body).unwrap(), stream);
            });
        }
    });
    port
}

pub(in crate::pipe::mcp) fn result_of(asked: &Value) -> Value {
    match asked["method"].as_str() {
        Some("initialize") => json!({"protocolVersion": "2025-11-25", "capabilities": {},
            "serverInfo": {"name": "s", "version": "1"}}),
        Some("tools/list") => {
            json!({"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]})
        }
        _ => json!({"content": []}),
    }
}

fn router(root: &std::path::Path, port: u16) -> Arc<McpRouter> {
    let paths = StatePaths::from_root(root.to_owned(), None);
    route_to(root, "web", port);
    McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap()
}

fn route_to(root: &std::path::Path, route: &str, port: u16) {
    let paths = StatePaths::from_root(root.to_owned(), None);
    paths.ensure_dirs().unwrap();
    let route =
        format!("[routes.{route}]\nkind = \"http\"\nurl = \"http://127.0.0.1:{port}/mcp\"\n");
    std::fs::write(&paths.config_file, route).unwrap();
}

/// A name that gets another URL, however that came about, never takes the session there: the new
/// server is asked for one of its own.
#[tokio::test]
async fn a_session_stays_with_the_url_it_was_opened_at() {
    let server = |session: &'static str| {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let port = serve(move |message| {
            let method = message["method"].as_str().unwrap().to_owned();
            seen.lock().unwrap().push(method);
            (result_of(message), Some(session))
        });
        (port, asked)
    };
    for restarted in [false, true] {
        let ((old, _), (new, asked)) = (server("old"), server("new"));
        let tmp = tempfile::tempdir().unwrap();
        // Of its own: a route's revokes count for all of this process.
        route_to(tmp.path(), "moved", old);
        let open = || {
            let paths = StatePaths::from_root(tmp.path().to_owned(), None);
            McpRouter::new(paths, MasterKey::from_bytes([7; 32])).unwrap()
        };
        let mut router = open();
        let call = |router: Arc<McpRouter>| async move {
            let called = router.call_with_context("moved", "ping", json!({}), None, None);
            called.await.unwrap();
        };
        call(Arc::clone(&router)).await;
        route_to(tmp.path(), "moved", new);
        if restarted {
            router = open();
        } else {
            router.reload_config().await.unwrap();
        }
        call(router).await;
        let asked = asked.lock().unwrap();
        assert_eq!(asked[0], "initialize", "restarted={restarted}: {asked:?}");
        let store = Store::open(&tmp.path().join("state.db")).unwrap();
        let pinned = store.get_upstream_session("moved", "default").unwrap();
        assert_eq!(pinned.unwrap().session_id, "new");
    }
}

/// Once a server has answered `initialize` without a session, calls open theirs side by side.
#[tokio::test]
async fn a_stateless_servers_calls_never_wait_for_each_others_initialize() {
    let opening = Arc::new(AtomicUsize::new(0));
    let (now, most) = (Arc::clone(&opening), Arc::new(AtomicUsize::new(0)));
    let seen = Arc::clone(&most);
    let port = serve(move |asked| {
        if asked["method"] == "initialize" {
            let open = now.fetch_add(1, Ordering::SeqCst) + 1;
            seen.fetch_max(open, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            now.fetch_sub(1, Ordering::SeqCst);
        }
        (result_of(asked), None)
    });
    let tmp = tempfile::tempdir().unwrap();
    let router = router(tmp.path(), port);
    let call = || router.call_with_context("web", "ping", json!({}), None, None);
    call().await.unwrap();
    most.store(0, Ordering::SeqCst);
    let (a, b, c) = tokio::join!(call(), call(), call());
    assert!(a.is_ok() && b.is_ok() && c.is_ok());
    assert_eq!(most.load(Ordering::SeqCst), 3);
}

/// A server may move a session on with any answer. One that comes late, for a session already
/// replaced, never takes the place of the newer one.
#[tokio::test]
async fn a_late_answer_never_replaces_a_newer_session() {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (arrived, slow_there) = tokio::sync::oneshot::channel();
    let slow = std::sync::Mutex::new(Some((arrived, held)));
    let port = serve(move |asked| {
        let session = match asked["params"]["arguments"]["n"].as_str() {
            Some("slow") => {
                let (arrived, held) = slow.lock().unwrap().take().unwrap();
                arrived.send(()).unwrap();
                held.recv().unwrap();
                "late"
            }
            Some(_) => "newer",
            None => "first",
        };
        (result_of(asked), Some(session))
    });
    let tmp = tempfile::tempdir().unwrap();
    let router = router(tmp.path(), port);
    let pinned = || {
        let store = Store::open(&tmp.path().join("state.db")).unwrap();
        let row = store.get_upstream_session("web", "default").unwrap();
        row.unwrap().session_id
    };
    let call = |n: &str| router.call_with_context("web", "ping", json!({"n": n}), None, None);
    let others = async {
        slow_there.await.unwrap();
        assert_eq!(pinned(), "first");
        call("fast").await.unwrap();
        assert_eq!(pinned(), "newer");
        release.send(()).unwrap();
    };
    let (slow, ()) = tokio::join!(call("slow"), others);
    slow.unwrap();
    assert_eq!(pinned(), "newer");
}
