//! Exercise the installed binary, including a real exec and a connection kept
//! open across the first idle check. No connection to the user's daemon.
#![allow(clippy::unwrap_used)]
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::{
    fs::{DirBuilderExt, MetadataExt},
    net::UnixStream,
};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

#[path = "support/copy.rs"]
mod copy;
#[path = "support/serve_env.rs"]
mod serve_env;

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn replacement_waits_for_connection_and_execs_in_place() {
    let root = std::path::Path::new("/tmp").join(format!("la-{}", uuid::Uuid::now_v7()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let bin = root.join("latch");
    copy::binary(env!("CARGO_BIN_EXE_latch"), &bin);
    let socket = root.join("data.sock");
    let mut daemon = Daemon(
        Command::new(&bin)
            .args(["up", "--foreground"])
            .env("LATCH_HOME", &root)
            .env("LATCH_MASTER_KEY_FILE", root.join("key"))
            .env("LATCH_HTTP_PORT", "0")
            .env("LATCH_AUTO_RESTART", "1")
            .spawn()
            .unwrap(),
    );
    let wait = |ready: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(25));
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    wait(&|| socket.exists());
    let mut connection = UnixStream::connect(&socket).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    connection.write_all(b"{\"op\":\"top\"}\n").unwrap();
    let mut line = String::new();
    BufReader::new(&connection).read_line(&mut line).unwrap();
    let top: serde_json::Value = serde_json::from_str(&line).unwrap();
    let addr = top["snapshot"]["http_addr"].as_str().unwrap();
    let mut idle = std::net::TcpStream::connect(addr).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(idle, "GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
    line.clear();
    BufReader::new(&idle).read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1"));
    // The data socket handles one RPC per connection. Hold a new one
    // across the first update check, alongside the idle HTTP pool.
    drop(connection);
    let mut connection = UnixStream::connect(&socket).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let identity = |m: fs::Metadata| (m.ino(), m.ctime(), m.ctime_nsec());
    let old = identity(socket.metadata().unwrap());
    copy::binary(&bin, root.join("new"));
    fs::rename(root.join("new"), &bin).unwrap();
    std::thread::sleep(Duration::from_secs(12));
    assert_eq!(identity(socket.metadata().unwrap()), old);
    let ping = |stream: &mut UnixStream| {
        stream.write_all(b"{\"op\":\"ping\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let response: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["pid"], daemon.0.id());
        assert_eq!(response["schema"], latch::store::schema::SCHEMA_VERSION);
    };
    ping(&mut connection);
    drop(connection);
    wait(&|| socket.metadata().is_ok_and(|m| identity(m) != old));
    ping(&mut UnixStream::connect(&socket).unwrap());
    let mut ctl = UnixStream::connect(root.join("ctl.sock")).unwrap();
    ctl.write_all(b"{\"op\":\"shutdown\"}\n").unwrap();
    assert!(daemon.0.wait().unwrap().success());
    fs::remove_dir_all(root).unwrap();
}

const SLOW_TOOL: &str = r#"import json, sys, threading, time
def answer(mid, args):
    time.sleep(args["sleep"])
    with lock:
        open(sys.argv[1], "a").write("%s\n" % args["call"])
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": args["call"]}]}}), flush=True)
lock = threading.Lock()
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if method == "tools/call":
        threading.Thread(target=answer, args=(mid, msg["params"]["arguments"])).start()
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "m", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "wait", "inputSchema": {"type": "object"}}]}
    else:
        continue
    with lock:
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}), flush=True)
"#;

/// A daemon from a copy of the binary, in its own home, with that tool as `mock__wait`.
fn daemon_with_slow_tool() -> (std::path::PathBuf, Daemon) {
    let root = std::path::Path::new("/tmp").join(format!("lb-{}", uuid::Uuid::now_v7()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let (bin, log, server) = (
        root.join("latch"),
        root.join("calls"),
        root.join("server.py"),
    );
    copy::binary(env!("CARGO_BIN_EXE_latch"), &bin);
    fs::write(&server, SLOW_TOOL).unwrap();
    fs::write(
        root.join("config.toml"),
        format!(
            "[routes.mock]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [{server:?}, {log:?}]\nlifecycle = \"keep-alive\"\n"
        ),
    )
    .unwrap();
    let daemon = Daemon(
        Command::new(&bin)
            .args(["up", "--foreground"])
            .env("LATCH_HOME", &root)
            .env("LATCH_MASTER_KEY_FILE", root.join("key"))
            .env("LATCH_HTTP_PORT", "0")
            .env("LATCH_AUTO_RESTART", "1")
            .spawn()
            .unwrap(),
    );
    (root, daemon)
}

fn slow_call(name: &str, sleep: f64) -> latch::daemon::ipc::DataRequest {
    latch::daemon::ipc::DataRequest::CallTool {
        listed_as: None,
        route: "mock".into(),
        tool: "wait".into(),
        arguments: serde_json::json!({"call": name, "sleep": sleep}),
        acp_session: None,
        selection: None,
    }
}

/// Agents that never leave the daemon idle: it switches builds anyway, and every call runs once
/// and gets its own answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_daemon_is_replaced_without_losing_a_call() {
    use latch::daemon::ipc::{DataResponse, send_data};
    use latch::daemon::session_client::DaemonSession;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (root, mut daemon) = daemon_with_slow_tool();
    let (bin, log) = (root.join("latch"), root.join("calls"));
    let socket = root.join("data.sock");
    let bound = |old: Option<(u64, i64)>| {
        let socket = socket.clone();
        async move {
            let start = Instant::now();
            loop {
                let now = socket.metadata().ok().map(|m| (m.ino(), m.ctime_nsec()));
                if now.is_some() && now != old {
                    return now;
                }
                assert!(start.elapsed() < Duration::from_secs(40), "not replaced");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    let old = bound(None).await;

    let answered = |name: &str, reply: DataResponse| match reply {
        DataResponse::CallResult { result } => assert_eq!(result.content[0]["text"], name),
        other => unreachable!("{name}: {other:?}"),
    };
    let session = Arc::new(
        DaemonSession::open(socket.clone(), None, None)
            .await
            .unwrap(),
    );
    answered(
        "first",
        session.request(slow_call("first", 0.0)).await.unwrap(),
    );
    let (stop, made) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(1)),
    );
    // Four callers on one session and two that connect per call, each always waiting for a call.
    let callers = (0..6u32)
        .map(|n| {
            let (session, socket) = (Arc::clone(&session), socket.clone());
            let (stop, made) = (Arc::clone(&stop), Arc::clone(&made));
            tokio::spawn(async move {
                for i in 0.. {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let name = format!("{n}-{i}");
                    let request = slow_call(&name, 0.5 + f64::from(n) / 10.0);
                    made.fetch_add(1, Ordering::SeqCst);
                    let reply = if n < 4 {
                        session.request(request).await
                    } else {
                        send_data(&socket, &request).await
                    };
                    answered(&name, reply.unwrap());
                }
            })
        })
        .collect::<Vec<_>>();
    copy::binary(&bin, root.join("new"));
    fs::rename(root.join("new"), &bin).unwrap();
    bound(old).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.store(true, Ordering::SeqCst);
    for caller in callers {
        caller.await.unwrap();
    }
    let mut ran: Vec<String> = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let calls = ran.len();
    ran.sort();
    ran.dedup();
    assert_eq!(ran.len(), calls, "a call ran twice");
    assert_eq!(calls, made.load(Ordering::SeqCst), "a call never ran");

    drop(session);
    let mut ctl = UnixStream::connect(root.join("ctl.sock")).unwrap();
    ctl.write_all(b"{\"op\":\"shutdown\"}\n").unwrap();
    assert!(daemon.0.wait().unwrap().success());
    fs::remove_dir_all(root).unwrap();
}

/// While the updater holds new requests back for a long call, a revoke still goes through: it may
/// be what ends that call.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoke_does_not_wait_for_an_update() {
    use latch::daemon::ipc::{CtlRequest, DataRequest, send_ctl, send_data};

    let (root, mut daemon) = daemon_with_slow_tool();
    let socket = root.join("data.sock");
    let start = Instant::now();
    while send_data(&socket, &DataRequest::Ping).await.is_err() {
        assert!(start.elapsed() < Duration::from_secs(40));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    copy::binary(root.join("latch"), root.join("new"));
    fs::rename(root.join("new"), root.join("latch")).unwrap();
    let long = tokio::spawn({
        let socket = socket.clone();
        async move { send_data(&socket, &slow_call("long", 25.0)).await }
    });
    // The updater first looks after ten seconds: a ping slower than one before that is not held.
    tokio::time::sleep_until((start + Duration::from_secs(10)).into()).await;
    let mut held = false;
    while !held {
        assert!(!long.is_finished(), "new requests were never held back");
        let ping = tokio::spawn({
            let socket = socket.clone();
            async move { send_data(&socket, &DataRequest::Ping).await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        held = !ping.is_finished();
        if held {
            let asked = Instant::now();
            let target = uuid::Uuid::now_v7().to_string();
            let revoked = send_ctl(&root.join("ctl.sock"), &CtlRequest::Revoke { target }).await;
            assert!(revoked.is_ok(), "{revoked:?}");
            // Were it held back too, it would wait out the rest of the five seconds.
            assert!(asked.elapsed() < Duration::from_secs(2));
            // Answered by now, the ping was only slow: look again.
            held = !ping.is_finished();
        }
        ping.await.unwrap().unwrap();
    }
    long.await.unwrap().unwrap();

    let mut ctl = UnixStream::connect(root.join("ctl.sock")).unwrap();
    ctl.write_all(b"{\"op\":\"shutdown\"}\n").unwrap();
    assert!(daemon.0.wait().unwrap().success());
    fs::remove_dir_all(root).unwrap();
}

/// An approved task runs with no request or gate open. The daemon is replaced after it.
#[test]
fn an_approved_task_finishes_before_the_daemon_is_replaced() {
    let mut env = serve_env::Env::new();
    let bin = env.tmp.join("latch");
    copy::binary(env.bin, &bin);
    env.bin = Box::leak(bin.display().to_string().into_boxed_str());
    env.up_with_gated_tool();
    let socket = env.state.join("data.sock");
    let identity = || socket.metadata().ok().map(|m| (m.ino(), m.ctime_nsec()));
    let old = identity();
    let mut serve = serve_env::Serve::spawn(&env, "");
    // Longer than the updater takes to look, and a stopping daemon to give up on its servers.
    let call = serve.modern(
        "tools/call",
        serde_json::json!({"name": "mock__write_thing", "arguments": {"input": {"sleep": 28}}}),
    );
    let task = call["result"]["taskId"].as_str().unwrap().to_owned();
    let gate = uuid::Uuid::from_bytes(env.wait_pending(1).remove(0).id).to_string();
    let approve = env.run(&["approve", &gate, "--yes"]);
    assert!(approve.status.success(), "{approve:?}");
    copy::binary(&bin, env.tmp.join("new"));
    fs::rename(env.tmp.join("new"), &bin).unwrap();
    let start = Instant::now();
    let done = loop {
        let task = serve.task(&task);
        if task["status"] != "working" {
            break task;
        }
        assert!(start.elapsed() < Duration::from_secs(40));
        std::thread::sleep(Duration::from_millis(500));
    };
    let text = done["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("wrote:"), "{done}");
    while identity().is_none_or(|now| Some(now) == old) {
        assert!(start.elapsed() < Duration::from_secs(60), "not replaced");
        std::thread::sleep(Duration::from_millis(100));
    }
}
