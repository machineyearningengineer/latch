//! A pooled stdio child's exchanges when calls are dropped halfway.

use std::time::Duration;

use super::*;
use crate::config::StatePaths;
use crate::custody::crypto::MasterKey;
use crate::pipe::mcp::McpRouter;

/// A child that answers each request in order; it answers a request whose `size` argument is
/// set with a reply that long, which it writes before reading anything more.
const SEQUENTIAL: &str = r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None:
        continue
    if msg["method"] == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
    else:
        size = ((msg.get("params") or {}).get("arguments") or {}).get("size", 0)
        res = {"content": [{"type": "text", "text": "x" * size}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
    sys.stdout.flush()
"#;

async fn sequential_child() -> (StdioProcess, std::path::PathBuf) {
    child(SEQUENTIAL, &Arc::default()).await
}

async fn child(
    program: &str,
    ring: &Arc<Mutex<VecDeque<String>>>,
) -> (StdioProcess, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("latch-stdio-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("seq.py");
    std::fs::write(&script, program).unwrap();
    let cfg: RouteConfig = serde_json::from_value(json!({
        "kind": "stdio",
        "command": "python3",
        "args": [script.display().to_string()],
        "silence_secs": 20,
    }))
    .unwrap();
    let proc = StdioProcess::spawn_and_init(
        "seq",
        &cfg,
        Asker::nobody(),
        (true, &revoke::Running::default()),
        Arc::clone(ring),
    )
    .await
    .unwrap();
    (proc, dir)
}

/// A call dropped while the child writes its long reply leaves the child blocked on a full
/// stdout. The next call's long request is still written, because its reply is read meanwhile:
/// neither side waits on the other.
#[tokio::test]
async fn a_long_reply_left_unread_never_blocks_the_next_call() {
    let (mut proc, dir) = sequential_child().await;
    let big = 4 << 20;
    let args = json!({"name": "t", "arguments": {"size": big}});
    let (id, line) = proc.frame("tools/call", Some(args)).unwrap();
    // The first call is dropped as soon as it was sent, its long reply unread.
    proc.stdin.write(line, None, None).await.unwrap();
    let _ = id;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let padding = "y".repeat(big);
    let args = json!({"name": "t", "arguments": {"pad": padding}});
    let (id, line) = proc.frame("tools/call", Some(args)).unwrap();
    let reply = tokio::time::timeout(
        Duration::from_secs(15),
        proc.exchange(id, line, "tools/call", None, None),
    )
    .await
    .expect("the call and the unread reply blocked each other")
    .unwrap();
    assert!(reply["content"].is_array(), "{reply}");
    let _ = proc.child.kill().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// A child that answers `initialize`, then reads nothing for three seconds, then logs
/// every line it reads to the file named by its first argument.
const LATE_READER: &str = r#"
import json, sys, time
msg = json.loads(sys.stdin.readline())
res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
sys.stdout.flush()
time.sleep(3)
with open(sys.argv[1], "a") as log:
    for line in sys.stdin:
        log.write(json.loads(line).get("method", "?") + "\n")
        log.flush()
"#;

/// A call whose read fails, here on silence, while its line still waits for room is never
/// written once the child reads again.
#[tokio::test]
async fn a_call_that_went_silent_before_it_was_written_never_leaves() {
    let dir = std::env::temp_dir().join(format!("latch-stdio-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let (script, log) = (dir.join("late.py"), dir.join("read.log"));
    std::fs::write(&script, LATE_READER).unwrap();
    let cfg: RouteConfig = serde_json::from_value(json!({
        "kind": "stdio",
        "command": "python3",
        "args": [script.display().to_string(), log.display().to_string()],
        "silence_secs": 20,
    }))
    .unwrap();
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let mut proc = StdioProcess::spawn_and_init(
        "late",
        &cfg,
        Asker::nobody(),
        (true, &revoke::Running::default()),
        ring,
    )
    .await
    .unwrap();
    // Short only now: a slow machine may need longer to start the child.
    proc.silence = Duration::from_secs(1);
    // A line of latch's own fills the pipe, so the call waits behind it.
    let filler = format!(
        "{{\"method\":\"filler\",\"pad\":\"{}\"}}\n",
        "z".repeat(512 << 10)
    );
    proc.stdin.queue(filler.into_bytes());
    let (id, line) = proc
        .frame("tools/call", Some(json!({"name": "t"})))
        .unwrap();
    let res = proc.exchange(id, line, "tools/call", None, None).await;
    assert!(matches!(res, Err(McpError::OutcomeUnknown(_))), "{res:?}");
    let logged = || std::fs::read_to_string(&log).unwrap_or_default();
    for _ in 0..200 {
        if logged().contains("filler") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Time for the call to follow the line it waited behind.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let read = logged();
    assert!(
        !read.contains("tools/call"),
        "the call left after its read failed: {read}"
    );
    assert!(read.contains("filler"), "{read}");
    let _ = proc.child.kill().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// A child that answers `initialize`, then, reading nothing more, keeps answering requests it
/// was never sent.
const EARLY_REPLIER: &str = r#"
import json, sys, time
msg = json.loads(sys.stdin.readline())
res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
sys.stdout.flush()
step = 0
while True:
    step += 1
    for n in range(1, 50):
        if sys.argv[1] == "progress":
            note = {"progressToken": n, "progress": step}
            out = {"jsonrpc": "2.0", "method": "notifications/progress", "params": note}
        else:
            out = {"jsonrpc": "2.0", "id": n, "result": {"early": True}}
        sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    time.sleep(0.2)
"#;

/// Replies to a request not yet written are passed over, and neither they nor progress on it
/// hold the call past its silence window.
#[tokio::test]
async fn replies_to_an_unsent_request_never_extend_its_silence() {
    for kind in ["reply", "progress"] {
        an_unsent_request_goes_silent(kind, false).await;
    }
}

/// A child that read part of a request and stopped, reporting progress on it, still lets the
/// call go silent: progress counts once the whole request is in.
#[tokio::test]
async fn progress_on_a_half_written_request_never_extends_its_silence() {
    an_unsent_request_goes_silent("progress", true).await;
}

async fn an_unsent_request_goes_silent(kind: &str, partial: bool) {
    let dir = std::env::temp_dir().join(format!("latch-stdio-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("early.py");
    std::fs::write(&script, EARLY_REPLIER).unwrap();
    let cfg: RouteConfig = serde_json::from_value(json!({
        "kind": "stdio",
        "command": "python3",
        "args": [script.display().to_string(), kind],
        "silence_secs": 20,
    }))
    .unwrap();
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let mut proc = StdioProcess::spawn_and_init(
        "early",
        &cfg,
        Asker::nobody(),
        (true, &revoke::Running::default()),
        ring,
    )
    .await
    .unwrap();
    proc.silence = Duration::from_secs(1);
    // The child reads nothing more: a line of latch's own fills the pipe, so the call waits;
    // or, partial, the call's own long line goes in only in part.
    let pad = "z".repeat(2 << 20);
    if !partial {
        let filler = format!(
            "{{\"method\":\"filler\",\"pad\":\"{}\"}}\n",
            &pad[..512 << 10]
        );
        proc.stdin.queue(filler.into_bytes());
    }
    let params = match partial {
        true => json!({"name": "t", "arguments": {"pad": pad}}),
        false => json!({"name": "t"}),
    };
    let (id, line) = proc.frame("tools/call", Some(params)).unwrap();
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        proc.exchange(id, line, "tools/call", None, None),
    )
    .await
    .unwrap_or_else(|_| panic!("early {kind} held the call past its silence window"));
    assert!(matches!(res, Err(McpError::OutcomeUnknown(_))), "{res:?}");
    let _ = proc.child.kill().await;
    let _ = std::fs::remove_dir_all(dir);
}

const STOPS_READING: &str = r#"
import json, sys, time
msg = json.loads(sys.stdin.readline())
ask = {"jsonrpc": "2.0", "id": "z" * (512 << 10), "method": "roots/list"}
res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
sys.stdout.write(json.dumps(ask) + "\n")
sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
sys.stdout.flush()
time.sleep(60)
"#;

/// A child that stops reading while latch's refusal of its request fills the pipe fails its
/// start within its silence window, not waiting for ever to be told it started.
#[tokio::test]
async fn a_child_that_stops_reading_fails_its_start() {
    let dir = std::env::temp_dir().join(format!("latch-stdio-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("stops.py");
    std::fs::write(&script, STOPS_READING).unwrap();
    let cfg: RouteConfig = serde_json::from_value(json!({
        "kind": "stdio",
        "command": "python3",
        "args": [script.display().to_string()],
        // The start has this long too: a slow machine may need seconds to run the child.
        "silence_secs": 5,
    }))
    .unwrap();
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let running = revoke::Running::default();
    let start =
        StdioProcess::spawn_and_init("stops", &cfg, Asker::nobody(), (true, &running), ring);
    let res = tokio::time::timeout(Duration::from_secs(20), start)
        .await
        .expect("the start waited past its silence window");
    assert!(
        matches!(res, Err(McpError::Process(ref e)) if e.contains("stopped reading before")),
        "{:?}",
        res.err()
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// The keep-alive count, which `latch top` shows, never waits for a call that is running.
#[tokio::test]
async fn a_running_call_does_not_hold_up_the_count() {
    let (proc, dir) = sequential_child().await;
    let paths = StatePaths::from_root(dir.join("state"), None);
    let router = McpRouter::new(paths, MasterKey::generate().unwrap()).unwrap();
    let pool = &router.stdio_pool;
    let cfg: RouteConfig = serde_json::from_value(json!({"kind": "stdio"})).unwrap();
    let slot = pool.slot_for("seq", None, &cfg).await;
    let mut call = slot.lock().await;
    slot.put(&mut call, proc);
    let busy = tokio::time::timeout(Duration::from_secs(5), pool.active_keepalive_count());
    assert_eq!(busy.await.expect("the count waited for the call"), 1);
    drop(call);
    assert_eq!(pool.active_keepalive_count().await, 1);
    pool.shutdown_all().await;
    assert_eq!(pool.active_keepalive_count().await, 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// A server that logs a line that is not UTF-8 as it starts, then, in each call, a line longer
/// than is kept whole and an unfinished one.
const NOISY: &str = r#"
import json, sys
def log(raw):
    sys.stderr.buffer.write(raw)
    sys.stderr.buffer.flush()
log(b"caf\xe9 open\r\n")
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None:
        continue
    if msg["method"] == "tools/call":
        log(b"y" * 70000 + b"\n")
        log(b"called")
    res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
    sys.stdout.flush()
"#;

/// Log lines that are not UTF-8 or are very long neither end the log nor close the pipe the
/// server writes it to.
#[tokio::test]
async fn a_log_line_that_is_not_text_does_not_end_the_log() {
    let ring = Arc::new(Mutex::new(VecDeque::new()));
    let (mut proc, dir) = child(NOISY, &ring).await;
    let call = proc.call_once("tools/call", Some(json!({"name": "t"})), None);
    call.await.expect("the call failed after the log line");
    drop(proc);
    for _ in 0..100 {
        if ring.lock().await.len() >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kept: Vec<String> = ring.lock().await.iter().cloned().collect();
    assert_eq!(kept.len(), 4, "{} lines kept", kept.len());
    assert_eq!(kept[0], "caf\u{fffd} open");
    assert_eq!(
        (kept[1].len(), kept[2].len()),
        (64 * 1024, 70000 - 64 * 1024)
    );
    assert_eq!(kept[3], "called");
    let _ = std::fs::remove_dir_all(dir);
}
