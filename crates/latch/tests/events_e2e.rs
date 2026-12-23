#![allow(clippy::unwrap_used)]
//! Real-binary checks of an upstream's events (PLAN L3, SEP-3415): listed, polled and streamed
//! through `latch mcp serve` as `<route>__<event>`, beside running calls, and picked up from
//! their cursor after a restart, with and without the daemon.

use std::io::Write;
use std::time::{Duration, Instant};

use latch_kernel::brand;
use serde_json::{Value, json};

#[path = "support/copy.rs"]
mod copy;
#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::{Env, Serve};

const NAME: &str = "relay__browser.control";
const ID: &str = "io.modelcontextprotocol/subscriptionId";

fn setup(daemon: bool) -> Env {
    setup_in(Env::new(), daemon)
}

fn setup_in(env: Env, daemon: bool) -> Env {
    let server = env.tmp.join("relay.py");
    std::fs::write(&server, include_str!("fixtures/relay_events.py")).unwrap();
    std::fs::create_dir_all(&env.state).unwrap();
    let config = format!(
        "[routes.relay]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nlifecycle = \"keep-alive\"\n\
         args = [\"{}\", \"{}\"]\nblocked_tools = [\"private_notes\"]\n",
        server.display(),
        env.tmp.display()
    );
    std::fs::write(env.state.join(brand::CONFIG_FILE), config).unwrap();
    let up = env.run(&["up"]);
    assert!(up.status.success(), "{up:?}");
    if !daemon {
        assert!(env.run(&["up", "--stop"]).status.success());
    }
    env
}

fn happens(env: &Env, word: &str) {
    let path = env.tmp.join("history");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(file, "{word}").unwrap();
}

fn send(serve: &mut Serve, id: Value, method: &str, params: Value) {
    let mut msg = json!({"jsonrpc": "2.0", "method": method, "params": params});
    if !id.is_null() {
        msg["id"] = id;
    }
    writeln!(serve.stdin, "{msg}").unwrap();
}

/// As Job Harness asks: no protocol version in `_meta`.
fn stream(serve: &mut Serve, id: Value, cursor: Value) {
    let params = json!({"name": NAME, "cursor": cursor});
    send(serve, id, "events/stream", params);
}

fn act(serve: &mut Serve, id: Value, arguments: Value) {
    let params = json!({"name": "relay__act", "arguments": arguments});
    send(serve, id, "tools/call", params);
}

fn next(serve: &Serve) -> Value {
    serve.rx.recv_timeout(Duration::from_secs(20)).unwrap()
}

/// The next message, which must be this kind of note for stream `id`.
fn note(serve: &Serve, id: &Value, kind: &str) -> Value {
    let msg = next(serve);
    assert_eq!(
        msg["method"],
        format!("notifications/events/{kind}"),
        "{msg}"
    );
    assert_eq!(&msg["params"]["_meta"][ID], id, "{msg}");
    msg["params"].clone()
}

fn initialize(serve: &mut Serve) {
    let params = json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {}});
    send(serve, json!("init"), "initialize", params);
    assert_eq!(next(serve)["id"], "init");
}

/// Events reach the agent while its own call runs, under its own request id and the route's
/// name; a cancelled stream goes quiet, and its id can be used again.
fn events_run_beside_calls(daemon: bool) {
    let env = setup(daemon);
    let mut serve = Serve::spawn(&env, "");
    let listed = serve.modern("events/list", json!({}));
    let events = listed["result"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "daemon={daemon}: {listed}");
    assert_eq!(events[0]["name"], NAME, "{listed}");

    let id = json!("watch");
    stream(&mut serve, id.clone(), Value::Null);
    assert_eq!(note(&serve, &id, "active")["truncated"], false);
    act(&mut serve, json!(50), json!({"sleep": 2}));
    std::thread::sleep(Duration::from_millis(500));
    happens(&env, "handoff");
    let event = note(&serve, &id, "event");
    assert_eq!(event["name"], NAME);
    assert_eq!(event["data"]["word"], "handoff");
    assert_eq!(event["cursor"], "1");
    assert_eq!(next(&serve)["id"], 50, "daemon={daemon}");

    send(
        &mut serve,
        Value::Null,
        "notifications/cancelled",
        json!({"requestId": id}),
    );
    // Its reply comes after the cancel, so the event that follows is heard by nobody.
    act(&mut serve, json!(51), json!({}));
    assert_eq!(next(&serve)["id"], 51);
    happens(&env, "unheard");
    std::thread::sleep(Duration::from_millis(500));
    assert!(serve.rx.try_recv().is_err(), "daemon={daemon}");
    stream(&mut serve, id.clone(), json!("1"));
    note(&serve, &id, "active");
    assert_eq!(note(&serve, &id, "event")["data"]["word"], "unheard");

    let polled = serve.modern("events/poll", json!({"name": NAME, "cursor": "0"}));
    let words: Vec<_> = polled["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["name"].clone(), e["data"]["word"].clone()))
        .collect();
    let named = |word: &str| (json!(NAME), json!(word));
    assert_eq!(words, [named("handoff"), named("unheard")], "{polled}");
    for hidden in [
        "relay__private.notes",
        "other__browser.control",
        "browser.control",
    ] {
        send(
            &mut serve,
            json!(60),
            "events/stream",
            json!({ "name": hidden }),
        );
        let refused = next(&serve);
        assert_eq!(refused["id"], 60, "{refused}");
        assert!(refused["error"]["code"].is_i64(), "{hidden}: {refused}");
    }
    // The agent leaves with its stream open: the server stops too.
    let left = Instant::now();
    serve.close();
    assert!(left.elapsed() < Duration::from_secs(10), "daemon={daemon}");
}

#[test]
fn events_run_beside_calls_without_the_daemon() {
    events_run_beside_calls(false);
}

#[test]
fn events_run_beside_calls_through_the_daemon() {
    events_run_beside_calls(true);
}

/// What the stream ran on goes away: it ends, and the agent, opening it again from its last
/// cursor, hears what it missed. A cursor nobody knows any more is reported as a gap.
fn a_stream_is_picked_up_after_a_restart(daemon: bool) {
    let env = setup(daemon);
    let mut serve = Serve::spawn(&env, "");
    initialize(&mut serve);
    let id = json!(1);
    stream(&mut serve, id.clone(), Value::Null);
    note(&serve, &id, "active");
    happens(&env, "seen");
    let cursor = note(&serve, &id, "event")["cursor"].clone();
    if daemon {
        // The daemon stops at once, open stream or not.
        env.restart();
    } else {
        act(&mut serve, json!(2), json!({"quit": true}));
    }
    let mut ended = next(&serve);
    if ended["id"] == 2 {
        ended = next(&serve);
    } else if !daemon {
        assert_eq!(next(&serve)["id"], 2);
    }
    assert_eq!(ended["id"], 1, "daemon={daemon}: {ended}");
    assert_eq!(ended["result"]["_meta"][ID], 1, "daemon={daemon}: {ended}");
    happens(&env, "missed");

    let id = json!(3);
    stream(&mut serve, id.clone(), cursor);
    assert_eq!(note(&serve, &id, "active")["truncated"], false);
    assert_eq!(note(&serve, &id, "event")["data"]["word"], "missed");
    let id = json!(4);
    stream(&mut serve, id.clone(), json!("900"));
    let active = note(&serve, &id, "active");
    assert_eq!(active["truncated"], true, "daemon={daemon}: {active}");
    assert_eq!(active["cursor"], "2");
    serve.close();
}

#[test]
fn a_stream_is_picked_up_after_the_server_restarts_without_the_daemon() {
    a_stream_is_picked_up_after_a_restart(false);
}

#[test]
fn a_stream_is_picked_up_after_the_daemon_restarts() {
    a_stream_is_picked_up_after_a_restart(true);
}

/// Two agents' streams run on processes of their own: one agent leaving ends only its own.
fn sessions_never_share_a_stream(daemon: bool) {
    let env = setup(daemon);
    let (mut a, mut b) = (Serve::spawn(&env, ""), Serve::spawn(&env, ""));
    let id = json!(1);
    for serve in [&mut a, &mut b] {
        stream(serve, id.clone(), Value::Null);
        note(serve, &id, "active");
    }
    happens(&env, "both");
    let (heard_a, heard_b) = (note(&a, &id, "event"), note(&b, &id, "event"));
    assert_ne!(heard_a["data"]["pid"], heard_b["data"]["pid"]);
    a.close();
    happens(&env, "one");
    let heard = note(&b, &id, "event");
    assert_eq!(heard["data"]["word"], "one");
    assert_eq!(heard["data"]["pid"], heard_b["data"]["pid"]);
    b.close();
}

#[test]
fn sessions_never_share_a_stream_without_the_daemon() {
    sessions_never_share_a_stream(false);
}

#[test]
fn sessions_never_share_a_stream_through_the_daemon() {
    sessions_never_share_a_stream(true);
}

/// A session has 16 streams at most, apart from its calls: one more is refused, and calls run.
#[test]
fn streams_have_a_limit_of_their_own() {
    let env = setup(true);
    let mut serve = Serve::spawn(&env, "");
    for id in 0..16 {
        stream(&mut serve, json!(id), Value::Null);
        note(&serve, &json!(id), "active");
    }
    stream(&mut serve, json!(16), Value::Null);
    let refused = next(&serve);
    assert_eq!(refused["error"]["code"], -32025, "{refused}");
    assert_eq!(refused["error"]["data"]["max"], 16, "{refused}");
    act(&mut serve, json!(17), json!({}));
    assert_eq!(next(&serve)["id"], 17);
    serve.close();
}

/// An environment whose binary can be replaced.
fn on_its_own_binary() -> Env {
    let mut env = Env::new();
    let bin = env.tmp.join("latch");
    copy::binary(env.bin, &bin);
    env.bin = Box::leak(bin.display().to_string().into_boxed_str());
    env
}

fn install(env: &Env) {
    copy::binary(env.bin, env.tmp.join("new"));
    std::fs::rename(env.tmp.join("new"), env.bin).unwrap();
}

/// An open stream never keeps `mcp serve` from switching to a new build. It ends, and the agent,
/// opening it again from its last cursor, hears what it missed from the same upstream process.
#[test]
fn serve_switches_builds_under_an_open_stream() {
    let env = setup_in(on_its_own_binary(), false);
    let mut up = env.cmd();
    up.args(["up"]).env("LATCH_AUTO_RESTART", "0");
    assert!(up.status().unwrap().success());
    let mut serve = Serve::spawn(&env, "");
    initialize(&mut serve);
    stream(&mut serve, json!(1), Value::Null);
    note(&serve, &json!(1), "active");
    happens(&env, "seen");
    let seen = note(&serve, &json!(1), "event");
    install(&env);
    let ended = next(&serve);
    assert_eq!(ended["id"], 1, "{ended}");
    assert_eq!(ended["result"]["_meta"][ID], 1, "{ended}");
    happens(&env, "missed");
    stream(&mut serve, json!(1), seen["cursor"].clone());
    // The new build says that its tools may have changed.
    let relisted = next(&serve);
    assert_eq!(
        relisted["method"], "notifications/tools/list_changed",
        "{relisted}"
    );
    note(&serve, &json!(1), "active");
    let missed = note(&serve, &json!(1), "event");
    assert_eq!(missed["data"]["word"], "missed");
    assert_eq!(missed["data"]["pid"], seen["data"]["pid"]);
    serve.close();
}

/// An agent that stops reading while its stream sends more than the pipe holds never hangs
/// `mcp serve` on a switch: it is heard again, and answered once it reads.
#[test]
fn serve_outlasts_an_agent_that_stops_reading() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let env = setup_in(on_its_own_binary(), false);
    let mut up = env.cmd();
    up.args(["up"]).env("LATCH_AUTO_RESTART", "0");
    assert!(up.status().unwrap().success());
    let said = env.tmp.join("said");
    let mut child = env
        .sh(&format!("exec \"$BIN\" mcp serve 2>\"{}\"", said.display()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut read = move || -> Value {
        let line = lines.next().unwrap().unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let ask = |id: u64, method: &str, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let hello = json!({"protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "a", "version": "1"}});
    writeln!(stdin, "{}", ask(0, "initialize", hello)).unwrap();
    writeln!(
        stdin,
        "{}",
        ask(1, "events/stream", json!({"name": NAME, "cursor": null}))
    )
    .unwrap();
    // The two come in either order.
    let (mut ready, mut active) = (false, false);
    while !(ready && active) {
        let msg = read();
        ready |= msg["id"] == 0;
        active |= msg["method"] == "notifications/events/active";
    }

    let word = "x".repeat(8 << 10);
    for _ in 0..64 {
        happens(&env, &word);
    }
    install(&env);
    let start = Instant::now();
    while !std::fs::read_to_string(&said)
        .unwrap()
        .contains("the client is not reading its messages")
    {
        assert!(start.elapsed() < Duration::from_secs(60), "never gave up");
        std::thread::sleep(Duration::from_millis(100));
    }
    writeln!(stdin, "{}", ask(2, "ping", json!({}))).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut answered = std::collections::BTreeSet::new();
        while answered.len() < 2 {
            answered.extend(read()["id"].as_u64());
        }
        tx.send(answered).unwrap();
    });
    let answered = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!(answered.into_iter().collect::<Vec<_>>(), [1, 2]);
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

/// Open streams never keep the daemon from switching to a new build. One opened while the updater
/// holds requests back waits its turn, and the session's calls all get their answers.
#[test]
fn the_daemon_switches_builds_under_open_streams() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::{fs::MetadataExt, net::UnixStream};

    let env = setup_in(on_its_own_binary(), true);
    let socket = env.state.join("data.sock");
    let bound = || socket.metadata().ok().map(|m| (m.ino(), m.ctime_nsec()));
    let old = bound();
    let mut serve = Serve::spawn_as(&env, r#"LATCH_AUTO_RESTART=0 "$BIN" mcp serve"#, "");
    initialize(&mut serve);
    stream(&mut serve, json!(1), Value::Null);
    note(&serve, &json!(1), "active");
    // Longer than the updater takes to look for a new build and hold requests back once.
    act(&mut serve, json!(2), json!({"sleep": 18}));
    install(&env);
    let start = Instant::now();
    loop {
        assert!(start.elapsed() < Duration::from_secs(17), "never held back");
        let mut ping = UnixStream::connect(&socket).unwrap();
        let wait = Some(Duration::from_secs(1));
        ping.set_read_timeout(wait).unwrap();
        ping.write_all(b"{\"op\":\"ping\"}\n").unwrap();
        if BufReader::new(ping).read_line(&mut String::new()).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    stream(&mut serve, json!(3), Value::Null);
    act(&mut serve, json!(4), json!({}));

    let (mut active, mut answers) = (false, std::collections::BTreeMap::new());
    while !active || answers.len() < 4 {
        let msg = next(&serve);
        if let Some(id) = msg["id"].as_u64() {
            answers.insert(id, msg);
        } else if msg["method"] == "notifications/events/active" {
            assert_eq!(msg["params"]["_meta"][ID], 3, "{msg}");
            active = true;
        }
    }
    for call in [2, 4] {
        let answer = &answers[&call]["result"];
        assert!(answer["content"].is_array(), "{answers:?}");
        assert!(answer["structuredContent"].is_null(), "{answers:?}");
    }
    // The switch ended both streams.
    for id in [1, 3] {
        assert_eq!(answers[&id]["result"]["_meta"][ID], id, "{answers:?}");
    }
    happens(&env, "missed");
    // One opened just as the daemon leaves ends as well, and is opened again.
    stream(&mut serve, json!(5), json!("0"));
    let mut opened = next(&serve);
    if opened["id"] == 5 {
        assert_eq!(opened["result"]["_meta"][ID], 5, "{opened}");
        stream(&mut serve, json!(5), json!("0"));
        opened = next(&serve);
    }
    assert_eq!(opened["method"], "notifications/events/active", "{opened}");
    assert_eq!(note(&serve, &json!(5), "event")["data"]["word"], "missed");
    assert_ne!(bound(), old, "the streams ended without a switch");
    serve.close();
}
