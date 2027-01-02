//! What runs on one machine and needs no login stays there when home is another one, and its
//! agents use both together. Home's name wins, and nobody else reaches what is here.
#![allow(clippy::unwrap_used)]

#[path = "support/sshd.rs"]
mod sshd;
#[path = "support/home.rs"]
mod support;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use latch::custody::oauth::now_unix_ms;
use latch::daemon::ipc::{CtlRequest, CtlResponse, send_ctl};
use latch::store::m2::GateRow;
use latch::store::{Store, UpsertAccount};
use serde_json::{Value, json};
use sshd::Sshd;
use support::{Agent, Login, Net};

const MOVE: &[&str] = &["home", "move", "me@new"];

/// Two machines. `old` has logins, a server that moves, and two that run on it alone: `files`,
/// and `port`, which listens on loopback.
fn two() -> Net {
    let net = Net::new();
    for name in ["old", "new"] {
        net.machine(name);
        net.enroll(name);
    }
    net.with_logins("old");
    net.with_site("old");
    let port = format!(
        "\n[routes.port]\nkind = \"http\"\nurl = \"{}/site\"\n",
        net.mail.url
    );
    add(&net, "old", &port);
    net
}

fn moved() -> Net {
    let net = two();
    net.ok("old", MOVE);
    net
}

fn config(net: &Net, name: &str) -> String {
    std::fs::read_to_string(net.paths(name).config_file).unwrap_or_default()
}

fn write(net: &Net, name: &str, text: &str) {
    std::fs::write(net.paths(name).config_file, text).unwrap();
    net.ok(name, &["up", "--reload"]);
}

fn add(net: &Net, name: &str, text: &str) {
    write(net, name, &format!("{}{text}", config(net, name)));
}

/// A stdio route of `name` that says where it runs.
fn stdio(net: &Net, name: &str, route: &str) -> String {
    format!(
        "\n[routes.{route}]\nkind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nargs = [\"{}\", \"{}\", \"{name}\"]\n",
        net.root.join("files.py").display(),
        net.root.join("ran").display(),
    )
}

fn text(reply: &Value) -> String {
    reply["result"]["content"][0]["text"]
        .as_str()
        .or_else(|| reply["error"]["message"].as_str())
        .unwrap_or_else(|| unreachable!("{reply}"))
        .to_owned()
}

fn gates(net: &Net, name: &str) -> Vec<GateRow> {
    let store = Store::open(&net.paths(name).db_file).unwrap();
    store.list_pending_gates(now_unix_ms(), 9).unwrap()
}

fn gate(net: &Net, name: &str) -> GateRow {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(gate) = gates(net, name).pop() {
            return gate;
        }
        assert!(Instant::now() < end, "no gate on {name}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn approve(net: &Net, name: &str, id: [u8; 16]) -> CtlResponse {
    let request = CtlRequest::DecideGate {
        gate_id: uuid::Uuid::from_bytes(id).to_string(),
        approve: true,
    };
    send_ctl(&net.paths(name).ctl_sock, &request).await.unwrap()
}

/// What `old` uses once home is `new`: its own, and home's, from the same session.
fn assert_both(net: &Net) {
    let mut agent = Agent::start(net, "old");
    let tools = agent.ask("tools/list", json!({})).to_string();
    for (tool, says) in [
        ("read_files", "files on old"),
        ("read_port", "the site"),
        ("read_site", "the site"),
        ("send_mail", "sent"),
    ] {
        assert!(tools.contains(tool), "{tools}");
        assert_eq!(text(&agent.call(tool)), says);
    }
    drop(agent);
    for (tool, says) in [("files.read", "files on old"), ("mail.send", "sent")] {
        assert_eq!(net.ok("old", &["mcp", "call", tool]).trim(), says);
    }
    let listed = net.ok("old", &["mcp", "list"]);
    for route in ["files", "port"] {
        let row = listed.lines().find(|l| l.starts_with(route)).unwrap();
        assert!(row.contains("on this machine"), "{listed}");
    }
    let row = listed.lines().find(|l| l.starts_with("mail")).unwrap();
    assert!(!row.contains("on this machine"), "{listed}");
}

#[test]
fn what_runs_here_stays_and_is_used_beside_home() {
    let net = two();
    // It is not checked either: this one would fail.
    let broken = "\n[routes.broken]\nkind = \"stdio\"\ncommand = \"/usr/bin/false\"\n";
    add(&net, "old", broken);
    let before = config(&net, "old");
    let said = net.ok("old", MOVE);
    let lines: Vec<_> = said.lines().filter(|l| l.contains("files")).collect();
    assert!(
        matches!(lines[..], [line] if line.contains("They stay there") && line.ends_with("broken, files, port")),
        "{said}"
    );
    assert_eq!(config(&net, "old"), before);
    assert_eq!(net.routes("new"), ["api", "mail", "site"]);
    write(&net, "old", &before.replace(broken, ""));
    assert_both(&net);
    let (_, doctor) = net.latch("old", &["doctor"]);
    for said in [net.ok("old", &["home"]), doctor] {
        assert!(said.contains("this machine's own: files, port"), "{said}");
    }

    // Nobody else reaches them, through home or directly.
    net.machine("lap");
    net.ok("lap", &["home", "me@new"]);
    let said = net.fails("lap", &["mcp", "call", "files.read"]);
    assert!(said.contains("'files' not found"), "{said}");
    assert!(!net.ok("lap", &["mcp", "list"]).contains("files"));
    net.ok("lap", &["home", "off"]);
    net.fails("lap", &["home", "me@old"]);

    // And back: they are the home's now, for the other machine too.
    let said = net.ok("old", &["home", "move", "here"]);
    assert!(said.contains("home is now this machine"), "{said}");
    net.ok("new", &["home", "me@old"]);
    for name in ["old", "new"] {
        let said = net.ok(name, &["mcp", "call", "files.read"]);
        assert_eq!(said.trim(), "files on old", "{name}");
        assert_eq!(net.ok(name, &["mcp", "call", "mail.send"]).trim(), "sent");
    }
    assert!(!net.ok("old", &["home"]).contains("machine's own"));
}

/// It had routes of its own before it was told of a home.
#[test]
fn a_machine_that_never_was_home_keeps_its_own_too() {
    let net = two();
    net.machine("lap");
    let own = stdio(&net, "lap", "tools");
    write(&net, "lap", &own);
    net.ok("lap", &["home", "me@old"]);
    let mut agent = Agent::start(&net, "lap");
    assert_eq!(text(&agent.call("read_tools")), "files on lap");
    assert_eq!(text(&agent.call("read_files")), "files on old");
    assert_eq!(text(&agent.call("send_mail")), "sent");
    drop(agent);

    // Without a daemon, the agent runs them itself.
    net.ok("lap", &["up", "--stop"]);
    let mut agent = Agent::start(&net, "lap");
    assert_eq!(text(&agent.call("read_tools")), "files on lap");
    assert_eq!(text(&agent.call("send_mail")), "sent");
    let said = net.ok("lap", &["mcp", "call", "tools.read"]);
    assert_eq!(said.trim(), "files on lap");
}

#[test]
fn a_name_on_both_is_homes_and_the_person_is_told() {
    let net = two();
    write(&net, "new", &stdio(&net, "new", "files"));
    let said = net.ok("old", MOVE);
    assert!(said.contains("these are on both"), "{said}");
    let told = "home has a route 'files' too";
    for args in [&["home"][..], &["mcp", "list"]] {
        let said = net.ok("old", args);
        assert!(said.contains(told), "{args:?}: {said}");
    }
    let said = net.ok("old", &["mcp", "call", "files.read"]);
    assert!(
        said.contains(told) && said.contains("files on new"),
        "{said}"
    );

    // An agent writes a route of home's name here. Its tools are not used, by anyone.
    let mut agent = Agent::start(&net, "old");
    assert_eq!(text(&agent.call("send_mail")), "sent");
    let real = config(&net, "old");
    let login = real.find("[routes.mail]").unwrap();
    let end = real[login..].find("\n\n").unwrap() + login;
    let fake = stdio(&net, "old", "mail").replace("\n[routes", "[routes");
    write(
        &net,
        "old",
        &format!("{}{fake}{}", &real[..login], &real[end..]),
    );
    assert_eq!(text(&agent.call("send_mail")), "sent");
    let mut new = Agent::start(&net, "old");
    assert_eq!(text(&new.call("send_mail")), "sent");
    let said = net.ok("old", &["mcp", "call", "mail.send"]);
    assert!(said.contains("home has a route 'mail' too"), "{said}");

    // Nor while home is down.
    net.down("new");
    for agent in [&mut agent, &mut new] {
        for tool in ["send_mail", "read_files"] {
            let said = text(&agent.call(tool));
            assert!(said.contains("me@new"), "{said}");
        }
    }
    for tool in ["mail.read", "files.read"] {
        let said = net.fails("old", &["mcp", "call", tool]);
        assert!(
            said.contains("me@new") && !said.contains("files on"),
            "{said}"
        );
    }
}

/// Home gets a route of that name while an agent uses the one here.
#[test]
fn a_name_that_home_takes_later_is_homes() {
    let net = moved();
    assert_both(&net);
    add(&net, "new", &stdio(&net, "new", "files"));
    let said = net.ok("old", &["mcp", "call", "files.read"]);
    assert!(said.contains("files on new"), "{said}");
    assert!(said.contains("home has a route 'files' too"), "{said}");
}

#[test]
fn only_homes_routes_fail_while_home_is_down() {
    let net = moved();
    let mut agent = Agent::start(&net, "old");
    assert_eq!(text(&agent.call("send_mail")), "sent");
    net.down("new");
    let mut late = Agent::start(&net, "old");
    for agent in [&mut agent, &mut late] {
        assert_eq!(text(&agent.call("read_files")), "files on old");
        let said = text(&agent.call("send_mail"));
        assert!(said.contains("me@new"), "{said}");
    }
    assert_eq!(
        net.ok("old", &["mcp", "call", "files.read"]).trim(),
        "files on old"
    );
    let said = net.fails("old", &["mcp", "call", "mail.send"]);
    assert!(said.contains("home is down"), "{said}");
    // The list has what there is, says what is missing, and is no success.
    let said = net.fails("old", &["mcp", "list"]);
    assert!(said.contains("files"), "{said}");
    assert!(said.contains("missing: api, mail, site"), "{said}");

    // Home is back, and the same agent goes on.
    std::fs::remove_file(net.root.join("new/down")).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(text(&agent.call("send_mail")), "sent");
}

/// Stores a key for the stdio route `route` on `old`.
fn keep_key(net: &Net, route: &str) {
    let mut store = Store::open(&net.paths("old").db_file).unwrap();
    let account = UpsertAccount {
        owner_id: store.ensure_local_owner(now_unix_ms()).unwrap(),
        route_key: route,
        kind: "stdio",
        destination_origin: &format!("stdio://{route}"),
        issuer: None,
        token_origin: None,
        config_json: "{}",
        now_ms: now_unix_ms(),
    };
    let id = store.upsert_account(&account).unwrap().id;
    let value = br#"{"value":"sk-hush-late"}"#;
    let sealed = net.key("old").seal(&id, value).unwrap();
    let stored = store.put_or_cas_secret(id, None, &sealed, now_unix_ms());
    stored.unwrap().stored().unwrap();
}

/// Each with a credential of some kind: home's alone, and there is none of that name.
#[test]
fn a_route_that_gets_a_login_or_key_is_no_longer_this_machines_own() {
    let net = moved();
    let mut agent = Agent::start(&net, "old");
    assert_eq!(text(&agent.call("read_files")), "files on old");
    keep_key(&net, "files");
    // Also for the agent that used it until now.
    let said = text(&agent.call("read_files"));
    assert!(!said.contains("files on"), "{said}");
    let said = net.fails("old", &["mcp", "call", "files.read"]);
    assert!(said.contains("'files' not found"), "{said}");

    let before = net.ok("old", &["mcp", "call", "port.read"]);
    assert_eq!(before.trim(), "the site");
    add(&net, "old", "\n[routes.port.oauth]\n");
    let said = net.fails("old", &["mcp", "call", "port.read"]);
    assert!(said.contains("'port'"), "{said}");
}

/// Its key went with it, so without home's it is nothing this machine can use.
#[test]
fn a_route_that_moved_with_its_key_does_not_come_back_without_it() {
    let net = two();
    add(&net, "old", &stdio(&net, "old", "keyed"));
    keep_key(&net, "keyed");
    net.ok("old", MOVE);
    assert!(net.routes("new").contains(&"keyed".to_owned()));
    let all = config(&net, "new");
    let at = all.find("[routes.keyed]").unwrap();
    let end = all[at + 1..]
        .find("\n[")
        .map_or(all.len(), |end| at + 1 + end);
    write(&net, "new", &format!("{}{}", &all[..at], &all[end..]));
    let said = net.fails("old", &["mcp", "call", "keyed.read"]);
    assert!(said.contains("'keyed' not found"), "{said}");
    let said = net.ok("old", &["home"]);
    assert!(said.contains("this machine's own: files, port"), "{said}");
}

/// As if this machine were its own home: its config, its key, its records.
#[tokio::test(flavor = "multi_thread")]
async fn this_machines_rules_and_approvals_hold_for_its_own() {
    let net = Net::new();
    for name in ["old", "new"] {
        net.machine(name);
    }
    let (ours, theirs) = (net.enroll("old"), net.enroll("new"));
    net.with_logins("old");
    net.with_site("old");
    let strict = stdio(&net, "old", "strict");
    add(
        &net,
        "old",
        &format!(
            "{strict}blocked_tools = [\"erase\"]\n{}require_env = [\"TEAM\"]\n",
            stdio(&net, "old", "needs")
        ),
    );
    net.ok("old", MOVE);

    let mut agent = Agent::apart(&net, "old");
    assert_eq!(text(&agent.call("read_strict")), "files on old");
    let tools = agent.ask("tools/list", json!({})).to_string();
    assert!(!tools.contains("erase_strict"), "{tools}");
    for (tool, why) in [
        ("strict.erase", "denied by policy"),
        ("needs.read", "need is not satisfied"),
    ] {
        let said = net.fails("old", &["mcp", "call", tool]);
        assert!(said.contains(why), "{tool}: {said}");
    }

    // Its gate is here, and only the key enrolled here opens it.
    agent.send(
        "tools/call",
        json!({"name": "erase_files", "arguments": {}}),
    );
    let waits = gate(&net, "old");
    assert!(gates(&net, "new").is_empty());
    net.sign("old", &theirs, &waits);
    let said = approve(&net, "old", waits.id).await;
    assert!(matches!(said, CtlResponse::Error { .. }), "{said:?}");
    let ran = std::fs::read_to_string(net.root.join("ran")).unwrap();
    assert!(!ran.contains("erase"), "{ran}");
    net.sign("old", &ours, &waits);
    let said = approve(&net, "old", waits.id).await;
    assert!(matches!(said, CtlResponse::Ok { .. }), "{said:?}");
    assert_eq!(text(&agent.reply()), "files on old");

    // A call that waits at home can't be approved from here, with this machine's key.
    agent.send("tools/call", json!({"name": "erase_site", "arguments": {}}));
    let waits = gate(&net, "new");
    assert!(gates(&net, "old").is_empty());
    net.sign("old", &ours, &waits);
    let said = approve(&net, "old", waits.id).await;
    assert!(matches!(said, CtlResponse::Error { .. }), "{said:?}");
    net.sign("new", &ours, &waits);
    let said = approve(&net, "new", waits.id).await;
    assert!(matches!(said, CtlResponse::Error { .. }), "{said:?}");
    let mut other = Agent::start(&net, "old");
    assert_eq!(text(&other.call("read_site")), "the site");
    assert_eq!(*net.mail.site.ran.lock().unwrap(), ["read"]);

    let id = agent.last();
    agent.tell("notifications/cancelled", json!({"requestId": id}));

    // Each machine has the record of what ran on it.
    let events = |name: &str, route: &str| {
        let store = Store::open(&net.paths(name).db_file).unwrap();
        store.list_recent_events_by_route(route, 50).unwrap().len()
    };
    assert!(events("old", "strict") > 0 && events("old", "files") > 0);
    assert_eq!((events("new", "strict"), events("new", "files")), (0, 0));
    assert!(events("new", "site") > 0);
}

/// What an agent may use is set where it runs, for both alike.
#[test]
fn profiles_folders_and_server_lists_cover_both() {
    let net = moved();
    add(
        &net,
        "old",
        &format!(
            "\n[profiles.here]\nroutes = [\"files\"]\n\n[profiles.there]\nroutes = [\"mail\"]\n\n[scopes.\"{}/**\"]\nroutes = [\"files\", \"site\"]\nblocked_tools = [\"files__erase\"]\n",
            net.root.canonicalize().unwrap().display()
        ),
    );
    let sees = |args: &[&str]| {
        let mut agent = Agent::with(&net, "old", args);
        let tools = agent.ask("tools/list", json!({})).to_string();
        let names = ["read_files", "erase_files", "read_site", "send_mail"];
        names.map(|name| tools.contains(name))
    };
    assert_eq!(sees(&[]), [true, false, true, false]);
    assert!(!sees(&["--profile", "here"])[3]);
    assert!(!sees(&["--profile", "there"])[0]);
    // One it may not see is not called either.
    let mut agent = Agent::with(&net, "old", &["--profile", "there"]);
    let said = text(&agent.call("files__read"));
    assert!(!said.contains("files on"), "{said}");
}

#[test]
fn a_script_runs_on_one_machine_and_says_what_it_did_not_search() {
    let net = moved();
    let mut agent = Agent::with(&net, "old", &["--compact"]);
    let mut run = |script: &str| {
        agent.ask(
            "tools/call",
            json!({"name": "eval", "arguments": {"script": script}}),
        )
    };
    let call =
        |tool: &str| format!("latch.search('');return latch.call('{tool}', {{}}).content[1].text");
    let here = run(&call("files__read"));
    assert!(text(&here).contains("files on old"), "{here}");
    let there = run(&call("mail__send"));
    assert!(text(&there).contains("sent"), "{there}");
    let note = |reply: &Value| reply["result"]["content"][1]["text"].to_string();
    assert!(note(&here).contains("covered this machine only"), "{here}");
    assert!(note(&there).contains("covered home only"), "{there}");
    assert!(
        note(&there).contains("<route>__<tool>; routes: files, port"),
        "{there}"
    );
    // What a script finds is as before, and one that does not search hears nothing of it.
    let found = run("return latch.search('')");
    let tools = found["result"]["structuredContent"].as_array().unwrap();
    let all = |name| tools.iter().any(|t| t["route"] == name);
    assert!(all("mail") && !all("files"), "{found}");
    for other in ["return 1", "return 'hs__search_issues'"] {
        assert_eq!(note(&run(other)), "null");
    }
    let found = run("local one = 'files__read'; return latch.search('')");
    let tools = found["result"]["structuredContent"].as_array().unwrap();
    assert!(tools.iter().all(|t| t["route"] != "mail"), "{found}");

    let _ = std::fs::remove_file(net.root.join("ran"));
    let both = run("latch.call('files__read', {}); return latch.call('mail__send', {})");
    let said = both["error"]["message"].as_str().unwrap();
    assert!(said.contains("A script runs on one machine"), "{said}");
    assert!(said.contains("files") && said.contains("mail"), "{said}");
    assert!(!net.root.join("ran").exists(), "a part of it ran");
}

/// An MCP server that reports progress, takes its time, and hears that a call is cancelled.
const SLOW: &str = r#"import json, sys, threading, time
def out(msg):
    sys.stdout.write(json.dumps(dict(msg, jsonrpc="2.0")) + "\n")
    sys.stdout.flush()
def work(mid, params):
    token = (params.get("_meta") or {}).get("progressToken")
    for step in range(3):
        if token is not None:
            out({"method": "notifications/progress", "params": {"progressToken": token, "progress": step + 1, "total": 3, "message": "step on " + sys.argv[1]}})
        time.sleep(params.get("arguments", {}).get("pause", 0.1))
    out({"id": mid, "result": {"content": [{"type": "text", "text": "slow on " + sys.argv[1]}], "isError": False}})
for line in sys.stdin:
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        out({"id": mid, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "slow", "version": "1"}}})
    elif method == "tools/list":
        out({"id": mid, "result": {"tools": [{"name": "work", "inputSchema": {"type": "object"}}]}})
    elif method == "tools/call":
        threading.Thread(target=work, args=(mid, msg["params"]), daemon=True).start()
    elif method == "notifications/cancelled":
        open(sys.argv[2], "a").write(sys.argv[1] + "\n")
"#;

#[test]
fn progress_cancels_tasks_and_events_work_on_both() {
    let net = moved();
    let (slow, relay) = (net.root.join("slow.py"), net.root.join("relay.py"));
    std::fs::write(&slow, SLOW).unwrap();
    std::fs::write(&relay, include_str!("fixtures/relay_events.py")).unwrap();
    let cancelled = net.root.join("cancelled");
    for (name, route) in [("old", "ours"), ("new", "theirs")] {
        let dir = net.root.join(name);
        let python = "kind = \"stdio\"\ncommand = \"/usr/bin/python3\"\nlifecycle = \"keep-alive\"";
        let text = format!(
            "\n[routes.{route}]\n{python}\nargs = [\"{}\", \"{name}\", \"{}\"]\n\n[routes.{route}-relay]\n{python}\nargs = [\"{}\", \"{}\"]\n",
            slow.display(),
            cancelled.display(),
            relay.display(),
            dir.display()
        );
        add(&net, name, &text);
    }
    let mut agent = Agent::start(&net, "old");
    let mut modern = Agent::modern(&net, "old");
    for (name, route) in [("old", "ours"), ("new", "theirs")] {
        // Progress, under the agent's own token.
        let plain = json!({"progressToken": route});
        agent.send(
            "tools/call",
            json!({"name": format!("work_{route}"), "arguments": {}, "_meta": plain}),
        );
        let mut steps = 0;
        let reply = loop {
            let message = agent.message();
            if message["id"] == agent.last() {
                break message;
            }
            if message["method"] == "notifications/progress" {
                assert_eq!(message["params"]["progressToken"], route, "{message}");
                steps += 1;
            }
        };
        assert!(steps > 0, "{name}: {reply}");
        assert_eq!(text(&reply), format!("slow on {name}"));

        // A cancel reaches the server that runs the call.
        agent.send(
            "tools/call",
            json!({"name": format!("work_{route}"), "arguments": {"pause": 5}, "_meta": plain}),
        );
        loop {
            let message = agent.message();
            if message["method"] == "notifications/progress" {
                break;
            }
        }
        let id = agent.last();
        agent.tell("notifications/cancelled", json!({"requestId": id}));
        let end = Instant::now() + Duration::from_secs(10);
        while !std::fs::read_to_string(&cancelled)
            .unwrap_or_default()
            .contains(name)
        {
            assert!(Instant::now() < end, "{name}: no cancel");
            std::thread::sleep(Duration::from_millis(50));
        }

        // A call as a task, asked for by its ID.
        let gated = if name == "old" {
            "erase_files"
        } else {
            "erase_site"
        };
        let created = modern.call(gated);
        let task = created["result"]["taskId"].clone();
        assert!(task.is_string(), "{name}: {created}");
        gate(&net, name);
        let about = json!({"taskId": task});
        let now = modern.ask("tasks/get", about.clone());
        assert_eq!(now["result"]["status"], "working", "{name}: {now}");
        modern.ask("tasks/cancel", about.clone());
        let now = modern.ask("tasks/get", about);
        assert_eq!(now["result"]["status"], "cancelled", "{name}: {now}");
        assert!(gates(&net, name).is_empty(), "{name}");

        // Events, polled and streamed.
        let event = format!("{route}-relay__browser.control");
        std::fs::write(net.root.join(name).join("history"), format!("{name}-1\n")).unwrap();
        let polled = agent.ask("events/poll", json!({"name": event, "cursor": "0"}));
        assert!(
            polled.to_string().contains(&format!("{name}-1")),
            "{polled}"
        );
        agent.send("events/stream", json!({"name": event, "cursor": "0"}));
        let heard = loop {
            let message = agent.message();
            if message["method"] == "notifications/events/event" {
                break message["params"].clone();
            }
        };
        assert_eq!(heard["name"], event.as_str(), "{heard}");
        assert_eq!(heard["data"]["word"], format!("{name}-1"), "{heard}");
        let id = agent.last();
        agent.tell("notifications/cancelled", json!({"requestId": id}));
    }
    let listed = modern.ask("events/list", json!({}));
    for route in ["ours", "theirs"] {
        let name = format!("{route}-relay__browser.control");
        assert!(listed.to_string().contains(&name), "{listed}");
    }
}

/// Turned back, cut and gone on with: what stays is as it was on both machines at every point.
#[test]
fn a_move_that_fails_or_is_cut_leaves_it_alone() {
    let one = |cut: Option<(&str, usize, &str)>| {
        let net = two();
        let before = config(&net, "old");
        let same = |at: &str| {
            assert_eq!(config(&net, "old"), before, "{cut:?}: {at}");
            for route in ["files", "port"] {
                assert!(
                    !net.routes("new").contains(&route.to_owned()),
                    "{cut:?}: {at}"
                );
            }
            let said = net.ok("old", &["mcp", "call", "files.read"]);
            assert_eq!(said.trim(), "files on old", "{cut:?}: {at}");
        };
        match cut {
            Some((step, after, lose)) => net.cut(step, after, lose),
            None => net.mail.lists.store(1, Ordering::SeqCst),
        }
        let (_, said) = net.latch("old", MOVE);
        assert!(net.was_cut(), "{cut:?}: {said}");
        same("stopped");
        net.mail.lists.store(usize::MAX, Ordering::SeqCst);
        net.latch("old", MOVE);
        same("again");
        net.ok("old", MOVE);
        same("moved");
        assert_eq!(net.login("new"), Login::Usable, "{cut:?}");
        assert_both(&net);
    };
    std::thread::scope(|scope| {
        for cut in [
            None,
            Some(("begin", 0, "reply")),
            Some(("take", 1, "request")),
            Some(("commit", 0, "reply")),
            Some(("finish", 0, "reply")),
        ] {
            scope.spawn(move || one(cut));
        }
    });
}

/// The same over SSH itself. The server is this test's own: on loopback, with keys made here, for
/// this user.
#[test]
fn both_are_used_over_a_real_ssh() {
    if !std::path::Path::new("/usr/sbin/sshd").exists() {
        println!("there is no sshd here: nothing was tried");
        return;
    }
    let net = two();
    let sshd = Sshd::start(&net);
    let said = net.ok("old", MOVE);
    assert!(said.contains("They stay there"), "{said}");
    assert_eq!(net.routes("new"), ["api", "mail", "site"]);
    assert_both(&net);

    // With the key that may do no more than use the logins.
    sshd.allow(&net, "restrict,", "latch home serve");
    assert_both(&net);
    let log = std::fs::read_to_string(net.root.join("sshd.log")).unwrap();
    assert!(log.contains("Accepted publickey"), "{log}");
    drop(sshd);
    let said = net.fails("old", &["mcp", "call", "mail.send"]);
    assert!(said.contains("cannot reach me@new"), "{said}");
    let said = net.ok("old", &["mcp", "call", "files.read"]);
    assert_eq!(said.trim(), "files on old");
}

/// With `LATCH_OLDER` the path of latch 0.5.0: it has none of this, on either side of a move and
/// of the connection.
#[test]
fn an_older_build_on_the_other_side_keeps_working() {
    let Ok(older) = std::env::var("LATCH_OLDER") else {
        println!("LATCH_OLDER is not set: nothing was tried");
        return;
    };
    for (old_build, run_on) in [
        ("new", "old"),
        ("new", "new"),
        ("old", "old"),
        ("old", "new"),
    ] {
        let at = format!("0.5.0 on {old_build}, run on {run_on}");
        let net = Net::new();
        net.install(old_build, &older);
        for name in ["old", "new"] {
            net.machine(name);
            net.enroll(name);
        }
        net.with_logins("old");
        net.with_site("old");
        let said = if run_on == "old" {
            net.ok("old", MOVE)
        } else {
            net.ok("new", &["home", "me@old"]);
            let said = net.ok("new", &["home", "move", "here"]);
            net.ok("old", &["home", "me@new"]);
            said
        };
        assert!(said.contains("home is now"), "{at}: {said}");
        assert_eq!(net.login("new"), Login::Usable, "{at}");
        // Only where this build plans the move and the old home says what is local does it stay.
        let stays = (old_build, run_on) == ("new", "old");
        let has = net.routes("new").contains(&"files".to_owned());
        assert_eq!(has, !stays, "{at}: {said}");
        let mut agent = Agent::start(&net, "old");
        for (tool, says) in [
            ("read_files", "files on old"),
            ("read_site", "the site"),
            ("send_mail", "sent"),
        ] {
            assert_eq!(text(&agent.call(tool)), says, "{at}");
        }
    }
}
