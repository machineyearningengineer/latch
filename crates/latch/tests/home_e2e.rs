//! Agents on one machine use the logins on another over SSH. The machines are real daemons with
//! their own state; `ssh` is a stand-in that runs the command it is given.
#![allow(clippy::unwrap_used)]

#[path = "support/home.rs"]
mod support;

#[path = "support/inbox.rs"]
mod phone;

use std::time::{Duration, Instant};

use latch::daemon::ipc::{CtlRequest, CtlResponse, send_ctl};
use latch::store::Store;
use serde_json::{Value, json};
use support::{Agent, Login, Net};

/// A home with logins, and another machine told of it.
fn pair() -> Net {
    let net = Net::new();
    net.machine("home");
    net.with_logins("home");
    net.machine("away");
    let said = net.ok("away", &["home", "me@home"]);
    assert!(said.contains("home is me@home"), "{said}");
    net
}

fn text(reply: &Value) -> String {
    reply["result"]["content"][0]["text"]
        .as_str()
        .or_else(|| reply["error"]["message"].as_str())
        .unwrap_or_else(|| unreachable!("{reply}"))
        .to_owned()
}

#[test]
fn an_agent_uses_the_logins_at_home_and_gets_none() {
    let net = pair();
    let listed = net.ok("away", &["mcp", "list"]);
    for route in ["api", "files", "mail"] {
        assert!(listed.contains(route), "{listed}");
    }
    assert!(net.ok("away", &["mcp", "list", "mail"]).contains("send"));
    let called = net.ok("away", &["mcp", "call", "files.read"]);
    assert_eq!(called.trim(), "files on home");
    assert_eq!(net.ok("away", &["mcp", "call", "mail.send"]).trim(), "sent");

    // Many calls of one agent share its one connection.
    let before = ssh_runs(&net);
    let mut agent = Agent::start(&net, "away");
    let tools = agent.ask("tools/list", json!({})).to_string();
    assert!(
        tools.contains("send_mail") && tools.contains("read_files"),
        "{tools}"
    );
    assert_eq!(text(&agent.call("send_mail")), "sent");
    assert_eq!(text(&agent.call("read_files")), "files on home");
    assert_eq!(ssh_runs(&net), before + 1);
    drop(agent);

    assert!(net.stored("away").is_empty());
    assert!(net.routes("away").is_empty());
    net.assert_no_secret_in(&net.root);
    // No socket is left, and `ssh` was told what keeps it safe.
    let left = std::fs::read_dir(net.root.join("away/s/home"))
        .unwrap()
        .count();
    assert_eq!(left, 0);
    let log = std::fs::read_to_string(net.root.join("ssh.log")).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    let args = last["args"].to_string();
    for option in [
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        r#""--","me@home""#,
    ] {
        assert!(args.contains(option), "{args}");
    }
    assert!(!last["env"].to_string().contains("LATCH"), "{last}");
}

fn ssh_runs(net: &Net) -> usize {
    let log = std::fs::read_to_string(net.root.join("ssh.log")).unwrap();
    log.lines().count()
}

#[test]
fn nothing_answers_in_place_of_a_home_that_is_down() {
    let net = pair();
    // This machine could answer itself, with a daemon and without one.
    net.with_logins("away");
    let mut agent = Agent::start(&net, "away");
    assert_eq!(text(&agent.call("read_files")), "files on home");
    net.down("home");

    let quick = Instant::now();
    for _ in 0..2 {
        let said = text(&agent.call("read_files"));
        assert!(said.contains("me@home"), "{said}");
        assert!(!said.contains("files on"), "{said}");
    }
    for args in [
        &["mcp", "list"][..],
        &["mcp", "call", "files.read"],
        &["mcp", "serve"],
    ] {
        let said = net.fails("away", args);
        assert!(
            said.contains("home is down: cannot reach me@home"),
            "{said}"
        );
    }
    net.ok("away", &["up", "--stop"]);
    let said = net.fails("away", &["mcp", "call", "files.read"]);
    assert!(said.contains("me@home"), "{said}");
    assert!(quick.elapsed() < Duration::from_secs(10), "{quick:?}");

    // Back again, the same agent goes on.
    std::fs::remove_file(net.root.join("home/down")).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(text(&agent.call("read_files")), "files on home");

    // The machine is there and its daemon is not.
    net.ok("home", &["up", "--stop"]);
    let said = text(&agent.call("read_files"));
    assert!(
        said.contains("me@home") && said.contains("latch up"),
        "{said}"
    );
    let said = net.fails("away", &["mcp", "list"]);
    assert!(said.contains("its daemon is not running"), "{said}");
}

#[test]
fn a_machine_away_from_home_adds_and_runs_nothing_of_its_own() {
    let net = pair();
    for args in [
        &["login", "mail"][..],
        &["add", "api"],
        &["run", "--", "true"],
    ] {
        let said = net.fails("away", args);
        assert!(
            said.contains("the logins are on me@home"),
            "{args:?}: {said}"
        );
    }
    assert!(net.ok("away", &["home"]).contains("home is me@home"));
    net.ok("away", &["home", "off"]);
    assert!(net.ok("away", &["home"]).contains("home is this machine"));
    net.ok("away", &["run", "--", "true"]);
}

#[test]
fn a_destination_that_could_be_an_option_runs_no_ssh() {
    let net = Net::new();
    net.machine("home");
    for bad in ["me@-oProxyCommand=id", "me@home;id", "-oProxyCommand=id"] {
        net.fails("home", &["home", bad]);
        net.fails("home", &["home", "move", bad]);
    }
    let said = net.fails("home", &["home", "me@home"]);
    assert!(said.contains("is this machine"), "{said}");
    let log = std::fs::read_to_string(net.root.join("ssh.log")).unwrap();
    assert!(
        !log.contains("ProxyCommand") && !log.contains(";id"),
        "{log}"
    );
}

/// The line a home prints lets a key do one thing: use the logins.
#[test]
fn a_restricted_key_can_use_the_logins_and_not_take_them() {
    let net = pair();
    let said = net.ok("home", &["home"]);
    let line = said.lines().find(|l| l.starts_with("restrict,")).unwrap();
    let command = line
        .strip_prefix("restrict,command=\"")
        .and_then(|l| l.strip_suffix('"'))
        .unwrap();
    assert!(command.ends_with("latch home serve"), "{command}");
    assert!(
        command.starts_with("env LATCH_HOME=/tmp/lhome-"),
        "{command}"
    );

    std::fs::write(net.root.join("home/restricted"), "").unwrap();
    assert_eq!(
        net.ok("away", &["mcp", "call", "files.read"]).trim(),
        "files on home"
    );
    let said = net.fails("away", &["home", "move", "here"]);
    assert!(said.contains("may only use the logins"), "{said}");
    assert_eq!(net.login("home"), Login::Usable);
}

/// With nothing enrolled, no one could approve but a process like the agent's own.
#[test]
fn a_gated_call_is_refused_at_once_while_no_key_is_enrolled() {
    let net = pair();
    let started = Instant::now();
    let said = net.fails("away", &["mcp", "call", "files.erase"]);
    assert!(
        said.contains("none is enrolled") && said.contains("latch up --setup"),
        "{said}"
    );
    // Also for a caller that hides where it came from: over SSH with a shell, on home itself.
    let said = net.fails("home", &["mcp", "call", "files.erase"]);
    assert!(said.contains("none is enrolled"), "{said}");
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(!net.root.join("ran").exists(), "a gated tool ran");
    let store = Store::open(&net.paths("home").db_file).unwrap();
    assert!(store.list_pending_gates(i64::MIN, 10).unwrap().is_empty());
}

/// An agent with a full shell at home finds the gate and tries to approve it, detached from the
/// agent it serves. Only the enrolled key's signature counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_remote_agent_cannot_approve_itself_and_the_enrolled_key_can() {
    let net = pair();
    let db = net.paths("home").db_file;
    let key = net.enroll("home");
    let presence = net.root.join("home/s/state.db.presence");

    let mut agent = Agent::start(&net, "away");
    agent.send(
        "tools/call",
        json!({"name": "erase_files", "arguments": {}}),
    );
    let gate = pending(&db).await;
    let id = uuid::Uuid::from_bytes(gate.id).to_string();

    let ctl = net.paths("home").ctl_sock;
    let decide = || CtlRequest::DecideGate {
        gate_id: id.clone(),
        approve: true,
    };
    // This process is no child of the agent, as one started with `setsid` over SSH is not.
    let said = send_ctl(&ctl, &decide()).await.unwrap();
    let CtlResponse::Error { message, .. } = said else {
        unreachable!("{said:?}")
    };
    assert!(message.contains("operator presence"), "{message}");
    let store = Store::open(&db).unwrap();
    let owner = store.ensure_local_owner(gate.expires_at_ms).unwrap();
    assert!(
        store
            .decide_gate(gate.id, true, owner, gate.expires_at_ms - 1)
            .is_err()
    );
    assert!(!net.root.join("ran").exists(), "a gated tool ran");

    let mut challenge = blake3::Hasher::new_derive_key("Latch approval v1");
    challenge
        .update(&gate.id)
        .update(&gate.lease_id)
        .update(&gate.request_digest)
        .update(&gate.expires_at_ms.to_be_bytes())
        .update(&0u64.to_be_bytes());
    let random = aws_lc_rs::rand::SystemRandom::new();
    let signed = key.sign(&random, challenge.finalize().as_bytes()).unwrap();
    std::fs::write(
        presence.join(&id),
        json!({"Mac": signed.as_ref()}).to_string(),
    )
    .unwrap();
    let said = send_ctl(&ctl, &decide()).await.unwrap();
    assert!(matches!(said, CtlResponse::Ok { .. }), "{said:?}");
    assert_eq!(text(&agent.reply()), "files on home");
}

/// The phone paired with home's inbox approves a call made on the other machine, with its passkey.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_approves_a_call_from_the_other_machine() {
    let net = pair();
    let (origin, client) = inbox_over_tls(&net).await;
    let mut hub = phone::Hub {
        _dir: tempfile::tempdir().unwrap(),
        home: net.root.join("home/s"),
        origin,
        client,
        _child: tokio::process::Command::new("/usr/bin/true")
            .spawn()
            .unwrap(),
    };
    let said = net.ok("home", &["inbox", "pair"]);
    let code = said.split("Code: ").nth(1).unwrap();
    let code: String = code.chars().take(7).filter(char::is_ascii_digit).collect();
    let key = phone::SigningKey::from_bytes(&[1; 32]);
    let kid = phone::pair(&mut hub, &code, &key, phone::Finish::Honest).await;
    let device = phone::Device {
        key,
        kid: kid.unwrap(),
    };
    phone::enroll(&mut hub, &device).await;

    let mut agent = Agent::start(&net, "away");
    agent.send(
        "tools/call",
        json!({"name": "erase_files", "arguments": {}}),
    );
    let gate = pending(&net.paths("home").db_file).await;
    let id = uuid::Uuid::from_bytes(gate.id).to_string();
    let said = net.fails("home", &["gate", &id, "--yes"]);
    assert!(!net.root.join("ran").exists(), "{said}");
    let (status, start) = phone::approve_start(&mut hub, &device, &gate).await;
    assert_eq!(status, 200, "{start}");
    let (status, done) = phone::approve_finish(&mut hub, &device, &start, &start).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(text(&agent.reply()), "files on home");
}

/// Opens home's inbox and puts TLS in front of it, as Tailscale Serve does.
async fn inbox_over_tls(net: &Net) -> (String, latch::pipe::tunnel::HubH2Client) {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let inner = free.local_addr().unwrap();
    drop(free);
    let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://localhost:{}", front.local_addr().unwrap().port());
    std::fs::write(
        net.root.join("home/s/inbox.json"),
        json!({"origin": origin, "port": inner.port()}).to_string(),
    )
    .unwrap();
    net.ok("home", &["up", "--reload"]);

    let cert = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let pem = cert.cert.pem();
    let key = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    tokio::spawn(async move {
        while let Ok((stream, _)) = front.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut stream = tls.accept(stream).await.unwrap();
                let mut to = tokio::net::TcpStream::connect(inner).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut to).await;
            });
        }
    });
    let client = latch::pipe::tunnel::HubH2Client::connect(&origin, Some(pem.as_bytes()));
    let client = client.await.unwrap();
    (origin, client)
}

async fn pending(db: &std::path::Path) -> latch::store::m2::GateRow {
    let store = Store::open(db).unwrap();
    for _ in 0..200 {
        if let Some(gate) = store.list_pending_gates(i64::MIN, 1).unwrap().pop() {
            return gate;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    unreachable!("no gate was opened")
}
