#![allow(clippy::unwrap_used, clippy::panic)]
//! Real-binary check of `latch gate` on browser requests: a person answers them from the
//! terminal through the daemon, and an agent cannot approve its own.

use std::process::Output;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use latch::custody::oauth::now_unix_ms;
use latch::store::{BrowserGate, Store};
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

fn store(env: &Env) -> Store {
    Store::open(&env.state.join("state.db")).unwrap()
}

/// A request of `kind` waiting on a person, as the provider channel records it.
fn waiting(env: &Env, kind: &str, evidence: Option<Value>) -> String {
    let class = if evidence.is_some() { "pay" } else { "submit" };
    // The site of a payment gets no standing grant here.
    waiting_for(env, class, kind, evidence, kind == "ask" && class != "pay")
}

fn waiting_for(
    env: &Env,
    class: &str,
    kind: &str,
    evidence: Option<Value>,
    grants_standing: bool,
) -> String {
    let id = uuid::Uuid::now_v7().simple().to_string();
    let now = now_unix_ms();
    let store = store(env);
    store.ensure_browser_tables().unwrap();
    let gate = BrowserGate {
        request_id: id.clone(),
        decision_id: format!("decision-{id}"),
        operation_id: format!("operation-{id}"),
        lease_id: "lease".into(),
        agent: "codex".into(),
        identity: "work".into(),
        origin: "https://shop.example".into(),
        class: class.into(),
        epoch: 1,
        ticket: "ticket".into(),
        evidence: evidence.map(|e| e.to_string()),
        kind: kind.into(),
        grants_standing,
        created_at_ms: now,
        expires_at_ms: now + 600_000,
        outcome: None,
        approval_id: None,
        decided_at_ms: None,
    };
    store.insert_browser_gate(&gate).unwrap();
    id
}

fn outcome(env: &Env, id: &str) -> Option<String> {
    store(env).browser_gate(id).unwrap().unwrap().outcome
}

fn error(out: &Output) -> String {
    assert!(!out.status.success(), "{out:?}");
    String::from_utf8(out.stderr.clone()).unwrap()
}

#[test]
fn a_person_answers_browser_requests_from_the_terminal() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    let pays = json!({"amount": "1299", "currency": "EUR", "destination": "Shop"});
    let once = waiting(&env, "ask", Some(pays));
    let kept = waiting(&env, "ask", None);
    let step = waiting(&env, "human_step", None);

    let listed = String::from_utf8(env.run(&["gate"]).stdout).unwrap();
    for id in [&once, &kept, &step] {
        assert!(listed.contains(id.as_str()), "{listed}");
    }
    let rows: Value = serde_json::from_slice(&env.run(&["gate", "--json"]).stdout).unwrap();
    let row = rows.as_array().unwrap().iter().find(|r| r["id"] == *once);
    let fields = &row.unwrap()["card"]["fields"];
    assert!(
        fields
            .as_array()
            .unwrap()
            .contains(&json!(["Amount", "12.99 EUR"])),
        "{fields}"
    );

    let refused = error(&env.run(&["gate", &once, "--yes", "--remember"]));
    assert!(refused.contains("cannot be remembered"), "{refused}");
    assert_eq!(outcome(&env, &once), None);
    let yes = env.run(&["gate", &once, "--yes"]);
    assert!(yes.status.success(), "{yes:?}");
    assert_eq!(outcome(&env, &once).as_deref(), Some("approved"));
    let now = now_unix_ms();
    assert!(store(&env).list_browser_grants(now).unwrap().is_empty());
    // It is answered once.
    error(&env.run(&["gate", &once, "--deny"]));
    assert_eq!(outcome(&env, &once).as_deref(), Some("approved"));

    let remembered = env.run(&["gate", &kept, "--yes", "--remember"]);
    assert!(remembered.status.success(), "{remembered:?}");
    let grants = store(&env).list_browser_grants(now_unix_ms()).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!((&*grants[0].agent, &*grants[0].class), ("codex", "submit"));

    let refused = error(&env.run(&["gate", &step, "--yes"]));
    assert!(refused.contains("only you can do this step"), "{refused}");
    assert_eq!(outcome(&env, &step), None);
    assert!(env.run(&["gate", &step, "--deny"]).status.success());
    assert_eq!(outcome(&env, &step).as_deref(), Some("denied"));

    assert!(env.run(&["up", "--stop"]).status.success());
}

/// A site that asks for Touch ID or a passkey gets no approval from a terminal without one. The
/// card names the account, and saying no needs nothing.
#[test]
fn a_terminal_cannot_vouch_for_a_person_it_did_not_check() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    let passkey = |required: bool| {
        let ceremony = json!({"account": "agent@shop.example", "verification_required": required});
        waiting_for(&env, "passkey", "ask", Some(ceremony), false)
    };
    let strict = passkey(true);
    let listed = env.run(&["gate"]);
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert!(
        listed.contains("codex wants to sign in with its passkey"),
        "{listed}"
    );
    let refused = error(&env.run(&["gate", &strict, "--yes"]));
    assert!(
        refused.contains("asks for Touch ID or a passkey"),
        "{refused}"
    );
    assert_eq!(outcome(&env, &strict), None);
    assert!(env.run(&["gate", &strict, "--deny"]).status.success());
    let plain = passkey(false);
    let yes = env.run(&["gate", &plain, "--yes"]);
    assert!(yes.status.success(), "{yes:?}");
    assert_eq!(outcome(&env, &plain).as_deref(), Some("approved"));
    assert!(env.run(&["up", "--stop"]).status.success());
}

/// The adapter asks for a lease on `lease.sock` and keeps running; its agent then tries to answer.
#[test]
fn an_agent_that_started_a_browser_adapter_cannot_approve() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    let id = waiting(&env, "ask", None);
    std::fs::write(
        env.tmp.join("adapter.py"),
        "import os, socket, time\n\
         s = socket.socket(socket.AF_UNIX)\n\
         s.connect(os.environ['LEASES'])\n\
         s.sendall(b'{}\\n')\n\
         s.recv(4096)\n\
         open(os.environ['T'] + '/asked', 'w').close()\n\
         time.sleep(60)\n",
    )
    .unwrap();
    let agent = |answer: &str| {
        let script = format!(
            r#"/usr/bin/python3 "$T/adapter.py" & adapter=$!
            tries=0
            while [ ! -e "$T/asked" ] && [ $tries -lt 300 ]; do sleep 0.1; tries=$((tries + 1)); done
            "$BIN" gate "$ID" {answer}; code=$?
            kill $adapter; wait $adapter 2>/dev/null; exit $code"#
        );
        let _ = std::fs::remove_file(env.tmp.join("asked"));
        env.sh(&script)
            .env("LEASES", env.state.join("lease.sock"))
            .env("ID", &id)
            .output()
            .unwrap()
    };
    let refused = error(&agent("--yes"));
    assert!(refused.contains("must come from the operator"), "{refused}");
    assert_eq!(outcome(&env, &id), None);
    // Refusing only takes access away.
    let denied = agent("--deny");
    assert!(denied.status.success(), "{denied:?}");
    assert_eq!(outcome(&env, &id).as_deref(), Some("denied"));
    assert!(env.run(&["up", "--stop"]).status.success());
}

/// Once a key is enrolled, no approval is taken without its signature over this very request.
#[test]
fn an_enrolled_operator_signs_each_approval() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    let id = waiting(&env, "ask", None);
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let dir = env.state.join("state.db.presence");
    std::fs::create_dir(&dir).unwrap();
    let enrolled = json!({"Mac": {"public": key.public_key().as_ref(), "wrapped": [1]}});
    std::fs::write(dir.join("operator"), enrolled.to_string()).unwrap();

    let ask = |remember: bool| {
        let request = json!({"op": "answer_browser", "request_id": id, "approve": true,
            "remember": remember});
        control(&env, &request)
    };
    let proof = dir.join(uuid::Uuid::parse_str(&id).unwrap().to_string());
    let sign = |challenge: &[u8]| {
        let signature = key.sign(&SystemRandom::new(), challenge).unwrap();
        std::fs::write(&proof, json!({"Mac": signature.as_ref()}).to_string()).unwrap();
    };
    assert_eq!(ask(false)["status"], "error");
    sign(&[7; 32]);
    assert_eq!(ask(false)["status"], "error");
    // A signature for this request once does not leave a standing grant.
    let gate = store(&env).browser_gate(&id).unwrap().unwrap();
    sign(&challenge(&gate, false));
    assert_eq!(ask(true)["status"], "error");
    assert_eq!(outcome(&env, &id), None);
    sign(&challenge(&gate, false));
    let taken = ask(false);
    assert_eq!(taken["status"], "ok", "{taken}");
    assert_eq!(outcome(&env, &id).as_deref(), Some("approved"));
    assert!(!proof.exists());
    assert!(env.run(&["up", "--stop"]).status.success());
}

/// What an approval signs, written out here so a change to it is noticed.
fn challenge(gate: &BrowserGate, remember: bool) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("Latch browser approval v1");
    let mut field = |bytes: &[u8]| {
        hash.update(&(bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    for text in [
        &gate.request_id,
        &gate.decision_id,
        &gate.operation_id,
        &gate.lease_id,
        &gate.agent,
        &gate.identity,
        &gate.origin,
        &gate.class,
        &gate.ticket,
        &gate.kind,
    ] {
        field(text.as_bytes());
    }
    field(&[u8::from(gate.evidence.is_some())]);
    field(gate.evidence.as_deref().unwrap_or_default().as_bytes());
    field(&gate.epoch.to_be_bytes());
    field(&gate.expires_at_ms.to_be_bytes());
    field(&[u8::from(gate.grants_standing), u8::from(remember)]);
    field(&0u64.to_be_bytes());
    field(&[]);
    *hash.finalize().as_bytes()
}

/// Asks the daemon as the operator's own process, past the CLI's Touch ID prompt.
fn control(env: &Env, request: &Value) -> Value {
    use std::io::{BufRead as _, BufReader, Write as _};
    let mut socket = std::os::unix::net::UnixStream::connect(env.state.join("ctl.sock")).unwrap();
    socket.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}
