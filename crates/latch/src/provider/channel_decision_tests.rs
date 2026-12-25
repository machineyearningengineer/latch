//! The channel once it is open: decisions, the answers that follow, and receipts.

use super::*;

/// The gate a decision opened.
fn gate(decision: &Decision) -> String {
    let verdict = serde_json::to_value(&decision.verdict).unwrap();
    assert_eq!(verdict["type"], "gate", "{verdict}");
    verdict["request_id"].as_str().unwrap().to_owned()
}

/// The relay host can act on what latch sends: the decision, then the person's answer, once.
#[tokio::test]
async fn a_relay_host_gets_its_decision_and_then_the_answer() {
    let latch = Latch::new();
    latch.lease();
    let mut host = latch.open(QUIET).await;
    assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
    for approved in [true, false] {
        let asked = descriptor(if approved { "yes" } else { "no" });
        let decision = host.ask(&asked).await;
        let request_id = gate(&decision);
        let held = |request_id| meaning::Held {
            operation_id: asked["operation_id"].as_str().unwrap(),
            origin: "https://shop.example",
            class: decision.class,
            epoch: 4,
            driver_since: None,
            ticket: Some("t-1"),
            request_id,
            decision_id: request_id.map(|_| decision.decision_id.as_str()),
            evidence: None,
        };
        let clock = meaning::Clock {
            now_ms: now_unix_ms() as u64,
            consumed: &[],
        };
        assert_eq!(serde_json::to_value(decision.class).unwrap(), "submit");
        meaning::check_decision(&decision, &held(None), &clock).unwrap();
        latch.person(&request_id, approved);
        let answer = host.approval().await;
        meaning::check_approval(&answer, &held(Some(&request_id)), &clock).unwrap();
        let outcome = if approved { "approved" } else { "denied" };
        assert_eq!(serde_json::to_value(answer.outcome).unwrap(), outcome);
    }
    // Neither answer comes twice, and what gets none does not hold up the next question.
    tokio::time::sleep(FAST.look * 10).await;
    let human =
        json!({"type": "human", "identity": "work", "op": "takeover", "epoch": 4, "at_ms": 1});
    let describe = json!({"type": "describe", "descriptor": human});
    host.send(&describe).await;
    let mut socket = descriptor("socket");
    for (member, value) in [
        ("type", json!("page")),
        ("op", json!("websocket")),
        ("reported_only", json!(true)),
    ] {
        socket[member] = value;
    }
    host.send(&json!({"type": "describe", "descriptor": socket}))
        .await;
    assert_eq!(*host.ask(&descriptor("next")).await.operation_id, *"next");
}

/// A relay host that comes back asks again, and gets the same gate and the answer it missed.
/// Another relay host, or one that comes back after a revoke, gets no answer.
#[tokio::test]
async fn an_answer_waits_for_the_relay_host_that_asked() {
    let latch = Latch::new();
    latch.lease();
    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    let request_id = gate(&host.ask(&descriptor("op")).await);
    drop(host);
    latch.person(&request_id, true);

    let mut host = latch.open(QUIET).await;
    let first = host.approval().await;
    assert_eq!(*first.request_id, *request_id);
    assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
    // It asked again before it read that one, so the answer follows its decision too.
    assert_eq!(gate(&host.ask(&descriptor("op")).await), request_id);
    assert_eq!(host.approval().await.approval_id, first.approval_id);
    drop(host);

    latch.revoke(BrowserRevoke::Agent("codex"));
    let mut host = latch.open(QUIET).await;
    assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
    let decision = host.ask(&descriptor("op")).await;
    let verdict = serde_json::to_value(&decision.verdict).unwrap();
    assert_eq!(verdict, json!({"type": "deny", "reason": "revoked"}));
}

fn receipt(operation_id: &str, seq: u64, approval_id: Option<&str>) -> Value {
    let mut receipt = json!({"operation_id": operation_id, "epoch": 4, "seq": seq,
        "outcome": {"type": "done"}, "at_ms": 7});
    if let Some(id) = approval_id {
        receipt["approval_id"] = json!(id);
    }
    json!({"type": "receipt", "receipt": receipt})
}

impl Host {
    /// Sends each descriptor and each receipt, and checks that latch refuses it with its tag.
    async fn refuses(&mut self, sent: &[((Value, Value), &str)]) {
        for ((asked, ended), tag) in sent {
            for frame in [&json!({"type": "describe", "descriptor": asked}), ended] {
                self.send(frame).await;
                let error = json!({"type": "error", "tag": tag, "operation_id": "bad"});
                assert_eq!(self.frame().await.unwrap(), error, "{frame}");
            }
        }
    }

    /// Sends `frame`, a receipt, and checks that latch's answer is its acknowledgement.
    async fn acked(&mut self, frame: &Value) {
        self.send(frame).await;
        let ack = self.frame().await.unwrap();
        let receipt = &frame["receipt"];
        let (id, seq) = (
            receipt["operation_id"].as_str().unwrap(),
            receipt["seq"].as_u64().unwrap(),
        );
        assert_eq!(ack["type"], "receipt_ack", "{ack}");
        let named = (
            ack["operation_id"].as_str().unwrap(),
            ack["seq"].as_u64().unwrap(),
        );
        meaning::check_receipt_ack(named.0, named.1, &[(id, seq)]).unwrap();
    }
}

/// Each copy of a receipt is acknowledged, on any channel and in any order, and latch keeps one
/// record of the operation: what its first receipt said.
#[tokio::test]
async fn a_receipt_is_acknowledged_every_time_and_recorded_once() {
    let latch = Latch::new();
    let kid = sign::key_id(&host_key().verifying_key());
    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    let mut refused = receipt("no", 9, None);
    refused["receipt"]["outcome"] = json!({"type": "refused", "reason": "takeover"});
    host.acked(&refused).await;
    host.acked(&receipt("op", 3, None)).await;
    let store = latch.store();
    let kept = store.browser_receipt(&kid, "op").unwrap().unwrap();
    assert_eq!(
        (kept.seq, kept.epoch, &*kept.outcome, kept.at_ms),
        (3, 4, "done", 7)
    );
    let other = store.browser_receipt(&kid, "no").unwrap().unwrap();
    assert_eq!(
        (&*other.outcome, other.reason.as_deref()),
        ("refused", Some("takeover"))
    );
    drop(host);

    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    host.acked(&receipt("op", 3, None)).await;
    let mut later = receipt("op", 5, None);
    later["receipt"]["outcome"] = json!({"type": "unknown"});
    host.acked(&later).await;
    assert_eq!(store.browser_receipt(&kid, "op").unwrap(), Some(kept));
}

/// latch keeps the caller a descriptor or a receipt names if both sides speak `seam.caller_meta`,
/// and refuses one from a relay host that did not say so.
#[tokio::test]
async fn a_caller_is_kept_where_both_sides_agreed_to_name_one() {
    let latch = Latch::new();
    latch.lease();
    let kid = sign::key_id(&host_key().verifying_key());
    let speaks = Proof {
        capabilities: names(&["seam.caller_meta", "seam.provider"]),
        ..Proof::default()
    };
    let caller = |tag: &str| json!({"org.job-harness/acp-session": tag});
    let named = |id: &str, tag: &str| {
        let mut asked = descriptor(id);
        asked["caller"] = caller(tag);
        let mut ended = receipt(id, 1, None);
        ended["receipt"]["caller"] = caller(tag);
        (asked, ended)
    };

    let mut host = latch.open_as(&speaks, QUIET).await;
    host.frame().await.unwrap();
    let (asked, ended) = named("op", "acp-1");
    let decision = host.ask(&asked).await;
    host.acked(&ended).await;
    let store = latch.store();
    let logged = store.browser_decision(&decision.decision_id).unwrap();
    assert_eq!(logged.unwrap().acp_session.as_deref(), Some("acp-1"));
    let kept = store.browser_receipt(&kid, "op").unwrap().unwrap();
    assert_eq!(kept.acp_session.as_deref(), Some("acp-1"));

    // Naming none, or an empty one, is allowed too.
    let mut empty = receipt("none", 2, None);
    host.acked(&empty).await;
    empty["receipt"]["operation_id"] = json!("empty");
    empty["receipt"]["caller"] = json!({});
    host.acked(&empty).await;
    for id in ["none", "empty"] {
        let kept = store.browser_receipt(&kid, id).unwrap().unwrap();
        assert_eq!(kept.acp_session, None);
    }

    // What the contract does not allow as a tag is refused, and nothing is recorded.
    let long = "a".repeat(129);
    let mut refused = Vec::new();
    for tag in ["", "a b", ":a", "a\n", &long] {
        refused.push((named("bad", tag), "schema.invalid"));
    }
    let mut other = named("bad", "acp-1");
    other.0["caller"]["org.job-harness/job"] = json!("7");
    other.1["receipt"]["caller"]["org.job-harness/job"] = json!("7");
    refused.push((other, "schema.invalid"));
    host.refuses(&refused).await;
    drop(host);

    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    let unagreed = named("bad", "acp-1");
    host.refuses(&[(unagreed, "meaning.no_common_capability")])
        .await;
    assert_eq!(store.browser_receipt(&kid, "bad").unwrap(), None);
    assert!(store.browser_gate_of(&kid, "bad").unwrap().is_none());
}

/// A receipt may name only an approval latch issued for its own operation.
#[tokio::test]
async fn a_receipt_naming_another_operations_approval_is_refused() {
    let latch = Latch::new();
    latch.lease();
    let kid = sign::key_id(&host_key().verifying_key());
    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    let request_id = gate(&host.ask(&descriptor("op")).await);
    latch.person(&request_id, true);
    let approval_id = host.approval().await.approval_id.to_string();
    for (operation_id, approval) in [("other", &*approval_id), ("op", "unissued")] {
        host.send(&receipt(operation_id, 1, Some(approval))).await;
        assert_eq!(
            host.frame().await.unwrap(),
            json!({"type": "error", "tag": "meaning.approval_consumed",
                "operation_id": operation_id})
        );
        let kept = latch.store().browser_receipt(&kid, operation_id).unwrap();
        assert_eq!(kept, None);
    }
    host.acked(&receipt("op", 2, Some(&approval_id))).await;
    let kept = latch.store().browser_receipt(&kid, "op").unwrap().unwrap();
    assert_eq!(kept.approval_id, Some(approval_id.clone()));

    // Another relay host's operation of the same name is another operation.
    let issued = |kid: &str| latch.store().approval_issued(kid, "op", &approval_id);
    assert!(issued(&kid).unwrap() && !issued("host-2").unwrap());
}

/// A key removed since the last look gets no decision, and its receipt no record.
#[test]
fn an_untrusted_relay_host_gets_no_answer() {
    let latch = Latch::new();
    latch.lease();
    let mut channel = latch.channel();
    let kid = channel.host_kid.clone();
    let mut say = |frame: Value| {
        let line = Line::Whole(format!("{frame}\n").into_bytes());
        channel.answer(line, now_unix_ms()).unwrap().0.remove(0)
    };
    let ask = json!({"type": "describe", "descriptor": descriptor("op")});
    assert_eq!(say(ask.clone())["type"], "decision");
    latch.revoke(BrowserRevoke::Device(&kid));
    for frame in [ask, receipt("op", 1, None)] {
        assert_eq!(
            say(frame),
            json!({"type": "error", "tag": "auth.unknown_key", "operation_id": "op"})
        );
    }
    assert_eq!(latch.store().browser_receipt(&kid, "op").unwrap(), None);
}

/// An answer that no longer counts is not sent, nor one to a relay host whose key is gone.
#[test]
fn an_answer_is_sent_while_it_counts_and_the_key_is_pinned() {
    let latch = Latch::new();
    latch.lease();
    let now = now_unix_ms();
    let frame = json!({"type": "describe", "descriptor": descriptor("op")});
    let line = Line::Whole(format!("{frame}\n").into_bytes());
    let mut asking = latch.channel();
    asking.answer(line, now).unwrap();
    let gate = latch
        .store()
        .browser_gate_of(&asking.host_kid, "op")
        .unwrap();
    let request_id = gate.unwrap().request_id;
    browser_policy::answer(&latch.store(), &request_id, true, false, now).unwrap();
    let sent = |at| {
        let (frames, _) = latch.channel().look(false, at).unwrap();
        frames.iter().filter(|f| f["type"] == "approval").count()
    };
    assert_eq!(sent(now), 1);
    assert_eq!(sent(now + browser_policy::APPROVAL_TTL_MS), 0);
    latch.revoke(BrowserRevoke::Device(&asking.host_kid));
    assert_eq!(sent(now), 0);
}

/// A sign-in with an agent passkey: a person is asked, and the relay host can sign with what
/// latch sends back. A relay host that lost the channel gets the same answer again.
#[tokio::test]
async fn a_relay_host_gets_a_passkey_approval_it_can_sign_with() {
    use latch_seam::passkey::{HeldCeremony, check_passkey_approval};
    use latch_seam::types::{PasskeyApproval, PasskeyCeremony};

    let latch = Latch::new();
    latch.lease();
    let ceremony = json!({"operation_id": "op", "identity": "work", "lease_id": "lease",
        "epoch": 4, "browser_run": "run", "browser_request": 1,
        "challenge": "AAAAAAAAAAAAAAAAAAAAAA", "rp_id": "shop.example",
        "origin": "https://login.shop.example", "account": "agent@shop.example",
        "credential": "pk-1", "verification_required": true});
    let request = json!({"type": "passkey_request", "ceremony": ceremony});
    let mut host = latch.open_with(QUIET, PASSKEYS_TOO).await;
    host.frame().await.unwrap();
    host.send(&request).await;
    let id = loop {
        let waiting = latch.store().list_pending_browser_gates(now_unix_ms());
        if let Some(gate) = waiting.unwrap().pop() {
            break gate.request_id;
        }
        tokio::time::sleep(FAST.look).await;
    };
    let verified = browser_policy::By::Verified;
    browser_policy::answer_by(&latch.store(), &id, true, false, verified, now_unix_ms()).unwrap();

    let mut approvals = Vec::new();
    for again in [false, true] {
        if again {
            host = latch.open_with(QUIET, PASSKEYS_TOO).await;
        }
        let frame = host.frame().await.unwrap();
        assert_eq!(frame["type"], "passkey_approval", "{frame}");
        let kind = PayloadType::PasskeyApproval;
        let said: PasskeyApproval = host.opened(&frame["approval"], kind, Target::PasskeyApproval);
        let held: PasskeyCeremony = serde_json::from_value(ceremony.clone()).unwrap();
        let held = HeldCeremony {
            agent: "codex",
            ceremony: &held,
        };
        let clock = meaning::Clock {
            now_ms: u64::try_from(now_unix_ms()).unwrap(),
            consumed: &[],
        };
        check_passkey_approval(&said, &held, &clock).unwrap();
        assert!(*said.user_verified);
        approvals.push(said.approval_id.to_string());
        if again {
            assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
        }
    }
    assert_eq!(approvals[0], approvals[1]);
    // Its receipt may name that approval, and then nothing is sent again.
    host.acked(&receipt("op", 1, Some(&approvals[0]))).await;
    let mut host = latch.open_with(QUIET, PASSKEYS_TOO).await;
    assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");

    // A refusal names the operation, so the relay host can answer the page.
    let mut elsewhere = request.clone();
    elsewhere["ceremony"]["identity"] = json!("home");
    host.send(&elsewhere).await;
    let refused = host.frame().await.unwrap();
    let said = (&refused["tag"], &refused["operation_id"]);
    assert_eq!(said, (&json!("auth.scope"), &json!("op")));
    // One that holds no passkeys has none to ask about.
    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    host.send(&request).await;
    let refused = host.frame().await.unwrap();
    assert_eq!(refused["tag"], "meaning.no_common_capability");
}
