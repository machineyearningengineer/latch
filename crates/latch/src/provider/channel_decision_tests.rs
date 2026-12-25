//! The channel once it is open: decisions and the answers that follow.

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

/// A key removed since the last look gets no decision.
#[test]
fn an_untrusted_relay_host_gets_no_decision() {
    let latch = Latch::new();
    latch.lease();
    let mut channel = latch.channel();
    let kid = channel.host_kid.clone();
    let mut ask = || {
        let frame = json!({"type": "describe", "descriptor": descriptor("op")});
        let line = Line::Whole(format!("{frame}\n").into_bytes());
        channel.answer(line, now_unix_ms()).unwrap().0.remove(0)
    };
    assert_eq!(ask()["type"], "decision");
    latch.revoke(BrowserRevoke::Device(&kid));
    assert_eq!(
        ask(),
        json!({"type": "error", "tag": "auth.unknown_key", "operation_id": "op"})
    );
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
