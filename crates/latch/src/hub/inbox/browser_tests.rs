use super::*;
use latch_seam::sign::open_as;
use latch_seam::types::{Approval, ApprovalOutcome, Envelope, PayloadType};
use latch_seam::validate::Target;

fn gate(id: &str, kind: &str) -> BrowserGate {
    let now = now_unix_ms();
    BrowserGate {
        request_id: id.into(),
        decision_id: format!("decision-{id}"),
        operation_id: "op-1".into(),
        lease_id: "lease-1".into(),
        agent: "agent-a".into(),
        identity: "mac-chrome".into(),
        origin: "https://shop.example".into(),
        class: "submit".into(),
        epoch: 3,
        ticket: "ticket-3".into(),
        evidence: None,
        kind: kind.into(),
        grants_standing: kind == "ask",
        created_at_ms: now,
        expires_at_ms: now + 60_000,
        outcome: None,
        approval_id: None,
    }
}

#[test]
fn the_challenge_binds_every_field_and_the_remember_choice() {
    let base = gate("r1", "ask");
    let of = |g: &BrowserGate| challenge(g, false, b"nonce", 7);
    let changes: [fn(&mut BrowserGate); 15] = [
        |g| g.request_id.push('x'),
        |g| g.decision_id.push('x'),
        |g| g.operation_id.push('x'),
        |g| g.lease_id.push('x'),
        |g| g.agent.push('x'),
        |g| g.identity.push('x'),
        |g| g.origin.push('x'),
        |g| g.class.push('x'),
        |g| g.ticket.push('x'),
        |g| g.kind.push('x'),
        |g| g.epoch += 1,
        |g| g.expires_at_ms += 1,
        |g| g.grants_standing = false,
        |g| g.evidence = Some(String::new()),
        // Moving a byte across a field boundary is a different gate.
        |g| {
            let c = g.identity.remove(0);
            g.agent.push(c);
        },
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut other = base.clone();
        change(&mut other);
        assert_ne!(of(&base), of(&other), "change {i}");
    }
    assert_ne!(of(&base), challenge(&base, true, b"nonce", 7));
    assert_ne!(of(&base), challenge(&base, false, b"other", 7));
    assert_ne!(of(&base), challenge(&base, false, b"nonce", 8));
}

#[test]
fn an_agent_repeating_itself_is_announced_once_until_answered() {
    let (a, b) = (gate("a", "ask"), gate("b", "ask"));
    let mut other_site = gate("c", "ask");
    other_site.origin = "https://other.example".into();
    let step = gate("d", "human_step");
    assert_eq!(
        to_announce(vec![a, b.clone(), other_site, step]),
        ["a", "c", "d"]
    );
    // Once the first is answered it leaves the list, and the one still waiting is announced.
    assert_eq!(to_announce(vec![b]), ["b"]);
}

#[tokio::test]
async fn an_answer_reaches_the_provider_channel_once_signed_by_the_hub() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hub.toml");
    std::fs::write(&config, "[hub]\n").unwrap();
    let key = dir.path().join("master.key");
    let state = HubState::init(dir.path().join("state"), config, Some(&key)).unwrap();
    let store = open(&state).unwrap();
    for (id, kind) in [("yes", "ask"), ("no", "ask"), ("step", "human_step")] {
        store.insert_browser_gate(&gate(id, kind)).unwrap();
    }
    let mut answers = state.browser_answers.subscribe();

    assert_eq!(
        answer(&state, "yes", true, true).unwrap()["approved"],
        "yes"
    );
    assert_eq!(answer(&state, "no", false, false).unwrap()["denied"], "no");
    for (id, outcome) in [
        ("yes", ApprovalOutcome::Approved),
        ("no", ApprovalOutcome::Denied),
    ] {
        let sent = answers.try_recv().unwrap();
        let envelope: Envelope = serde_json::from_value(sent.envelope).unwrap();
        let approval: Approval = open_as(
            &envelope,
            &[state.hub_identity.verifying_key()],
            PayloadType::Approval,
            Target::Approval,
        )
        .unwrap();
        assert_eq!(
            (sent.request_id.as_str(), approval.request_id.as_str()),
            (id, id)
        );
        assert_eq!(approval.outcome, outcome);
    }
    // A second answer, and approving a human step, send nothing.
    assert!(answer(&state, "yes", true, true).is_err());
    assert!(answer(&state, "step", true, false).is_err());
    assert!(answers.try_recv().is_err());
    assert_eq!(grants(&store, now_unix_ms()).unwrap().len(), 1);
}
