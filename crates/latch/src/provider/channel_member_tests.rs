//! Which of a relay host's devices may sync logins (SEAM C2, Membership).

use latch_seam::types::Member;

use super::*;

fn device_key(seed: u8) -> VerifyingKey {
    SigningKey::from_bytes(&[seed; 32]).verifying_key()
}

fn kid(seed: u8) -> String {
    sign::key_id(&device_key(seed))
}

fn request(seed: u8) -> Value {
    json!({"type": "member_request", "request_id": format!("mr-{seed}"),
        "key": b64url_encode(device_key(seed).as_bytes()), "label": "Work laptop"})
}

fn syncing() -> Proof {
    Proof {
        capabilities: names(&["seam.provider", "seam.sync"]),
        ..Proof::default()
    }
}

impl Latch {
    /// A channel that speaks `seam.sync`, past its first heartbeat.
    async fn syncing(&self) -> Host {
        let mut host = self.open_as(&syncing(), QUIET).await;
        assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
        host
    }

    fn allow(&self, seed: u8) -> bool {
        let host = sign::key_id(&host_key().verifying_key());
        self.store().grant_device(&host, &kid(seed), 7).unwrap()
    }
}

impl Host {
    /// Asks about the devices, then reads the log: latch has read each question before it
    /// answers. Returns the devices it granted before that answer, and the answer.
    async fn sync(&mut self, seeds: &[u8]) -> (Vec<String>, Value) {
        for seed in seeds {
            self.send(&request(*seed)).await;
        }
        self.send(&json!({"type": "revocation_sync", "after_seq": self.log.applied}))
            .await;
        let mut members = Vec::new();
        loop {
            let frame = self.frame().await.unwrap();
            match frame["type"].as_str() {
                Some("member") => members.push(self.member(&frame, seeds)),
                Some("revocations") => return (members, frame),
                _ => panic!("{frame}"),
            }
        }
    }

    /// The device a grant names, checked as the contract says.
    fn member(&self, frame: &Value, asked: &[u8]) -> String {
        let member: Member = self.opened(&frame["member"], PayloadType::Member, Target::Member);
        let asked: Vec<String> = asked.iter().map(|s| kid(*s)).collect();
        let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
        meaning::check_member(&member, &asked).unwrap();
        assert_eq!(*member.granted_at_ms, 7);
        member.key_id.to_string()
    }
}

/// A person allows one device while the relay host listens. The other keeps waiting.
#[tokio::test]
async fn a_relay_host_hears_which_device_a_person_allowed() {
    let latch = Latch::new();
    let mut host = latch.syncing().await;
    assert_eq!(host.sync(&[1, 2]).await.0, [""; 0]);
    assert!(latch.allow(2));
    let frame = host.frame().await.unwrap();
    assert_eq!(host.member(&frame, &[1, 2]), kid(2));
    // It never took that one: it asks again, and is told again.
    assert_eq!(host.sync(&[1, 2]).await.0, [kid(2)]);
}

/// The grant is there before the log's answer, though nobody was connected when it was made.
#[tokio::test]
async fn a_grant_made_while_the_relay_host_was_away_comes_with_its_sync() {
    let latch = Latch::new();
    latch.syncing().await.sync(&[1]).await;
    assert!(latch.allow(1));
    assert_eq!(latch.syncing().await.sync(&[1]).await.0, [kid(1)]);
}

/// A relay host refuses a grant it did not ask for, and has a channel for each of its sessions.
#[tokio::test]
async fn only_the_channel_that_asked_hears_the_grant() {
    let latch = Latch::new();
    let (mut asked, mut other) = (latch.syncing().await, latch.syncing().await);
    asked.sync(&[1]).await;
    other.sync(&[2]).await;
    assert!(latch.allow(1));
    let frame = asked.frame().await.unwrap();
    assert_eq!(asked.member(&frame, &[1]), kid(1));
    latch.revoke(BrowserRevoke::Agent("codex"));
    assert_eq!(other.frame().await.unwrap()["type"], "revoke");
}

/// Removed while the relay host was away: it hears the removal, and no grant, when it is back.
#[tokio::test]
async fn a_relay_host_that_was_away_hears_a_device_was_removed() {
    let latch = Latch::new();
    let mut before = latch.syncing().await;
    before.sync(&[1, 2]).await;
    assert!(latch.allow(1) && latch.allow(2));
    drop(before);
    latch.revoke(BrowserRevoke::Device(&kid(1)));

    let mut host = latch.syncing().await;
    assert_eq!(host.log.head, 1);
    let (members, log) = host.sync(&[1, 2]).await;
    assert_eq!(members, [kid(2)]);
    let entry = host.revoked(&log["revokes"][0]);
    assert_eq!(
        serde_json::to_value(&entry.target).unwrap(),
        json!({"type": "device", "kid": kid(1)})
    );
}

/// Whether it was waiting or allowed, a removed device never becomes a member again.
#[tokio::test]
async fn a_removed_device_stays_out() {
    let latch = Latch::new();
    let mut host = latch.syncing().await;
    host.sync(&[1, 2]).await;
    assert!(latch.allow(1));
    host.frame().await.unwrap();
    for seed in [1, 2] {
        latch.revoke(BrowserRevoke::Device(&kid(seed)));
        let frame = host.frame().await.unwrap();
        assert_eq!(
            host.apply(&frame),
            json!({"type": "device", "kid": kid(seed)})
        );
        assert!(!latch.allow(seed));
    }
    assert_eq!(host.sync(&[1, 2]).await.0, [""; 0]);
}

/// The revoke goes out before anything that could look like the device is still allowed.
#[test]
fn a_device_allowed_and_removed_between_looks_is_never_granted() {
    let latch = Latch::new();
    let mut channel = latch.channel();
    let ask = Line::Whole(format!("{}\n", request(1)).into_bytes());
    assert_eq!(channel.answer(ask, 5).unwrap(), (vec![], true));
    assert!(latch.allow(1));
    latch.revoke(BrowserRevoke::Device(&kid(1)));
    let (frames, _) = channel.look(false, 9).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "revoke");
}

/// Allowed since the last look: the sync that completes still has the grant, ahead of the log.
#[test]
fn a_sync_brings_a_grant_made_since_the_last_look() {
    let latch = Latch::new();
    let mut channel = latch.channel();
    let ask = Line::Whole(format!("{}\n", request(1)).into_bytes());
    assert_eq!(channel.answer(ask, 5).unwrap(), (vec![], true));
    assert!(latch.allow(1));
    let sync = Line::Whole(b"{\"type\":\"revocation_sync\",\"after_seq\":0}\n".to_vec());
    let (frames, _) = channel.answer(sync, 6).unwrap();
    let types: Vec<_> = frames.iter().map(|f| &f["type"]).collect();
    assert_eq!(types, ["member", "revocations"]);
    assert_eq!(channel.look(false, 7).unwrap(), (vec![], true));
}

/// With as many waiting as latch keeps, one more gets no answer and leaves no record. The channel
/// stays open, and the device is recorded once there is room.
#[test]
fn a_device_past_the_waiting_limit_is_asked_about_again_later() {
    let latch = Latch::new();
    let mut channel = latch.channel();
    let ask = |seed| Line::Whole(format!("{}\n", request(seed)).into_bytes());
    let past = u8::try_from(crate::store::MAX_WAITING_DEVICES).unwrap() + 1;
    for seed in 1..=past {
        assert_eq!(channel.answer(ask(seed), 5).unwrap(), (vec![], true));
    }
    let host = sign::key_id(&host_key().verifying_key());
    assert_eq!(latch.store().device(&host, &kid(past)).unwrap(), None);
    assert!(latch.allow(1));
    channel.answer(ask(past), 6).unwrap();
    assert!(latch.store().device(&host, &kid(past)).unwrap().is_some());
}

/// A relay host that did not agree to `seam.sync` cannot ask, and nothing is recorded.
#[tokio::test]
async fn a_relay_host_without_sync_asks_about_no_device() {
    let latch = Latch::new();
    let mut host = latch.open(QUIET).await;
    host.frame().await.unwrap();
    host.send(&request(1)).await;
    let answer = host.frame().await.unwrap();
    assert_eq!(answer["tag"], "meaning.no_common_capability");
    assert_eq!(latch.store().devices().unwrap(), []);
}

/// One whose own key was removed is refused, and hears of no grant made before.
#[test]
fn an_untrusted_relay_host_hears_of_no_device() {
    let latch = Latch::new();
    let mut channel = latch.channel();
    let ask = |seed| Line::Whole(format!("{}\n", request(seed)).into_bytes());
    channel.answer(ask(1), 5).unwrap();
    assert!(latch.allow(1));
    latch.revoke(BrowserRevoke::Device(&sign::key_id(
        &host_key().verifying_key(),
    )));
    let (frames, _) = channel.answer(ask(2), 6).unwrap();
    assert_eq!(
        frames,
        [json!({"type": "error", "tag": "auth.unknown_key"})]
    );
    let sync = Line::Whole(b"{\"type\":\"revocation_sync\",\"after_seq\":0}\n".to_vec());
    let (frames, _) = channel.answer(sync, 6).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "revocations");
}

/// latch reads a request exactly as the contract does.
#[test]
fn a_member_request_is_read_strictly() {
    let latch = Latch::new();
    let with = |field: &str, value: Value| {
        let mut frame = request(1);
        frame[field] = value;
        frame
    };
    let weak = b64url_encode(&[&[1][..], &[0; 31]].concat());
    let mut cases = vec![
        with("label", json!("é".repeat(64))),
        with("label", json!("a\u{202e}b")),
        with("request_id", json!("_-9")),
        with("label", json!("")),
        with("label", json!("é".repeat(65))),
        with("label", json!("a\tb")),
        with("label", json!("a\u{7f}")),
        with("label", json!(null)),
        with("request_id", json!("a b")),
        with("request_id", json!("a".repeat(65))),
        with("key", json!("AA")),
        with("extra", json!(1)),
    ];
    let mut short = request(1);
    short.as_object_mut().unwrap().remove("label");
    cases.push(short);
    for case in cases {
        let line = case.to_string();
        let theirs = decode_value(Target::HostToProvider, line.as_bytes()).is_ok();
        let ours = MemberRequest::decode(line.as_bytes());
        assert_eq!(ours.err(), (!theirs).then_some("schema.invalid"), "{line}");
    }
    // The contract leaves a key's point to whoever uses it.
    let ask = Line::Whole(format!("{}\n", with("key", json!(weak))).into_bytes());
    let (frames, open) = latch.channel().answer(ask, 5).unwrap();
    assert_eq!(
        (&frames[0]["tag"], open),
        (&json!("auth.bad_signature"), true)
    );
    assert_eq!(latch.store().devices().unwrap(), []);
}
