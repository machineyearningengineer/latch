#![allow(clippy::unwrap_used, clippy::panic)]
//! `latch-seam` plays the relay host: it proves its key, checks latch's, and checks every frame
//! against the contract.

use std::path::Path;

use ed25519_dalek::SigningKey;
use latch_seam::decode::{b64url_encode, decode_bytes, decode_value};
use latch_seam::meaning::{self, RevocationLog, check_heartbeat, check_revocations, check_revoke};
use latch_seam::sign::{self, ProviderTranscript, Role};
use latch_seam::types::{
    Approval, Capability, ChannelBinding, Decision, Descriptor, Envelope, Heartbeat, PayloadType,
    Revoke,
};
use latch_seam::validate::Target;
use tokio::io::{AsyncBufReadExt as _, Lines as TokioLines};

use super::*;
use crate::custody::crypto::MasterKey;
use crate::provider::hosts::relay_host;
use crate::store::{AgentGrant, BrowserLease, BrowserRevoke};

#[path = "channel_decision_tests.rs"]
mod decisions;

const FAST: Times = Times {
    beat: Duration::from_millis(60),
    look: Duration::from_millis(5),
    wait: Duration::from_secs(5),
};

/// Beats once, then only looks.
const QUIET: Times = Times {
    beat: Duration::from_secs(3600),
    ..FAST
};

/// What the tests of the decisions need from the contract.
pub(in crate::provider) mod testing {
    use super::*;

    /// The payload of a decision `key` signed, checked as the contract says.
    pub fn open_decision(key: &ProviderKey, envelope: &Value) -> Value {
        let envelope: Envelope = serde_json::from_value(envelope.clone()).unwrap();
        let key = VerifyingKey::from_bytes(&key.public()).unwrap();
        let opened: Decision =
            sign::open_as(&envelope, &[key], PayloadType::Decision, Target::Decision).unwrap();
        serde_json::to_value(opened).unwrap()
    }

    pub fn page_or_action(page: bool, lease: Option<&str>, identity: &str) -> Descriptor {
        let mut d = descriptor("op");
        d["identity"] = json!(identity);
        if page {
            d["type"] = json!("page");
            d["op"] = json!("request");
        }
        match lease {
            Some(id) => d["lease_id"] = json!(id),
            None => drop(d.as_object_mut().unwrap().remove("lease_id")),
        }
        serde_json::from_value(d).unwrap()
    }
}

/// A submit on the shop, under the lease [`Latch::lease`] issues.
fn descriptor(operation_id: &str) -> Value {
    json!({"type": "action", "operation_id": operation_id, "lease_id": "lease", "identity": "work",
        "op": "click", "class": "submit", "origin": "https://shop.example",
        "url": "https://shop.example/cart", "epoch": 4, "ticket": "t-1", "at_ms": now_unix_ms()})
}

struct Latch {
    _dir: tempfile::TempDir,
    provider: Arc<Provider>,
    stop: watch::Sender<bool>,
}

impl Latch {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let latch = Self {
            _dir: dir,
            provider: Arc::new(Provider::new(
                db,
                ProviderKey::from_master(&MasterKey::generate().unwrap()),
            )),
            stop: watch::channel(false).0,
        };
        latch.store().ensure_browser_tables().unwrap();
        let pinned = relay_host(&b64url_encode(host_key().verifying_key().as_bytes()), 1).unwrap();
        assert!(latch.store().trust_relay_host(&pinned).unwrap());
        latch
    }

    fn store(&self) -> Store {
        Store::open(&self.provider.db).unwrap()
    }

    fn key(&self) -> VerifyingKey {
        VerifyingKey::from_bytes(&self.provider.key.public()).unwrap()
    }

    fn revoke(&self, target: BrowserRevoke<'_>) {
        self.store().revoke_browser(target, 5).unwrap();
    }

    /// Grants codex the Identity `work`, and issues `lease` under the grant.
    fn lease(&self) {
        let now = now_unix_ms();
        let grant = AgentGrant {
            id: "grant".into(),
            agent: "codex".into(),
            identities: vec!["work".into()],
            scopes: vec!["act".into()],
            direct: true,
            created_at_ms: now,
            expires_at_ms: now + 3_600_000,
            revoked_at_ms: None,
        };
        let lease = BrowserLease {
            id: "lease".into(),
            grant_id: "grant".into(),
            session: None,
            agent: "codex".into(),
            identities: grant.identities.clone(),
            scopes: grant.scopes.clone(),
            issued_at_ms: now,
            expires_at_ms: grant.expires_at_ms,
            parent_expires_at_ms: grant.expires_at_ms,
            revoked_at_ms: None,
        };
        assert!(self.store().insert_agent_grant(&grant).unwrap());
        assert!(
            self.store()
                .issue_browser_lease(&lease, now)
                .unwrap()
                .is_some()
        );
    }

    /// A person's answer, as the inbox records it.
    fn person(&self, request_id: &str, approved: bool) {
        let now = now_unix_ms();
        browser_policy::answer(&self.store(), request_id, approved, false, now).unwrap();
    }

    /// An open channel's own state, with nothing sent yet.
    fn channel(&self) -> Channel {
        Channel {
            store: self.store(),
            key: self.provider.key.clone(),
            id: "c".into(),
            callers: false,
            host_kid: sign::key_id(&host_key().verifying_key()),
            passkeys: false,
            sent: 0,
            answered: BTreeSet::new(),
            beats: 0,
        }
    }

    /// Connects, and reads latch's `hello`.
    async fn connect(&self, times: Times) -> (Host, Value) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let provider = Arc::clone(&self.provider);
        tokio::spawn(provider.serve_at(ours, self.stop.subscribe(), times));
        let (read, write) = theirs.into_split();
        let mut host = Host {
            lines: BufReader::new(read).lines(),
            write,
            key: self.key(),
            id: String::new(),
            beats: 0,
            log: RevocationLog::default(),
        };
        let hello = host.next().await.unwrap();
        let text = hello.to_string();
        assert!(decode_value(Target::ProviderHandshake, text.as_bytes()).is_ok());
        assert_eq!(
            (&hello["type"], &hello["binding"]),
            (&json!("hello"), &json!("unix"))
        );
        (host, hello)
    }

    /// An open channel, its `welcome` checked.
    async fn open(&self, times: Times) -> Host {
        self.open_as(&Proof::default(), times).await
    }

    /// The same, for a relay host that names `capabilities`.
    async fn open_with(&self, times: Times, capabilities: &[&str]) -> Host {
        let proof = Proof {
            capabilities: names(capabilities),
            ..Proof::default()
        };
        self.open_as(&proof, times).await
    }

    async fn open_as(&self, proof: &Proof, times: Times) -> Host {
        let (mut host, hello) = self.connect(times).await;
        host.send(&proof.auth(&hello)).await;
        let welcome = host.next().await.unwrap();
        let text = welcome.to_string();
        assert!(decode_value(Target::ProviderHandshake, text.as_bytes()).is_ok());
        assert_eq!(welcome["type"], "welcome", "{welcome}");
        let (id, seq) = (
            welcome["channel_id"].as_str().unwrap(),
            welcome["revocation_seq"].as_u64().unwrap(),
        );
        proof.with(&hello, |transcript| {
            let signed = welcome["proof"].as_str().unwrap();
            sign::verify_provider_welcome(&self.key(), transcript, id, seq, signed).unwrap();
        });
        host.log = meaning::check_welcome(seq, host.log).unwrap();
        id.clone_into(&mut host.id);
        host
    }
}

/// What a relay host that holds passkeys for agents names.
const PASSKEYS_TOO: &[&str] = &["seam.provider", "seam.passkey"];

fn host_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn names(list: &[&str]) -> Vec<Capability> {
    list.iter().map(|c| c.parse().unwrap()).collect()
}

/// What a relay host says in `auth`.
struct Proof {
    key: SigningKey,
    /// The key it names.
    named: SigningKey,
    generation: &'static str,
    capabilities: Vec<Capability>,
    nonce: [u8; 32],
    role: Role,
}

impl Default for Proof {
    fn default() -> Self {
        Self {
            key: host_key(),
            named: host_key(),
            generation: "seam/v1",
            capabilities: names(&["seam.money", "seam.provider"]),
            nonce: [4; 32],
            role: Role::Host,
        }
    }
}

impl Proof {
    fn with<T>(&self, hello: &Value, f: impl FnOnce(&ProviderTranscript<'_>) -> T) -> T {
        let nonce = latch_seam::decode::b64url_decode(hello["nonce"].as_str().unwrap()).unwrap();
        let offered: Vec<Capability> =
            serde_json::from_value(hello["capabilities"].clone()).unwrap();
        f(&ProviderTranscript {
            generation: self.generation,
            provider_nonce: &nonce,
            host_nonce: &self.nonce,
            binding: ChannelBinding::Unix,
            binding_value: &[],
            hello_capabilities: &offered,
            auth_capabilities: &self.capabilities,
            host_kid: &sign::key_id(&self.named.verifying_key()),
        })
    }

    fn auth(&self, hello: &Value) -> Value {
        let proof = self.with(hello, |t| {
            sign::sign_provider_transcript(&self.key, t, self.role, None)
        });
        json!({"type": "auth", "generation": self.generation,
            "tool": {"name": "browser-relay", "version": "0.4.0"},
            "capabilities": self.capabilities, "nonce": b64url_encode(&self.nonce),
            "host_kid": sign::key_id(&self.named.verifying_key()), "proof": proof})
    }
}

struct Host {
    lines: TokioLines<BufReader<OwnedReadHalf>>,
    write: OwnedWriteHalf,
    key: VerifyingKey,
    id: String,
    beats: u64,
    log: RevocationLog,
}

impl Host {
    async fn send(&mut self, frame: &Value) {
        assert!(send(&mut self.write, std::slice::from_ref(frame), FAST.wait).await);
    }

    /// Asks about `descriptor`, and reads the decision.
    async fn ask(&mut self, descriptor: &Value) -> Decision {
        self.send(&json!({"type": "describe", "descriptor": descriptor}))
            .await;
        let frame = self.frame().await.unwrap();
        assert_eq!(frame["type"], "decision", "{frame}");
        self.opened(&frame["decision"], PayloadType::Decision, Target::Decision)
    }

    async fn approval(&mut self) -> Approval {
        let frame = self.frame().await.unwrap();
        assert_eq!(frame["type"], "approval", "{frame}");
        self.opened(&frame["approval"], PayloadType::Approval, Target::Approval)
    }

    /// The next frame, or `None` once latch has hung up.
    async fn next(&mut self) -> Option<Value> {
        let line = tokio::time::timeout(Duration::from_secs(10), self.lines.next_line()).await;
        let line = line.expect("latch said nothing").ok().flatten()?;
        Some(serde_json::from_str(&line).unwrap())
    }

    /// The next frame, as `ProviderToHost` allows it.
    async fn frame(&mut self) -> Option<Value> {
        let frame = self.next().await?;
        let text = frame.to_string();
        let checked = decode_value(Target::ProviderToHost, text.as_bytes());
        assert!(checked.is_ok(), "{text}");
        Some(frame)
    }

    fn opened<T: serde::de::DeserializeOwned>(
        &self,
        envelope: &Value,
        kind: PayloadType,
        target: Target,
    ) -> T {
        let envelope: Envelope = serde_json::from_value(envelope.clone()).unwrap();
        sign::open_as(&envelope, &[self.key], kind, target).unwrap()
    }

    fn beat(&mut self, frame: &Value) {
        let beat: Heartbeat = self.opened(
            &frame["heartbeat"],
            PayloadType::Heartbeat,
            Target::Heartbeat,
        );
        let channel = meaning::Channel {
            channel_id: &self.id,
            heartbeat_seq: self.beats,
            log: self.log,
        };
        check_heartbeat(&beat, &channel).unwrap();
        self.beats = *beat.seq;
    }

    fn revoked(&self, envelope: &Value) -> Revoke {
        self.opened(envelope, PayloadType::Revoke, Target::Revoke)
    }

    /// Applies a revoke latch sent by itself.
    fn apply(&mut self, frame: &Value) -> Value {
        let revoke = self.revoked(&frame["revoke"]);
        check_revoke(&revoke, self.log.applied).unwrap();
        self.log.applied = *revoke.seq;
        self.log = self.log.named(*revoke.seq);
        serde_json::to_value(&revoke.target).unwrap()
    }
}

/// Every heartbeat counts, and each revoke arrives once, in order, before the next heartbeat.
#[tokio::test]
async fn a_relay_host_hears_heartbeats_and_revokes() {
    let latch = Latch::new();
    latch.revoke(BrowserRevoke::Agent("before"));
    let mut host = latch.open(FAST).await;
    assert_eq!(host.log.head, 1);
    // The relay host was here before, and applied that one.
    host.log.applied = 1;
    let first = host.frame().await.unwrap();
    host.beat(&first);

    let kid = "FdY8-BwFAvDqqxQuaalLWKvDkpCwJujoDr9H__bm-vE";
    latch.revoke(BrowserRevoke::Lease("lease-1"));
    latch.revoke(BrowserRevoke::Agent("codex"));
    latch.revoke(BrowserRevoke::Identity("work"));
    latch.revoke(BrowserRevoke::Device(kid));
    let mut cut = Vec::new();
    while cut.len() < 4 || host.beats < 4 {
        let frame = host.frame().await.unwrap();
        if frame["type"] == "revoke" {
            cut.push(host.apply(&frame));
        } else {
            host.beat(&frame);
        }
    }
    let want = [
        json!({"type": "lease", "lease_id": "lease-1"}),
        json!({"type": "agent", "agent": "codex"}),
        json!({"type": "identity", "identity": "work"}),
        json!({"type": "device", "kid": kid}),
    ];
    assert_eq!(cut, want);
}

/// A relay host that was away reads the log page by page, and hears nothing in it twice.
#[tokio::test]
async fn a_relay_host_catches_up_page_by_page() {
    let latch = Latch::new();
    for n in 0..300 {
        latch.revoke(BrowserRevoke::Lease(&format!("lease-{n}")));
    }
    let mut host = latch.open(QUIET).await;
    assert_eq!(host.log.head, 300);
    let gap = host.frame().await.unwrap();
    assert_eq!(gap["type"], "heartbeat");
    latch.revoke(BrowserRevoke::Agent("codex"));
    let mut pages = 0;
    while !host.log.synced() {
        let after = host.log.applied;
        host.send(&json!({"type": "revocation_sync", "after_seq": after}))
            .await;
        let mut answer = host.frame().await.unwrap();
        if answer["type"] == "revoke" {
            // Sent before the first question was read: it shows the gap.
            let seq = *host.revoked(&answer["revoke"]).seq;
            host.log = host.log.named(seq);
            answer = host.frame().await.unwrap();
        }
        assert_eq!(answer["type"], "revocations", "{answer}");
        let page: Vec<Revoke> = answer["revokes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| host.revoked(e))
            .collect();
        let latest = answer["latest_seq"].as_u64().unwrap();
        host.log = check_revocations(&page, latest, host.log).unwrap();
        pages += 1;
    }
    assert_eq!((pages, host.log.applied), (2, 301));
    latch.revoke(BrowserRevoke::Agent("next"));
    let frame = host.frame().await.unwrap();
    assert_eq!(
        host.apply(&frame),
        json!({"type": "agent", "agent": "next"})
    );
}

/// An entry the relay host learned of from an answer is not sent to it again.
#[test]
fn a_synced_entry_is_not_pushed_again() {
    let latch = Latch::new();
    let mut channel = Channel {
        callers: false,
        store: latch.store(),
        key: latch.provider.key.clone(),
        id: "c".into(),
        host_kid: sign::key_id(&host_key().verifying_key()),
        sent: 0,
        answered: BTreeSet::new(),
        passkeys: false,
        beats: 0,
    };
    latch.revoke(BrowserRevoke::Agent("codex"));
    let ask = Line::Whole(b"{\"type\":\"revocation_sync\",\"after_seq\":0}\n".to_vec());
    assert_eq!(channel.answer(ask, 0).unwrap().0[0]["latest_seq"], 1);
    assert_eq!(channel.look(false, 0).unwrap(), (vec![], true));
}

/// The first fault is the answer, in the contract's order, and nothing follows it.
#[tokio::test]
async fn a_relay_host_that_proves_nothing_is_refused() {
    let latch = Latch::new();
    let other = || SigningKey::from_bytes(&[8; 32]);
    let good = Proof::default;
    let cases = [
        (
            "auth.unknown_key",
            Proof {
                key: other(),
                named: other(),
                generation: "seam/v2",
                ..good()
            },
        ),
        (
            "auth.bad_signature",
            Proof {
                key: other(),
                generation: "seam/v2",
                ..good()
            },
        ),
        (
            "auth.bad_signature",
            Proof {
                role: Role::Provider,
                ..good()
            },
        ),
        (
            "meaning.version_mismatch",
            Proof {
                generation: "seam/v2",
                capabilities: vec![],
                ..good()
            },
        ),
        (
            "meaning.no_common_capability",
            Proof {
                capabilities: names(&["seam.core"]),
                ..good()
            },
        ),
    ];
    for (tag, proof) in cases {
        let (mut host, hello) = latch.connect(FAST).await;
        host.send(&proof.auth(&hello)).await;
        let refused = host.next().await.unwrap();
        let text = refused.to_string();
        assert!(decode_value(Target::ProviderHandshake, text.as_bytes()).is_ok());
        assert_eq!(
            (&refused["type"], &refused["tag"]),
            (&json!("error"), &json!(tag))
        );
        assert_eq!(host.next().await, None, "{tag}");
    }

    // One made for another connection's nonce.
    let (mut first, hello) = latch.connect(FAST).await;
    let (mut second, _) = latch.connect(FAST).await;
    let auth = Proof::default().auth(&hello);
    second.send(&auth).await;
    assert_eq!(second.next().await.unwrap()["tag"], "auth.bad_signature");
    first.send(&auth).await;
    assert_eq!(first.next().await.unwrap()["type"], "welcome");

    // Anything else, before the proof.
    let (mut early, _) = latch.connect(FAST).await;
    early
        .send(&json!({"type": "revocation_sync", "after_seq": 0}))
        .await;
    assert_eq!(early.next().await.unwrap()["tag"], "schema.invalid");
    assert_eq!(early.next().await, None);
}

#[tokio::test]
async fn a_silent_relay_host_is_hung_up_on() {
    let latch = Latch::new();
    let times = Times {
        wait: Duration::from_millis(50),
        ..FAST
    };
    let (mut host, _) = latch.connect(times).await;
    assert_eq!(host.next().await, None);
}

/// A relay host whose key is no longer pinned hears why, and gets no further heartbeat.
#[tokio::test]
async fn an_untrusted_relay_host_loses_its_channel() {
    let latch = Latch::new();
    let mut host = latch.open(FAST).await;
    let kid = sign::key_id(&host_key().verifying_key());
    latch.revoke(BrowserRevoke::Device(&kid));
    let mut last = Value::Null;
    while let Some(frame) = host.frame().await {
        last = frame;
    }
    assert_eq!(host.apply(&last), json!({"type": "device", "kid": kid}));
    let (mut again, hello) = latch.connect(FAST).await;
    again.send(&Proof::default().auth(&hello)).await;
    assert_eq!(again.next().await.unwrap()["tag"], "auth.unknown_key");
}

#[tokio::test]
async fn a_channel_ends_with_its_daemon() {
    let latch = Latch::new();
    let mut host = latch.open(QUIET).await;
    assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
    latch.stop.send(true).unwrap();
    assert_eq!(host.next().await, None);
}

/// latch refuses what it does not offer or cannot read, and the channel goes on.
#[tokio::test]
async fn what_latch_cannot_do_is_refused() {
    let latch = Latch::new();
    let mut host = latch.open(QUIET).await;
    assert_eq!(host.frame().await.unwrap()["type"], "heartbeat");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../seam/v1/fixtures/accept");
    let mut seen = 0;
    for entry in std::fs::read_dir(root).unwrap() {
        let case: Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let Some(input) = case["input"]
            .as_str()
            .filter(|_| case["message"] == "HostToProvider")
        else {
            continue;
        };
        let frame: Value = serde_json::from_str(input).unwrap();
        host.send(&frame).await;
        if frame["type"] == "error" {
            continue;
        }
        let answer = host.frame().await.unwrap();
        if frame["type"] == "revocation_sync" {
            assert_eq!(answer["type"], "revocations");
        } else {
            if frame["type"] == "describe" {
                // A relay host tells its lost question by the operation.
                let id = &frame["descriptor"]["operation_id"];
                assert_eq!(&answer["operation_id"], id);
            }
            let why = match frame["type"].as_str() {
                // latch issued none of the contract's approvals and asked for no receipt, and
                // this relay host does not speak `seam.caller_meta`, so none may name a caller.
                Some("receipt") if frame["receipt"]["caller"].is_null() => {
                    "meaning.approval_consumed"
                }
                Some("receipt_answer") => "meaning.unknown_operation",
                _ => "meaning.no_common_capability",
            };
            assert_eq!(answer["tag"], why, "{frame}");
        }
        seen += 1;
    }
    assert!(seen >= 6, "{seen}");
    for bad in [
        json!({"type": "revocation_sync"}),
        json!({"type": "revocation_sync", "after_seq": -1}),
        json!({"type": "revocation_sync", "after_seq": 1_i64 << 53}),
        json!({"type": "revocation_sync", "after_seq": 0, "x": 1}),
        json!({"type": "auth"}),
        json!({"type": "receipt"}),
        json!({"type": "receipt_answer"}),
        json!({"type": "describe"}),
        json!({"type": "describe", "descriptor": {"operation_id": "a b"}}),
        json!([]),
    ] {
        host.send(&bad).await;
        assert_eq!(
            host.frame().await.unwrap()["tag"],
            "schema.invalid",
            "{bad}"
        );
    }
    host.write.write_all(b"{\n").await.unwrap();
    assert_eq!(host.frame().await.unwrap()["tag"], "parse.malformed");
    let long = vec![b' '; MAX_LINE + 2];
    host.write.write_all(&long).await.unwrap();
    assert_eq!(host.frame().await.unwrap()["tag"], "parse.too_large");
    assert_eq!(host.next().await, None);
}

/// `auth` changed one member at a time: latch and the contract accept the same ones.
#[test]
fn latch_reads_auth_exactly_as_the_contract_does() {
    let hello = Hello { nonce: [1; 32] }.frame();
    let good = Proof::default().auth(&hello);
    let long = |n: usize| "a".repeat(n);
    let key = good["nonce"].as_str().unwrap();
    let proof = good["proof"].as_str().unwrap();
    let values = [
        json!(null),
        json!(1),
        json!(""),
        json!("a"),
        json!("A b"),
        json!(long(43)),
        json!(long(86)),
        json!(key),
        json!(format!("{}J", &key[..42])),
        json!(proof),
        json!(format!("{}B", &proof[..85])),
        json!("seam/v12"),
        json!("seam/v0"),
        json!([]),
        json!(["a", "a"]),
        json!(["seam.x"]),
        json!({"name": "a", "version": "1"}),
        json!({"name": "A", "version": "1"}),
        json!(["a", "1"]),
    ];
    let check = |auth: &Value| {
        let text = auth.to_string();
        let ours = Auth::decode(Line::Whole(text.clone().into_bytes())).is_ok();
        let theirs = decode_bytes::<Value>(Target::ProviderHandshake, text.as_bytes()).is_ok();
        assert_eq!(ours, theirs, "{text}");
        usize::from(ours)
    };
    assert_eq!(check(&good), 1);
    let mut accepted = 0;
    for member in good.as_object().unwrap().keys() {
        let mut without = good.clone();
        without.as_object_mut().unwrap().remove(member);
        check(&without);
        for value in &values {
            let mut changed = good.clone();
            changed[member] = value.clone();
            accepted += check(&changed);
        }
    }
    assert_eq!(accepted, 7);
}
