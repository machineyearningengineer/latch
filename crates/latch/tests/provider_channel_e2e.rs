#![allow(clippy::unwrap_used, clippy::panic)]
//! Real-binary check of the provider channel (SEAM C1, C5): a person pins a relay host's key, it
//! connects to the daemon's `provider.sock`, and `latch browser revoke` reaches it.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use latch_seam::decode::{b64url_decode, b64url_encode};
use latch_seam::sign::{self, ProviderTranscript, Role};
use latch_seam::types::{ChannelBinding, Envelope, PayloadType, Revoke};
use latch_seam::validate::Target;
use serde_json::{Value, json};

#[path = "support/serve_env.rs"]
mod serve_env;
use serve_env::Env;

struct Host(BufReader<UnixStream>);

impl Host {
    /// Connects and proves `key`. Returns the answer to `auth`, too.
    fn connect(env: &Env, key: &SigningKey) -> (Self, Value) {
        let socket = UnixStream::connect(env.state.join("provider.sock")).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut host = Self(BufReader::new(socket));
        let hello = host.next().unwrap();
        let kid = sign::key_id(&key.verifying_key());
        let capabilities = ["seam.provider".parse().unwrap()];
        let transcript = ProviderTranscript {
            generation: "seam/v1",
            provider_nonce: &b64url_decode(hello["nonce"].as_str().unwrap()).unwrap(),
            host_nonce: &[3; 32],
            binding: ChannelBinding::Unix,
            binding_value: &[],
            hello_capabilities: &serde_json::from_value::<Vec<_>>(hello["capabilities"].clone())
                .unwrap(),
            auth_capabilities: &capabilities,
            host_kid: &kid,
        };
        let auth = json!({"type": "auth", "generation": "seam/v1",
            "tool": {"name": "browser-relay", "version": "1"}, "capabilities": capabilities,
            "nonce": b64url_encode(&[3; 32]), "host_kid": kid,
            "proof": sign::sign_provider_transcript(key, &transcript, Role::Host, None)});
        host.0
            .get_mut()
            .write_all(format!("{auth}\n").as_bytes())
            .unwrap();
        let answer = host.next().unwrap();
        if answer["type"] == "welcome" {
            let shown = env.run(&["browser", "key"]).stdout;
            let provider = sign::public_key(String::from_utf8(shown).unwrap().trim()).unwrap();
            let (id, seq) = (
                answer["channel_id"].as_str().unwrap(),
                answer["revocation_seq"].as_u64().unwrap(),
            );
            let proof = answer["proof"].as_str().unwrap();
            sign::verify_provider_welcome(&provider, &transcript, id, seq, proof).unwrap();
        }
        (host, answer)
    }

    fn next(&mut self) -> Option<Value> {
        let mut line = String::new();
        let read = self.0.read_line(&mut line).unwrap();
        (read > 0).then(|| serde_json::from_str(&line).unwrap())
    }
}

#[test]
fn a_revoke_reaches_a_trusted_relay_host() {
    let env = Env::new();
    assert!(env.run(&["up"]).status.success());
    let socket = env.state.join("provider.sock");
    let mode = socket.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let key = SigningKey::from_bytes(&[9; 32]);
    let (mut stranger, refused) = Host::connect(&env, &key);
    assert_eq!(refused["tag"], "auth.unknown_key");
    assert_eq!(stranger.next(), None);

    let public = b64url_encode(key.verifying_key().as_bytes());
    assert!(env.run(&["browser", "trust", &public]).status.success());
    let (mut host, welcome) = Host::connect(&env, &key);
    assert_eq!(welcome["type"], "welcome", "{welcome}");
    assert_eq!(welcome["revocation_seq"], 0);
    assert_eq!(host.next().unwrap()["type"], "heartbeat");

    let mut pushed = |agent| {
        let revoke = env.run(&["browser", "revoke", "agent", agent]);
        assert!(revoke.status.success(), "{revoke:?}");
        loop {
            let frame = host.next().unwrap();
            if frame["type"] != "heartbeat" {
                assert_eq!(frame["type"], "revoke", "{frame}");
                return frame;
            }
        }
    };
    let frame = pushed("codex");
    // The first one arrived as latch looked at its log, so the next waits a whole turn.
    let first = Instant::now();
    pushed("other");
    assert!(
        first.elapsed() < Duration::from_secs(4),
        "it waited for a heartbeat"
    );
    let envelope: Envelope = serde_json::from_value(frame["revoke"].clone()).unwrap();
    let shown = env.run(&["browser", "key"]).stdout;
    let provider = sign::public_key(String::from_utf8(shown).unwrap().trim()).unwrap();
    let revoke: Revoke =
        sign::open_as(&envelope, &[provider], PayloadType::Revoke, Target::Revoke).unwrap();
    assert_eq!(*revoke.seq, 1);

    assert!(env.run(&["up", "--stop"]).status.success());
    while host.next().is_some() {}
    assert!(!socket.exists());
}
