//! The provider channel (SEAM C1, C5): one relay host's authenticated connection. Both sides
//! prove their pinned keys. Then latch sends a heartbeat every 5 seconds and each new entry of
//! its revocation log, and answers with the entries the relay host missed. It decides each
//! action the relay host describes, and sends the person's answer to one that had to wait. It
//! records how each one ended. It signs which of the relay host's paired devices may sync logins
//! (SEAM C2, Membership).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;

use super::describe::{self, Described};
use super::hosts::relay_host;
use super::shape::{GENERATION, MAX_LINE, Tool, bytes, capabilities, generation, name, opaque};
use super::{ProviderKey, decisions, passkey, receipt};
use crate::browser_policy::{self, BrowserPolicyError};
use crate::custody::oauth::now_unix_ms;
use crate::pipe::mcp::stdio::io::{Line, read_line};
use crate::store::{Revocation, Store, StoreError};

const CAPABILITY: &str = "seam.provider";

/// Lets a relay host ask which of its devices may sync logins (SEAM C2).
const SYNC: &str = "seam.sync";

/// Lets a relay host name the caller of an operation (SEAM C6).
const CALLER_META: &str = "seam.caller_meta";

/// What latch speaks here, in its order.
const CAPABILITIES: [&str; 5] = ["seam.core", CAPABILITY, SYNC, CALLER_META, PASSKEYS];

/// What a relay host names if it holds passkeys for agents.
const PASSKEYS: &str = "seam.passkey";

/// The context both proofs start with (SEAM, Signatures).
const CONTEXT: &[u8] = b"latch-seam/v1/provider\0";

const INVALID: &str = "schema.invalid";

/// The largest `Uint53`.
const MAX_SEQ: i64 = (1 << 53) - 1;

/// The channel's times.
#[derive(Debug, Clone, Copy)]
struct Times {
    /// Between heartbeats. The relay host stops after three missed.
    beat: Duration,
    /// Between looks at the revocation log, which another latch process may write.
    look: Duration,
    /// For the relay host to send `auth`, and to take each write.
    wait: Duration,
}

const TIMES: Times = Times {
    beat: Duration::from_secs(5),
    look: Duration::from_millis(250),
    wait: Duration::from_secs(10),
};

/// What latch answers relay hosts from.
pub struct Provider {
    db: PathBuf,
    key: ProviderKey,
}

impl Provider {
    #[must_use]
    pub const fn new(db: PathBuf, key: ProviderKey) -> Self {
        Self { db, key }
    }

    /// Serves one relay host until it leaves, its key is no longer pinned, or `stop`.
    #[doc(hidden)]
    pub async fn serve(self: Arc<Self>, stream: UnixStream, stop: watch::Receiver<bool>) {
        self.serve_at(stream, stop, TIMES).await;
    }

    async fn serve_at(
        self: Arc<Self>,
        stream: UnixStream,
        mut stop: watch::Receiver<bool>,
        times: Times,
    ) {
        tokio::select! {
            _ = stop.changed() => {}
            () = self.talk(stream, times) => {}
        }
    }

    async fn talk(self: Arc<Self>, stream: UnixStream, times: Times) {
        let (read, mut write) = stream.into_split();
        let mut read = Lines(BufReader::new(read), Vec::new());
        let Some(hello) = Hello::new() else {
            return;
        };
        if !send(&mut write, &[hello.frame()], times.wait).await {
            return;
        }
        let Ok(Some(line)) = tokio::time::timeout(times.wait, read.next()).await else {
            return;
        };
        let opened = blocking(move || self.open(&hello, line)).await;
        let (mut channel, welcome) = match opened {
            Some(Ok(opened)) => opened,
            Some(Err(tag)) => {
                send(&mut write, &[unopened(tag)], times.wait).await;
                return;
            }
            None => return,
        };
        if !send(&mut write, &[welcome], times.wait).await {
            return;
        }
        let mut look = tokio::time::interval(times.look);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut beaten: Option<Instant> = None;
        loop {
            let line = tokio::select! {
                _ = look.tick() => None,
                line = read.next() => match line {
                    Some(line) => Some(line),
                    None => return,
                },
            };
            // Early by one look, so a late one does not make the gap longer than a beat.
            let due = beaten.is_none_or(|at| at.elapsed() + times.look >= times.beat);
            let beat = line.is_none() && due;
            let done = blocking(move || {
                let frames = match line {
                    Some(line) => channel.answer(line, now_unix_ms()),
                    None => channel.look(beat, now_unix_ms()),
                };
                (channel, frames)
            });
            // Without the store latch cannot say what is revoked: silence stops the relay host.
            let Some((next, Ok((frames, open)))) = done.await else {
                return;
            };
            channel = next;
            if beat {
                beaten = Some(Instant::now());
            }
            if !send(&mut write, &frames, times.wait).await || !open {
                return;
            }
        }
    }

    /// Checks the relay host's `auth` in the contract's order, and answers `welcome`.
    fn open(&self, hello: &Hello, line: Line) -> Result<(Channel, Value), &'static str> {
        let auth = Auth::decode(line)?;
        // A store that cannot be read pins no key.
        let unknown = |e: StoreError| {
            eprintln!("latch: no provider channel: {e}");
            "auth.unknown_key"
        };
        let store = Store::open(&self.db).map_err(unknown)?;
        let host = store.relay_host(&auth.host_kid).map_err(unknown)?;
        let host = host.ok_or("auth.unknown_key")?;
        let transcript = |role, channel_id, seq| hello.transcript(&auth, role, channel_id, seq);
        let proven = VerifyingKey::from_bytes(&host.public_key).is_ok_and(|key| {
            bytes(&auth.proof).is_some_and(|proof| {
                let signed = transcript("host", "", "");
                key.verify_strict(&signed, &Signature::from_bytes(&proof))
                    .is_ok()
            })
        });
        if !proven {
            return Err("auth.bad_signature");
        }
        if auth.generation != GENERATION {
            return Err("meaning.version_mismatch");
        }
        let agreed = |capability| auth.capabilities.iter().any(|c| c == capability);
        if !agreed(CAPABILITY) {
            return Err("meaning.no_common_capability");
        }
        let sent = store.latest_browser_revocation().map_err(unknown)?;
        let id = uuid::Uuid::now_v7().simple().to_string();
        let proof = self
            .key
            .sign(&transcript("provider", &id, &sent.to_string()));
        let welcome = json!({"type": "welcome", "channel_id": id, "revocation_seq": sent,
            "proof": proof});
        let channel = Channel {
            store,
            key: self.key.clone(),
            id,
            syncs: agreed(SYNC),
            callers: agreed(CALLER_META),
            passkeys: agreed(PASSKEYS),
            host_kid: auth.host_kid,
            sent,
            answered: BTreeSet::new(),
            waiting: BTreeSet::new(),
            beats: 0,
        };
        Ok((channel, welcome))
    }
}

/// A channel without a socket or a clock, for the shared suite (`examples/provider.rs`).
#[doc(hidden)]
pub struct Driven {
    provider: Arc<Provider>,
    at: At,
}

enum At {
    Hello(Hello),
    Open(Box<Channel>),
    Closed,
}

impl Driven {
    /// A new channel, and latch's `hello`.
    #[must_use]
    pub fn new(provider: Arc<Provider>) -> Option<(Self, Value)> {
        let hello = Hello::new()?;
        let frame = hello.frame();
        let at = At::Hello(hello);
        Some((Self { provider, at }, frame))
    }

    /// Answers one line, given without its newline.
    pub fn line(&mut self, line: &str, now_ms: i64) -> Result<Frames, StoreError> {
        let line = Line::Whole(format!("{line}\n").into_bytes());
        match &mut self.at {
            At::Closed => Ok((Vec::new(), false)),
            At::Open(channel) => channel.answer(line, now_ms),
            At::Hello(hello) => match self.provider.open(hello, line) {
                Ok((channel, welcome)) => {
                    self.at = At::Open(Box::new(channel));
                    Ok((vec![welcome], true))
                }
                Err(tag) => {
                    self.at = At::Closed;
                    Ok((vec![unopened(tag)], false))
                }
            },
        }
    }

    /// What latch sends by itself: new revokes, answers and grants, and a heartbeat if `beat`.
    pub fn look(&mut self, beat: bool, now_ms: i64) -> Result<Frames, StoreError> {
        match &mut self.at {
            At::Open(channel) => channel.look(beat, now_ms),
            _ => Ok((Vec::new(), true)),
        }
    }
}

/// The refusal that ends a handshake.
fn unopened(tag: &str) -> Value {
    json!({"type": "error", "tag": tag, "supported": [GENERATION]})
}

/// Runs `work`, which reads the store on disk, off the async threads.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok()
}

/// Writes `frames`, one a line. False once the relay host is gone or stopped reading.
async fn send(write: &mut OwnedWriteHalf, frames: &[Value], wait: Duration) -> bool {
    let text: String = frames.iter().map(|f| format!("{f}\n")).collect();
    let sent = tokio::time::timeout(wait, write.write_all(text.as_bytes())).await;
    matches!(sent, Ok(Ok(())))
}

/// The relay host's lines. A read dropped halfway goes on where it stopped.
struct Lines(BufReader<OwnedReadHalf>, Vec<u8>);

impl Lines {
    /// `None` once it has closed the connection.
    async fn next(&mut self) -> Option<Line> {
        match read_line(&mut self.0, &mut self.1, MAX_LINE + 1).await {
            Ok(Line::Closed) | Err(_) => None,
            Ok(line) => Some(line),
        }
    }
}

/// A line's JSON object. The error is a SEAM tag.
fn object(line: Line) -> Result<(Vec<u8>, Value), &'static str> {
    let Line::Whole(line) = line else {
        return Err("parse.too_large");
    };
    if line.strip_suffix(b"\n").unwrap_or(&line).len() > MAX_LINE {
        return Err("parse.too_large");
    }
    let shape: Value = serde_json::from_slice(&line).map_err(|_| "parse.malformed")?;
    if !shape.is_object() {
        return Err(INVALID);
    }
    Ok((line, shape))
}

/// latch's side of the handshake.
struct Hello {
    nonce: [u8; 32],
}

impl Hello {
    fn new() -> Option<Self> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).ok()?;
        Some(Self { nonce })
    }

    fn frame(&self) -> Value {
        use base64::Engine as _;
        json!({"type": "hello", "generation": GENERATION,
            "tool": {"name": latch_kernel::brand::APP_NAME, "version": crate::compat::current_version()},
            "capabilities": CAPABILITIES, "binding": "unix",
            "nonce": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.nonce)})
    }

    /// What `role` signs. The channel and its place in the log are empty in the host's proof.
    fn transcript(&self, auth: &Auth, role: &str, channel_id: &str, seq: &str) -> Vec<u8> {
        fn push(out: &mut Vec<u8>, field: &[u8]) {
            let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        }
        let mut offered = Vec::new();
        for capability in CAPABILITIES {
            push(&mut offered, capability.as_bytes());
        }
        let mut asked = Vec::new();
        for capability in &auth.capabilities {
            push(&mut asked, capability.as_bytes());
        }
        let mut out = CONTEXT.to_vec();
        for field in [
            role.as_bytes(),
            auth.generation.as_bytes(),
            &self.nonce,
            &bytes::<32>(&auth.nonce).unwrap_or_default(),
            b"unix",
            // The OS vouches for a local socket's peer, so it has no binding value.
            b"",
            &offered,
            &asked,
            auth.host_kid.as_bytes(),
            channel_id.as_bytes(),
            seq.as_bytes(),
        ] {
            push(&mut out, field);
        }
        out
    }
}

/// `auth` of `ProviderHandshake`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    r#type: String,
    generation: String,
    tool: Tool,
    capabilities: Vec<String>,
    host_kid: String,
    nonce: String,
    proof: String,
}

impl Auth {
    /// Reads it strictly: any other message, here, ends the handshake.
    fn decode(line: Line) -> Result<Self, &'static str> {
        let (line, shape) = object(line)?;
        // Serde would take a struct written as an array.
        if !shape["tool"].is_object() {
            return Err(INVALID);
        }
        let auth: Self = serde_json::from_slice(&line).map_err(|_| INVALID)?;
        let ok = auth.r#type == "auth"
            && generation(&auth.generation)
            && auth.tool.valid()
            && capabilities(&auth.capabilities)
            && bytes::<32>(&auth.host_kid).is_some()
            && bytes::<32>(&auth.nonce).is_some()
            && bytes::<64>(&auth.proof).is_some();
        ok.then_some(auth).ok_or(INVALID)
    }
}

/// `revocation_sync` of `HostToProvider`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sync {
    #[serde(rename = "type")]
    _type: String,
    after_seq: i64,
}

/// `member_request` of `HostToProvider`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberRequest {
    #[serde(rename = "type")]
    _type: String,
    request_id: String,
    key: String,
    label: String,
}

impl MemberRequest {
    /// The key ID and name of the device it asks about.
    fn decode(line: &[u8]) -> Result<(String, String), &'static str> {
        let asked: Self = serde_json::from_slice(line).map_err(|_| INVALID)?;
        let ok = describe::valid_id(&asked.request_id)
            && (1..=64).contains(&asked.label.chars().count())
            && !asked.label.chars().any(|c| c.is_ascii_control())
            && bytes::<32>(&asked.key).is_some();
        if !ok {
            return Err(INVALID);
        }
        // A device key signs what it syncs, so it must be one the contract takes signatures from.
        let key = relay_host(&asked.key, 0).ok_or("auth.bad_signature")?;
        Ok((key.kid, asked.label))
    }
}

/// A refusal of a message about the operation `id`, which it names if that can be read.
fn about(tag: &str, id: &Value) -> Value {
    let mut error = json!({"type": "error", "tag": tag});
    if id.as_str().is_some_and(describe::valid_id) {
        error["operation_id"] = id.clone();
    }
    error
}

/// Frames to send, and whether the channel stays open after them.
type Frames = (Vec<Value>, bool);

/// An open channel.
struct Channel {
    store: Store,
    key: ProviderKey,
    id: String,
    /// Whether both sides speak `seam.sync`.
    syncs: bool,
    /// Whether both sides speak `seam.caller_meta`.
    callers: bool,
    host_kid: String,
    /// Whether this relay host also speaks [`PASSKEYS`].
    passkeys: bool,
    /// The newest log entry this relay host has been told of.
    sent: i64,
    /// The gates whose answers this relay host has been sent.
    answered: BTreeSet<String>,
    /// The devices this relay host asked about on this channel that no person has allowed yet.
    waiting: BTreeSet<String>,
    beats: u64,
}

impl Channel {
    /// Sends every revoke logged since the last look, each answer and grant a person gave since,
    /// and then a heartbeat if one is due: it counts only for a relay host that has applied every revoke.
    /// Ends the channel of a host whose key is no longer pinned, after the revoke that says so.
    fn look(&mut self, beat: bool, now_ms: i64) -> Result<Frames, StoreError> {
        // Read first: whoever removes it logs the revoke in the same transaction.
        let pinned = self.store.relay_host(&self.host_kid)?.is_some();
        let mut frames = Vec::new();
        loop {
            let new = self.store.browser_revocations_after(self.sent)?;
            let Some(last) = new.last() else {
                break;
            };
            self.sent = last.seq;
            frames.extend(
                new.iter()
                    .map(|r| json!({"type": "revoke", "revoke": self.revoke(r)})),
            );
        }
        if pinned {
            let gates = self.store.answered_browser_gates(&self.host_kid, now_ms)?;
            let new = gates
                .iter()
                .filter(|g| !self.answered.contains(&g.request_id));
            frames.extend(
                new.filter(|g| browser_policy::approval_ends(g).is_some_and(|ends| now_ms < ends))
                    .filter_map(|g| browser_policy::approval(&self.key, g))
                    .map(|approval| json!({"type": "approval", "approval": approval})),
            );
            let mut answered: BTreeSet<_> = gates.into_iter().map(|g| g.request_id).collect();
            if self.passkeys {
                for (gate, verified) in self.store.answered_passkeys(&self.host_kid, now_ms)? {
                    let ends = browser_policy::approval_ends(&gate);
                    if !self.answered.contains(&gate.request_id)
                        && ends.is_some_and(|ends| now_ms < ends)
                        && let Some(approval) = passkey::approval(&self.key, &gate, verified)
                    {
                        frames.push(json!({"type": "passkey_approval", "approval": approval}));
                    }
                    answered.insert(gate.request_id);
                }
            }
            self.answered = answered;
            frames.extend(self.granted()?);
        }
        if beat && pinned {
            self.beats += 1;
            let payload = json!({"type": "heartbeat", "channel_id": self.id, "seq": self.beats,
                "revocation_seq": self.sent, "issued_at_ms": now_ms});
            let heartbeat = self.key.envelope("heartbeat", &payload);
            frames.push(json!({"type": "heartbeat", "heartbeat": heartbeat}));
        }
        Ok((frames, pinned))
    }

    /// Answers one line. A message latch refuses leaves the channel open, unless it was too long
    /// to find its end.
    fn answer(&mut self, line: Line, now_ms: i64) -> Result<Frames, StoreError> {
        let open = matches!(line, Line::Whole(_));
        let refuse = |tag| Ok((vec![json!({"type": "error", "tag": tag})], open));
        let (line, shape) = match object(line) {
            Ok(read) => read,
            Err(tag) => return refuse(tag),
        };
        match shape["type"].as_str() {
            Some("revocation_sync") => match serde_json::from_slice::<Sync>(&line) {
                Ok(sync) if (0..=MAX_SEQ).contains(&sync.after_seq) => self.sync(sync.after_seq),
                _ => refuse(INVALID),
            },
            Some("error") => {
                if let Some(tag) = shape["tag"].as_str()
                    && name(tag, 64, opaque, |c| opaque(c) || c == b'.')
                {
                    eprintln!("latch: a relay host refused a message: {tag}");
                }
                Ok((Vec::new(), true))
            }
            Some("describe") => self.describe(&line, &shape, now_ms),
            Some("receipt") => {
                let taken = receipt::take(
                    &self.store,
                    &self.host_kid,
                    &line,
                    &shape,
                    self.callers,
                    now_ms,
                )?;
                let id = &shape["receipt"]["operation_id"];
                Ok((vec![taken.unwrap_or_else(|tag| about(tag, id))], true))
            }
            Some("receipt_answer") => refuse(receipt::unasked(&line, &shape)),
            Some("passkey_request") if self.passkeys => self.passkey(&line, &shape, now_ms),
            Some("member_request") if self.syncs => match MemberRequest::decode(&line) {
                Ok((kid, label)) => self.member_request(kid, &label, now_ms),
                Err(tag) => refuse(tag),
            },
            Some("dispatch_intent" | "member_request" | "passkey_request") => {
                refuse("meaning.no_common_capability")
            }
            _ => refuse(INVALID),
        }
    }

    /// Decides what the relay host described.
    fn describe(&mut self, line: &[u8], shape: &Value, now_ms: i64) -> Result<Frames, StoreError> {
        let id = &shape["descriptor"]["operation_id"];
        let refuse = |tag| Ok((vec![about(tag, id)], true));
        let asked = match describe::decode(line, shape, self.callers) {
            Ok(Described::Asked(asked)) => asked,
            Ok(Described::Reported(asked)) => {
                decisions::report(&self.store, &self.host_kid, &asked, now_ms)?;
                return Ok((Vec::new(), true));
            }
            Ok(Described::Undecided) => return Ok((Vec::new(), true)),
            Err(tag) => return refuse(tag),
        };
        // A key removed since the last look decides nothing more. The next look ends the channel.
        if self.store.relay_host(&self.host_kid)?.is_none() {
            return refuse("auth.unknown_key");
        }
        match decisions::decide(&self.store, &self.key, &self.host_kid, &asked, now_ms) {
            Ok(answer) => {
                // It asked again, so it may have lost the person's answer too.
                if let Some(id) = &answer.request_id {
                    self.answered.remove(id);
                }
                let frame = json!({"type": "decision", "decision": answer.decision});
                Ok((vec![frame], true))
            }
            Err(BrowserPolicyError::Store(e)) => Err(e),
            Err(_) => refuse(INVALID),
        }
    }

    /// Asks a person about a sign-in with an agent passkey. Their answer follows from
    /// [`Self::look`], so a request that gets no error gets no reply now.
    fn passkey(&mut self, line: &[u8], shape: &Value, now_ms: i64) -> Result<Frames, StoreError> {
        let refuse = |tag| Ok((vec![about(tag, &shape["ceremony"]["operation_id"])], true));
        if self.store.relay_host(&self.host_kid)?.is_none() {
            return refuse("auth.unknown_key");
        }
        match passkey::ask(&self.store, &self.host_kid, line, shape, now_ms)? {
            Ok(id) => {
                // It asked again, so it may have lost the person's answer too.
                self.answered.remove(&id);
                Ok((Vec::new(), true))
            }
            Err(tag) => refuse(tag),
        }
    }

    /// Records the device the relay host asks about, and answers at once if a person already
    /// allowed it. One that waits is answered when they do. One they removed gets no answer: the
    /// revocation log says so.
    fn member_request(
        &mut self,
        kid: String,
        label: &str,
        now_ms: i64,
    ) -> Result<Frames, StoreError> {
        let asked = self
            .store
            .request_device(&self.host_kid, &kid, label, now_ms)?;
        if asked.is_none() {
            if self.store.relay_host(&self.host_kid)?.is_some() {
                // Too many wait already. The relay host asks again at its next sync.
                return Ok((Vec::new(), true));
            }
            // The relay host's own key is no longer pinned. The next look ends the channel.
            let refused = json!({"type": "error", "tag": "auth.unknown_key"});
            return Ok((vec![refused], true));
        }
        self.waiting.insert(kid);
        Ok((self.granted()?, true))
    }

    /// The grants of waiting devices that a person has since allowed. None for a relay host whose
    /// key is no longer pinned.
    fn granted(&mut self) -> Result<Vec<Value>, StoreError> {
        let mut frames = Vec::new();
        if self.waiting.is_empty() || self.store.relay_host(&self.host_kid)?.is_none() {
            return Ok(frames);
        }
        for kid in std::mem::take(&mut self.waiting) {
            let Some(device) = self.store.device(&self.host_kid, &kid)? else {
                continue;
            };
            if let Some(at) = device.member_since() {
                let payload = json!({"type": "member", "key_id": kid, "granted_at_ms": at});
                let member = self.key.envelope("member", &payload);
                frames.push(json!({"type": "member", "member": member}));
            } else if !device.removed {
                self.waiting.insert(kid);
            }
        }
        Ok(frames)
    }

    /// One page of the log after `after`, behind every grant made before it. The relay host asks
    /// again until it has reached `latest_seq`, so no entry up to there is sent to it on its own.
    fn sync(&mut self, after: i64) -> Result<Frames, StoreError> {
        let mut frames = self.granted()?;
        let page = self.store.browser_revocations_after(after)?;
        let latest = self.store.latest_browser_revocation()?;
        self.sent = self.sent.max(latest);
        let revokes: Vec<_> = page.iter().map(|r| self.revoke(r)).collect();
        frames.push(json!({"type": "revocations", "revokes": revokes, "latest_seq": latest}));
        Ok((frames, true))
    }

    fn revoke(&self, entry: &Revocation) -> Value {
        let named = match &*entry.kind {
            "lease" => "lease_id",
            "device" => "kid",
            kind => kind,
        };
        let payload = json!({"type": "revoke", "seq": entry.seq, "issued_at_ms": entry.at_ms,
            "target": {"type": entry.kind, named: entry.target}});
        self.key.envelope("revoke", &payload)
    }
}

#[cfg(test)]
#[path = "channel_tests.rs"]
mod tests;
#[cfg(test)]
pub(super) use tests::testing;
