//! Replays the P5 login custody model (`spec/p5/p5.qnt`) against latch's half of it: which
//! devices a person let sync logins, which they removed, and what a relay host hears of either.
//!
//! latch is real here: its store, and the provider channel a relay host connects to, without the
//! socket (`Driven`). The person is the store calls `latch browser allow` and `latch browser
//! revoke device` make. The relay host is a stand-in that checks every frame with `latch-seam`,
//! as Relay does, and applies it by the model's rules. Relay replays the same model against its
//! own half.
//!
//! After each step latch's records, the frames on the wire and what the relay host then knows
//! must be the model's. The model puts frames on the wire while the relay host is down, so the
//! stand-in holds a second channel then, as one relay host may. `connect` always opens a new
//! one. It takes nothing latch says by itself about what it missed: that must come with `pull`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use latch::browser::provider::ProviderKey;
use latch::browser::provider::channel::{Driven, Provider as Latch};
use latch::browser::provider::hosts::relay_host;
use latch::custody::crypto::MasterKey;
use latch::store::{BrowserRevoke, Store};
use latch_seam::decode::{b64url_decode, b64url_encode, decode_value};
use latch_seam::meaning::{self, RevocationLog};
use latch_seam::sign::{self, ProviderTranscript, Role};
use latch_seam::types::{Capability, ChannelBinding, Heartbeat, Member, PayloadType, Revoke};
use latch_seam::validate::Target;
use serde::Deserialize;
use serde_json::{Value, json};

const SPEC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../p5/p5.qnt");
/// The model's keys: device 1's first and second, then device 2's.
const KIDS: [i64; 4] = [11, 12, 21, 22];
const START_MS: i64 = 1_800_000_000_000;
/// One model tick.
const TICK_MS: i64 = 60_000;

/// A frame from latch: its kind, log position, key and time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct Frame {
    kind: String,
    n: i64,
    k: i64,
    t: i64,
}

#[derive(Debug, Deserialize)]
struct Act {
    kind: String,
    /// The device, or for `grant` its key.
    d: i64,
    p: Frame,
}

#[derive(Debug, Deserialize)]
struct Device {
    #[serde(rename = "gen")]
    generation: i64,
}

#[derive(Debug, Deserialize)]
struct Host {
    up: bool,
    paired: BTreeSet<i64>,
    grants: BTreeSet<i64>,
    revoked: BTreeSet<i64>,
    known: i64,
    head: i64,
}

/// `s.provider`: what latch has on record.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Provider {
    rev: i64,
    log: BTreeMap<i64, i64>,
    requested: BTreeSet<i64>,
    granted: BTreeSet<i64>,
    revoked_seq: BTreeMap<i64, i64>,
    revoked_at: BTreeMap<i64, i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Model {
    dev: BTreeMap<i64, Device>,
    host: Host,
    provider: Provider,
    to_host_p: BTreeSet<Frame>,
    now: i64,
}

/// What the model and the real thing can both show.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    provider: Provider,
    wire: BTreeSet<Frame>,
    up: bool,
    members: BTreeSet<i64>,
    removed: BTreeSet<i64>,
    known: i64,
    head: i64,
}

impl From<Model> for Seen {
    fn from(m: Model) -> Self {
        let h = m.host;
        Self {
            provider: m.provider,
            wire: m.to_host_p,
            up: h.up,
            members: &(&h.paired & &h.grants) - &h.revoked,
            removed: h.revoked,
            known: h.known,
            head: h.head,
        }
    }
}

const fn ms(tick: i64) -> i64 {
    START_MS + tick * TICK_MS
}

fn tick(ms: u64) -> i64 {
    (i64::try_from(ms).unwrap() - START_MS) / TICK_MS
}

fn device_key(k: i64) -> VerifyingKey {
    SigningKey::from_bytes(&[u8::try_from(k).unwrap(); 32]).verifying_key()
}

fn kid(k: i64) -> String {
    sign::key_id(&device_key(k))
}

/// The model's name for a key latch names.
fn named(id: &str) -> i64 {
    *KIDS.iter().find(|k| kid(**k) == id).expect("a paired key")
}

/// A channel the relay host opened and proved.
struct Channel {
    driven: Driven,
    id: String,
    /// The log position `welcome` named.
    rev: i64,
    beats: u64,
}

struct World {
    store: Store,
    latch: Arc<Latch>,
    key: VerifyingKey,
    host: SigningKey,
    now: i64,
    /// The channel that is open, or while the relay host is down its second one.
    channel: Channel,
    up: bool,
    wire: BTreeSet<Frame>,
    paired: BTreeSet<i64>,
    members: BTreeSet<i64>,
    removed: BTreeSet<i64>,
    log: RevocationLog,
    _dir: tempfile::TempDir,
}

/// One frame from latch, opened as the relay host does.
enum Heard {
    Member(i64, i64),
    Revoke(Revoke),
    Heartbeat(Heartbeat),
    Log(Vec<Revoke>, u64),
}

fn removed_key(revoke: &Revoke) -> i64 {
    let target = serde_json::to_value(&revoke.target).unwrap();
    assert_eq!(target["type"], "device", "{target}");
    named(target["kid"].as_str().unwrap())
}

impl World {
    /// The model's `init`: device 1 is paired and allowed, and the relay host is connected.
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("state.db");
        let store = Store::open(&db)?;
        store.ensure_browser_tables()?;
        let key = ProviderKey::from_master(&MasterKey::generate()?);
        let public = VerifyingKey::from_bytes(&key.public()).unwrap();
        let host = SigningKey::from_bytes(&[9; 32]);
        let pinned = relay_host(&b64url_encode(host.verifying_key().as_bytes()), ms(0));
        ensure!(store.trust_relay_host(&pinned.context("host key")?)?);
        let latch = Arc::new(Latch::new(db, key));
        let mut world = Self {
            channel: open(&latch, &public, &host, ms(0))?,
            store,
            latch,
            key: public,
            host,
            now: 0,
            up: true,
            wire: BTreeSet::new(),
            paired: BTreeSet::from([11]),
            members: BTreeSet::new(),
            removed: BTreeSet::new(),
            log: RevocationLog::default(),
            _dir: dir,
        };
        ensure!(world.ask()?.is_empty());
        world.allow(11)?;
        let first = world.said(false)?;
        ensure!(matches!(first[..], [Heard::Member(11, 0)]), "no grant");
        world.members.insert(11);
        Ok(world)
    }

    fn open<T: serde::de::DeserializeOwned>(
        &self,
        envelope: &Value,
        kind: PayloadType,
        target: Target,
    ) -> Result<T> {
        let envelope = serde_json::from_value(envelope.clone())?;
        sign::open_as(&envelope, &[self.key], kind, target)
            .map_err(|tag| anyhow::anyhow!("{tag}: {envelope:?}"))
    }

    /// Reads what latch sent. Every frame must hold against the contract.
    fn read(&mut self, (frames, open): (Vec<Value>, bool)) -> Result<Vec<Heard>> {
        ensure!(open, "latch hung up: {frames:?}");
        let mut heard = Vec::new();
        for frame in frames {
            let line = frame.to_string();
            decode_value(Target::ProviderToHost, line.as_bytes())
                .map_err(|tag| anyhow::anyhow!("{tag}: {line}"))?;
            let revoke = |e: &Value| self.open(e, PayloadType::Revoke, Target::Revoke);
            heard.push(match frame["type"].as_str() {
                Some("member") => {
                    let m: Member =
                        self.open(&frame["member"], PayloadType::Member, Target::Member)?;
                    let asked: Vec<String> = self.paired.iter().map(|k| kid(*k)).collect();
                    let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
                    meaning::check_member(&m, &asked).map_err(|tag| anyhow::anyhow!("{tag}"))?;
                    Heard::Member(named(&m.key_id), tick(*m.granted_at_ms))
                }
                Some("revoke") => Heard::Revoke(revoke(&frame["revoke"])?),
                Some("heartbeat") => {
                    let beat: Heartbeat = self.open(
                        &frame["heartbeat"],
                        PayloadType::Heartbeat,
                        Target::Heartbeat,
                    )?;
                    ensure!(
                        *beat.channel_id == self.channel.id && *beat.seq > self.channel.beats,
                        "a stale heartbeat: {beat:?}"
                    );
                    self.channel.beats = *beat.seq;
                    Heard::Heartbeat(beat)
                }
                Some("revocations") => {
                    let page = frame["revokes"].as_array().context("no revokes")?;
                    let page = page.iter().map(revoke).collect::<Result<_>>()?;
                    Heard::Log(page, frame["latest_seq"].as_u64().context("no latest_seq")?)
                }
                _ => bail!("latch sent {line}"),
            });
        }
        Ok(heard)
    }

    /// What latch sends by itself.
    fn said(&mut self, beat: bool) -> Result<Vec<Heard>> {
        let frames = self.channel.driven.look(beat, ms(self.now))?;
        self.read(frames)
    }

    fn send(&mut self, line: &Value) -> Result<Vec<Heard>> {
        let frames = self.channel.driven.line(&line.to_string(), ms(self.now))?;
        self.read(frames)
    }

    fn request(&mut self, k: i64) -> Result<Vec<Heard>> {
        self.send(
            &json!({"type": "member_request", "request_id": format!("device-{k}"),
            "key": b64url_encode(device_key(k).as_bytes()), "label": format!("Device {k}")}),
        )
    }

    /// Asks about each paired key the relay host has no grant or removal for, as it does after
    /// every welcome. Returns the ones latch says are allowed.
    fn ask(&mut self) -> Result<BTreeSet<i64>> {
        let mut allowed = BTreeSet::new();
        for k in &(&self.paired - &self.members) - &self.removed {
            for heard in self.request(k)? {
                match heard {
                    Heard::Member(got, _) if got == k => allowed.insert(k),
                    _ => bail!("not an answer about {k}"),
                };
            }
        }
        Ok(allowed)
    }

    /// A new channel, on which the relay host has asked. What latch answers waits for `pull`.
    fn connect(&mut self) -> Result<()> {
        self.channel = open(&self.latch, &self.key, &self.host, ms(self.now))?;
        self.ask()?;
        ensure!(
            self.said(false)?.is_empty(),
            "latch repeated what came before the welcome"
        );
        Ok(())
    }

    fn allow(&self, k: i64) -> Result<()> {
        let host = sign::key_id(&self.host.verifying_key());
        ensure!(self.store.grant_device(&host, &kid(k), ms(self.now))?);
        Ok(())
    }

    /// Puts what latch says by itself on the wire.
    fn hear(&mut self, beat: bool) -> Result<()> {
        for heard in self.said(beat)? {
            let (kind, n, k, t) = match heard {
                Heard::Member(k, t) => ("grant", 0, k, t),
                Heard::Revoke(r) => (
                    "revoke",
                    i64::try_from(*r.seq)?,
                    removed_key(&r),
                    tick(*r.issued_at_ms),
                ),
                Heard::Heartbeat(b) => (
                    "heartbeat",
                    i64::try_from(*b.revocation_seq)?,
                    0,
                    tick(*b.issued_at_ms),
                ),
                Heard::Log(..) => bail!("an answer nobody asked for"),
            };
            let kind = kind.to_owned();
            self.wire.insert(Frame { kind, n, k, t });
        }
        Ok(())
    }

    fn remove(&mut self, k: i64) {
        self.members.remove(&k);
        self.removed.insert(k);
    }

    /// The relay host asks again about each device it knows nothing of, then for the log.
    fn pull(&mut self) -> Result<()> {
        let mut allowed = self.ask()?;
        let after = self.log.applied;
        let mut heard = self.send(&json!({"type": "revocation_sync", "after_seq": after}))?;
        let Some(Heard::Log(page, latest)) = heard.pop() else {
            bail!("no revocations answer")
        };
        for member in heard {
            match member {
                Heard::Member(k, _) => allowed.insert(k),
                _ => bail!("something else before the revocations answer"),
            };
        }
        let gone = page.iter().map(removed_key).collect::<BTreeSet<_>>();
        ensure!(allowed.is_disjoint(&gone), "a removed device was granted");
        self.members.extend(allowed);
        self.log = meaning::check_revocations(&page, latest, self.log)
            .map_err(|tag| anyhow::anyhow!("{tag}"))?;
        for k in gone {
            self.remove(k);
        }
        Ok(())
    }

    /// The relay host takes one frame off the wire.
    fn take(&mut self, frame: &Frame) -> Result<()> {
        ensure!(self.wire.remove(frame), "latch never sent {frame:?}");
        let n = u64::try_from(frame.n)?;
        self.log = self.log.named(n);
        match &*frame.kind {
            "grant" if !self.removed.contains(&frame.k) => drop(self.members.insert(frame.k)),
            "revoke" if n == self.log.applied + 1 => {
                self.log.applied = n;
                self.remove(frame.k);
            }
            _ => {}
        }
        Ok(())
    }

    /// Does what one step of the model did. `was` is each device's key before it.
    fn step(&mut self, act: &Act, was: &BTreeMap<i64, Device>) -> Result<()> {
        let key = |next| act.d * 10 + was[&act.d].generation + next;
        match &*act.kind {
            "pair" => {
                let k = key(1);
                self.paired.insert(k);
                ensure!(self.request(k)?.is_empty(), "nobody allowed {k} yet");
            }
            "grant" => {
                self.allow(act.d)?;
                self.hear(false)?;
            }
            "removeDevice" => {
                let k = kid(key(0));
                self.store
                    .revoke_browser(BrowserRevoke::Device(&k), ms(self.now))?;
                self.hear(false)?;
            }
            "heartbeat" => self.hear(true)?,
            "hostProvider" => self.take(&act.p)?,
            "dropProvider" => ensure!(self.wire.remove(&act.p), "latch never sent {:?}", act.p),
            "pull" => self.pull()?,
            "connect" => {
                self.connect()?;
                self.up = true;
                self.log = meaning::check_welcome(u64::try_from(self.channel.rev)?, self.log)
                    .map_err(|tag| anyhow::anyhow!("{tag}"))?;
            }
            "disconnect" | "hostRestart" => {
                self.up = false;
                self.wire.clear();
                self.connect()?;
            }
            "tick" => self.now += 1,
            // The site, the extensions, the sync channel, and the relay host's own settings.
            "login" | "deviceRotate" | "deviceLogout" | "exportJar" | "selectSite"
            | "deleteFrom" | "send" | "dropOld" | "contact" | "receive" | "receiveNoReply"
            | "check" | "restore" | "loseSession" | "liveSignIn" | "hostRotate" | "hostSignOut"
            | "deleteSite" | "setSync" | "lock" | "rotateHostKey" | "lostKeyJar"
            | "lostKeyLogout" | "goOnline" | "goOffline" | "drop" | "replay" => {}
            other => bail!("unmodelled step {other}"),
        }
        Ok(())
    }

    fn seen(&self) -> Result<Seen> {
        let mut provider = Provider {
            rev: self.store.latest_browser_revocation()?,
            log: BTreeMap::new(),
            requested: BTreeSet::new(),
            granted: BTreeSet::new(),
            revoked_seq: KIDS.map(|k| (k, -1)).into(),
            revoked_at: KIDS.map(|k| (k, -1)).into(),
        };
        for entry in self.store.browser_revocations_after(0)? {
            ensure!(entry.kind == "device");
            let k = named(&entry.target);
            provider.log.insert(entry.seq, k);
            provider.revoked_seq.insert(k, entry.seq);
            provider
                .revoked_at
                .insert(k, tick(u64::try_from(entry.at_ms)?));
        }
        for device in self.store.devices()? {
            let k = named(&device.kid);
            ensure!(device.removed == (provider.revoked_seq[&k] >= 0));
            provider.requested.insert(k);
            if device.granted_at_ms.is_some() {
                provider.granted.insert(k);
            }
        }
        Ok(Seen {
            provider,
            wire: self.wire.clone(),
            up: self.up,
            members: self.members.clone(),
            removed: self.removed.clone(),
            known: i64::try_from(self.log.applied)?,
            head: i64::try_from(self.log.head)?,
        })
    }
}

/// Opens a channel as Relay does, and checks latch's own proof.
fn open(latch: &Arc<Latch>, key: &VerifyingKey, host: &SigningKey, now: i64) -> Result<Channel> {
    let (mut driven, hello) = Driven::new(Arc::clone(latch)).context("no nonce")?;
    let offered: Vec<Capability> = serde_json::from_value(hello["capabilities"].clone())?;
    let ours: Vec<Capability> = serde_json::from_value(json!(["seam.provider", "seam.sync"]))?;
    ensure!(ours.iter().all(|c| offered.contains(c)), "{hello}");
    let provider_nonce = b64url_decode(hello["nonce"].as_str().context("no nonce")?)
        .map_err(|tag| anyhow::anyhow!("{tag}"))?;
    let host_kid = sign::key_id(&host.verifying_key());
    let transcript = ProviderTranscript {
        generation: "seam/v1",
        provider_nonce: &provider_nonce,
        host_nonce: &[4; 32],
        binding: ChannelBinding::Unix,
        binding_value: &[],
        hello_capabilities: &offered,
        auth_capabilities: &ours,
        host_kid: &host_kid,
    };
    let auth = json!({"type": "auth", "generation": "seam/v1",
        "tool": {"name": "browser-relay", "version": "0.4.0"},
        "capabilities": ours, "nonce": b64url_encode(&[4; 32]), "host_kid": host_kid,
        "proof": sign::sign_provider_transcript(host, &transcript, Role::Host, None)});
    let (frames, _) = driven.line(&auth.to_string(), now)?;
    let welcome = &frames[0];
    let id = welcome["channel_id"].as_str().context("no welcome")?;
    let rev = welcome["revocation_seq"].as_u64().context("no position")?;
    let proof = welcome["proof"].as_str().context("no proof")?;
    sign::verify_provider_welcome(key, &transcript, id, rev, proof)
        .map_err(|tag| anyhow::anyhow!("{tag}"))?;
    Ok(Channel {
        id: id.to_owned(),
        rev: i64::try_from(rev)?,
        beats: 0,
        driven,
    })
}

/// The steps the traces had. Some also say whether the relay host was up, or what it heard.
type Steps = BTreeSet<String>;

/// Replays one trace.
fn replay(path: &Path) -> Result<Steps> {
    let mut trace: itf::Trace<itf::Value> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    // A scenario whose last step must fail leaves an empty state.
    let blank = |v: &itf::Value| matches!(v, itf::Value::Record(r) if !r.contains_key("s"));
    if trace.states.last().is_some_and(|s| blank(&s.value)) {
        trace.states.pop();
    }
    ensure!(trace.states.len() > 1, "an empty trace");
    let mut world = World::new()?;
    let mut was = BTreeMap::new();
    let mut steps = Steps::new();
    for (n, state) in trace.states.into_iter().enumerate() {
        let itf::Value::Record(mut state) = state.value else {
            bail!("state {n} is not a record")
        };
        let act = Act::deserialize(state.remove("act").context("no act")?)?;
        let model = Model::deserialize(state.remove("s").context("no s")?)?;
        let here = || format!("step {n}, {act:?}");
        ensure!((n == 0) == (act.kind == "init"), "{}", here());
        let before = world.log;
        if n > 0 {
            world.step(&act, &was).with_context(here)?;
        }
        ensure!(world.now == model.now, "{}", here());
        was = model.dev;
        let model = Seen::from(Model {
            dev: BTreeMap::new(),
            ..model
        });
        let latch = world.seen().with_context(here)?;
        ensure!(
            model == latch,
            "{}\nmodel {model:?}\nlatch {latch:?}",
            here()
        );
        let kind = act.kind;
        match &*kind {
            "removeDevice" => steps.insert(format!("{kind}, up: {}", world.up)),
            "pull" => steps.insert(format!("{kind}, removal: {}", before != world.log)),
            "hostProvider" | "dropProvider" => steps.insert(format!("{kind} {}", act.p.kind)),
            _ => false,
        };
        steps.insert(kind);
    }
    Ok(steps)
}

/// Every trace Quint writes for `args`, replayed. Returns the scenarios' names, or for random
/// traces their numbers, and the steps they had.
fn replay_all(args: &[&str]) -> Result<(BTreeSet<String>, Steps)> {
    let dir = tempfile::tempdir()?;
    let name = if args[0] == "test" { "{test}+" } else { "" };
    let out = dir.path().join(format!("{name}{{seq}}.itf.json"));
    let ran = Command::new("quint")
        .args(args)
        .arg(SPEC)
        .arg(format!("--out-itf={}", out.display()))
        .output()
        .context("quint did not start: see scripts/formal-tools.sh")?;
    let said = String::from_utf8_lossy(&ran.stdout);
    let wrong = String::from_utf8_lossy(&ran.stderr);
    ensure!(ran.status.success(), "quint {args:?}: {said}{wrong}");
    let (mut names, mut steps) = (BTreeSet::new(), Steps::new());
    for entry in std::fs::read_dir(dir.path())? {
        let path = entry?.path();
        let file = path.file_name().context("no name")?.to_string_lossy();
        match replay(&path) {
            Ok(had) => steps.extend(had),
            Err(e) => {
                // Kept, so a mismatch can be replayed and saved as a regression test.
                let kept = std::env::temp_dir().join(format!("p5-mismatch-{file}"));
                std::fs::copy(&path, &kept)?;
                return Err(e.context(format!("quint {args:?}: {}", kept.display())));
            }
        }
        let name = file.split(['+', '.']).next().unwrap_or_default();
        names.insert(name.to_owned());
    }
    Ok((names, steps))
}

fn random(seed: &str) -> Result<Steps> {
    let seed = format!("--seed={seed}");
    let (traces, steps) = replay_all(&[
        "run",
        "--max-steps=40",
        "--max-samples=300",
        "--n-traces=300",
        &seed,
    ])?;
    ensure!(traces.len() > 200, "only {} traces", traces.len());
    Ok(steps)
}

/// The model's scenarios, and each of its ways to remove a device.
#[test]
#[ignore = "needs quint on PATH; run by .github/workflows/p5.yml"]
fn p5_scenarios() -> Result<()> {
    let (names, _) = replay_all(&["test", "--max-samples=1"])?;
    ensure!(names.len() > 70, "only {} scenarios", names.len());
    for name in [
        "removalTest",
        "offlineRemovalTest",
        "restartRemovalTest",
        "removalOtherDeviceTest",
        "repairTest",
        "lostGrantTest",
    ] {
        ensure!(names.contains(name), "no {name}");
    }
    Ok(())
}

/// A removed device's logins go when the relay host hears of it, though it was offline when a
/// person removed the device (#95).
#[test]
#[ignore = "needs quint on PATH; run by .github/workflows/p5.yml"]
fn p5_removed_device() -> Result<()> {
    let args = [
        "test",
        "--max-samples=1",
        "--match=offlineRemovalTest|repairTest",
    ];
    let (names, steps) = replay_all(&args)?;
    ensure!(names.len() == 2, "{names:?}");
    for step in [
        "removeDevice, up: false",
        "pull, removal: true",
        "pair",
        "grant",
    ] {
        ensure!(steps.contains(step), "no {step}: {steps:?}");
    }
    Ok(())
}

/// The pinned seed's traces must have every step latch takes part in.
#[test]
#[ignore = "needs quint on PATH; run by .github/workflows/p5.yml"]
fn p5_pinned_traces() -> Result<()> {
    let steps = random("0x5eed")?;
    for step in [
        "pair",
        "grant",
        "removeDevice, up: true",
        "removeDevice, up: false",
        "heartbeat",
        "connect",
        "disconnect",
        "hostRestart",
        "pull, removal: true",
        "pull, removal: false",
        "hostProvider grant",
        "hostProvider revoke",
        "hostProvider heartbeat",
        "dropProvider grant",
        "dropProvider revoke",
    ] {
        ensure!(steps.contains(step), "no {step}: {steps:?}");
    }
    Ok(())
}

#[test]
#[ignore = "needs quint on PATH; run by .github/workflows/p5.yml"]
fn p5_random_traces() -> Result<()> {
    let id = uuid::Uuid::now_v7().simple().to_string();
    let seed = format!("0x{}", &id[20..]);
    println!("quint seed {seed}");
    random(&seed)?;
    Ok(())
}
