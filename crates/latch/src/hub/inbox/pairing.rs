//! Pairing a phone or laptop to the inbox with SEAM's SPAKE2+ pairing.
//!
//! The Hub shows the code (`latch hub inbox pair`), so it is the verifier; the device the
//! person types the code into is the prover. Over HTTPS each step is one POST to
//! `/v1/inbox/pair`: `{"start": true}` (or naming `pairing_id`) returns `pair_hello`,
//! `pair_share` returns `pair_reply`, and `pair_confirm` pins the device's key. Any failure
//! answers SEAM's `error` frame and burns the code, so a guess gets one try. One code is open
//! at a time: opening another cancels the last, so a device never has to choose.

use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::Host;
use super::spake::{self, Fault, Point, Registration};
use crate::custody::oauth::now_unix_ms;
use crate::store::Store;
use crate::store::inbox::InboxDevice;

const GENERATION: &str = "seam/v1";
const CAPABILITY: &str = "seam.pairing";
/// A code lives long enough to add the page to an iPhone's Home Screen first.
const TTL: Duration = Duration::from_secs(600);
const MAX_LABEL: usize = 64;

pub(super) struct Slot {
    reg: Registration,
    label: String,
    viewer: Option<String>,
    opened: Instant,
    stage: Stage,
}

enum Stage {
    Open,
    Hello,
    Replied {
        prover_key: [u8; 32],
        share_v: Point,
        k_confirm_p: zeroize::Zeroizing<[u8; 32]>,
    },
}

/// Opens a pairing slot and returns what the operator shows the person.
pub(super) fn open(
    state: &dyn Host,
    label: &str,
    viewer: Option<String>,
) -> Result<String, String> {
    let label = label.trim();
    if label.is_empty() || label.chars().count() > MAX_LABEL || label.chars().any(char::is_control)
    {
        return Err(format!(
            "label must be 1 to {MAX_LABEL} printable characters"
        ));
    }
    let url = state.origin()?;
    let code = crate::hub::spake2::generate_pairing_code().map_err(|e| e.to_string())?;
    let digits: String = code.chars().filter(char::is_ascii_digit).collect();
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|e| e.to_string())?;
    let pairing_id = URL_SAFE_NO_PAD.encode(id);
    let reg = spake::register(&digits, &pairing_id).ok_or("pairing setup failed")?;
    let mut slots = lock(state);
    slots.clear();
    slots.insert(
        pairing_id,
        Slot {
            reg,
            label: label.to_owned(),
            viewer,
            opened: Instant::now(),
            stage: Stage::Open,
        },
    );
    Ok(format!(
        "Open {url}/v1/inbox/ on the device.\n\
         On an iPhone, first add it to the Home Screen and open it from there.\n\
         Code: {code} (valid for {} minutes, one try)",
        TTL.as_secs() / 60
    ))
}

fn lock(state: &dyn Host) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, Slot>> {
    state
        .runtime()
        .pairings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    start: bool,
    #[serde(default)]
    pairing_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    PairShare {
        generation: String,
        tool: Tool,
        capabilities: Vec<String>,
        pairing_id: String,
        key: String,
        share: String,
    },
    PairConfirm {
        pairing_id: String,
        confirm: String,
    },
    /// The prover gave up. SEAM's pairing `error` frame names no pairing: it ends the one
    /// that is open.
    Error {
        tag: String,
        #[serde(default, deserialize_with = "present")]
        message: Option<String>,
    },
}

/// A field that, when present, must be a string: SEAM refuses `null`.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// SEAM's `ErrorTag` set (seam/v1/seam.schema.json).
const ERROR_TAGS: &[&str] = &[
    "parse.too_large",
    "parse.malformed",
    "parse.duplicate_key",
    "parse.bad_number",
    "parse.too_deep",
    "schema.invalid",
    "auth.unknown_key",
    "auth.bad_signature",
    "auth.wrong_payload_type",
    "auth.not_yet_valid",
    "auth.expired",
    "auth.scope",
    "auth.bad_share",
    "auth.bad_confirmation",
    "meaning.version_mismatch",
    "meaning.no_common_capability",
    "meaning.wrong_operation",
    "meaning.stale_epoch",
    "meaning.stale_ticket",
    "meaning.expired",
    "meaning.replay",
    "meaning.wrong_channel",
    "meaning.stale_sequence",
    "meaning.sequence_gap",
    "meaning.unknown_operation",
    "meaning.approval_consumed",
];

/// Ends any open pairing: a request the Hub refused before reading it.
pub(super) fn abort(state: &dyn Host) {
    lock(state).clear();
}

type Reply = Result<Value, (StatusCode, Value)>;

fn error(tag: &str) -> (StatusCode, Value) {
    (StatusCode::FORBIDDEN, json!({"type": "error", "tag": tag}))
}

/// One pairing step.
pub(super) fn step(state: &dyn Host, body: &[u8]) -> Reply {
    if let Ok(start) = serde_json::from_slice::<Start>(body) {
        // A refused start is a reject like any other: it ends the open pairing.
        let reply = hello(state, &start);
        if reply.is_err() {
            abort(state);
        }
        return reply;
    }
    let mut slots = lock(state);
    slots.retain(|_, s| s.opened.elapsed() < TTL);
    // At most one pairing is open. Every frame after `pair_hello` ends it unless it moves it
    // on: malformed frames, `error` frames and frames for another pairing included (SEAM:
    // any reject aborts the pairing and burns the code).
    let open = slots.drain().next();
    let frame: Frame = serde_json::from_slice(body).map_err(|_| error("schema.invalid"))?;
    let named = match &frame {
        Frame::Error { tag, message } => {
            if !ERROR_TAGS.contains(&tag.as_str())
                || message.as_ref().is_some_and(|m| m.chars().count() > 512)
            {
                return Err(error("schema.invalid"));
            }
            return Ok(json!({}));
        }
        Frame::PairShare { pairing_id, .. } | Frame::PairConfirm { pairing_id, .. } => {
            pairing_id.clone()
        }
    };
    let Some((id, mut slot)) = open else {
        return Err(error("meaning.unknown_operation"));
    };
    if named != id {
        return Err(error("meaning.wrong_operation"));
    }
    let result = match (frame, &slot.stage) {
        (share @ Frame::PairShare { .. }, Stage::Hello) => on_share(state, &mut slot, share),
        (Frame::PairConfirm { confirm, .. }, Stage::Replied { .. }) => {
            return on_confirm(state, slot, &confirm);
        }
        _ => Err(error("meaning.wrong_operation")),
    };
    if result.is_ok() {
        slots.insert(id, slot);
    }
    result
}

fn hello(state: &dyn Host, start: &Start) -> Reply {
    if !start.start {
        return Err(error("schema.invalid"));
    }
    let mut slots = lock(state);
    slots.retain(|_, s| s.opened.elapsed() < TTL);
    let id = match &start.pairing_id {
        Some(id) => id.clone(),
        // A Home Screen app starts without the link's state, so the only open slot is used.
        None => {
            let mut open = slots
                .iter()
                .filter(|(_, s)| matches!(s.stage, Stage::Open | Stage::Hello))
                .map(|(id, _)| id.clone());
            match (open.next(), open.next()) {
                (Some(id), None) => id,
                _ => return Err(error("meaning.unknown_operation")),
            }
        }
    };
    let slot = slots
        .get_mut(&id)
        .ok_or_else(|| error("meaning.unknown_operation"))?;
    if !matches!(slot.stage, Stage::Open | Stage::Hello) {
        return Err(error("meaning.unknown_operation"));
    }
    slot.stage = Stage::Hello;
    Ok(json!({
        "type": "pair_hello",
        "generation": GENERATION,
        "tool": {"name": latch_kernel::brand::APP_NAME, "version": env!("CARGO_PKG_VERSION")},
        "capabilities": [CAPABILITY],
        "pairing_id": id,
    }))
}

fn on_share(state: &dyn Host, slot: &mut Slot, frame: Frame) -> Reply {
    let Frame::PairShare {
        generation,
        tool,
        capabilities,
        pairing_id,
        key,
        share,
    } = frame
    else {
        return Err(error("schema.invalid"));
    };
    let name_ok =
        (1..=32).contains(&tool.name.len())
            && tool.name.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_lowercase() || (i > 0 && (b.is_ascii_digit() || b == b'-'))
            });
    let version_ok = (1..=64).contains(&tool.version.len())
        && tool
            .version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    let unique: std::collections::HashSet<&String> = capabilities.iter().collect();
    let caps_ok = capabilities.len() <= 64
        && unique.len() == capabilities.len()
        && capabilities.iter().all(|c| {
            (1..=64).contains(&c.len())
                && c.as_bytes()[0].is_ascii_lowercase()
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        });
    let generation_ok = generation.len() <= 12
        && generation.strip_prefix("seam/v").is_some_and(|n| {
            (1..=4).contains(&n.len())
                && !n.starts_with('0')
                && n.bytes().all(|b| b.is_ascii_digit())
        });
    if !(name_ok && version_ok && caps_ok && generation_ok) {
        return Err(error("schema.invalid"));
    }
    let key = canonical_b64(&key, 32).ok_or_else(|| error("schema.invalid"))?;
    let share_bytes = canonical_b64(&share, 65).ok_or_else(|| error("schema.invalid"))?;
    if generation != GENERATION {
        return Err(error("meaning.version_mismatch"));
    }
    if !capabilities.iter().any(|c| c == CAPABILITY) {
        return Err(error("meaning.no_common_capability"));
    }
    let share_p = spake::share(&share_bytes).map_err(|f| error(f.tag()))?;
    let caps: Vec<&str> = capabilities.iter().map(String::as_str).collect();
    let context = spake::context(GENERATION, &pairing_id, &[CAPABILITY], &caps);
    let mut y = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(y.as_mut()).map_err(|_| error("auth.bad_share"))?;
    let hub_key = state.public_key();
    let out = spake::reply(&y, &slot.reg, &context, &key, &hub_key, &share_p)
        .map_err(|f: Fault| error(f.tag()))?;
    let mut prover_key = [0u8; 32];
    prover_key.copy_from_slice(&key);
    slot.stage = Stage::Replied {
        prover_key,
        share_v: out.share_v,
        k_confirm_p: out.k_confirm_p,
    };
    Ok(json!({
        "type": "pair_reply",
        "pairing_id": pairing_id,
        "key": URL_SAFE_NO_PAD.encode(hub_key),
        "share": URL_SAFE_NO_PAD.encode(out.share_v),
        "confirm": URL_SAFE_NO_PAD.encode(out.confirm_v),
    }))
}

fn on_confirm(state: &dyn Host, slot: Slot, confirm: &str) -> Reply {
    let Stage::Replied {
        prover_key,
        share_v,
        k_confirm_p,
    } = slot.stage
    else {
        return Err(error("meaning.unknown_operation"));
    };
    let mac = canonical_b64(confirm, 32).ok_or_else(|| error("schema.invalid"))?;
    spake::check_confirmation(&k_confirm_p, &share_v, &mac).map_err(|f| error(f.tag()))?;
    let kid = key_id(&prover_key);
    let store = Store::open(state.db_path()).map_err(|_| error("meaning.unknown_operation"))?;
    if store.get_inbox_device(&kid).ok().flatten().is_some() {
        // A key pairs once; an unpaired key never comes back.
        return Err(error("meaning.replay"));
    }
    store
        .insert_inbox_device(&InboxDevice {
            kid: kid.clone(),
            public_key: prover_key,
            label: slot.label,
            paired_at_ms: now_unix_ms(),
            revoked_at_ms: None,
        })
        .map_err(|_| error("meaning.unknown_operation"))?;
    let mut done = json!({"paired": kid});
    if let Some(link) = slot.viewer {
        done["viewer"] = link.into();
    }
    Ok(done)
}

/// SEAM `KeyId`: unpadded base64url of SHA-256 over the raw key.
pub(super) fn key_id(key: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(key))
}

/// Decodes canonical unpadded base64url of exactly `len` bytes.
pub(super) fn canonical_b64(text: &str, len: usize) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (bytes.len() == len && URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}
