//! What the inbox lists: waiting permission requests and paired devices, a page at a time so
//! none is ever cut off, and every browser request and standing grant. `list` returns each
//! first page and a cursor per paged list; `more` returns the next page of one list.

use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::Host;
use crate::action_card::ActionCard;
use crate::custody::oauth::now_unix_ms;
use crate::gate::format_gate_id;
use crate::store::Store;
use crate::store::inbox::Cursor;
use crate::store::presence;

const PAGE: i64 = 50;

/// One of the inbox's lists.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum Of {
    Items,
    Devices,
}

type Reply = Result<Value, (StatusCode, Value)>;

fn unavailable<E>(_: E) -> (StatusCode, Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error": "latch could not answer; try again"}),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One page of `of` after `after`, as JSON, and the cursor for the next page if it is full.
fn page(
    store: &Store,
    of: Of,
    kid: &str,
    now: i64,
    after: &Cursor,
) -> Result<(Vec<Value>, Option<String>), crate::store::StoreError> {
    let (entries, last): (Vec<Value>, Option<Cursor>) = match of {
        Of::Items => {
            let gates = store.list_inbox_gates(now, after, PAGE)?;
            let last = gates.last().map(|g| Cursor {
                at_ms: g.expires_at_ms,
                key: g.id.to_vec(),
            });
            let mut out = Vec::with_capacity(gates.len());
            for gate in gates {
                let card = ActionCard::decode_storage(&gate.display_summary);
                out.push(json!({
                    "kind": "permission",
                    "id": format_gate_id(gate.id),
                    "route": gate.route,
                    "headline": card.headline,
                    "verb": card.action_verb,
                    "fields": card.fields,
                    "destructive": card.destructive,
                    "details": card.render_details(&gate.request_digest, false).trim(),
                    "digest": hex(&gate.request_digest),
                    "expires_at_ms": gate.expires_at_ms,
                }));
            }
            (out, last)
        }
        Of::Devices => {
            let devices = store.list_inbox_devices(after, PAGE)?;
            let last = devices.last().map(|d| Cursor {
                at_ms: d.paired_at_ms,
                key: d.kid.clone().into_bytes(),
            });
            let out = devices
                .into_iter()
                .map(|d| json!({"kid": d.kid, "label": d.label, "paired_at_ms": d.paired_at_ms, "this": d.kid == kid}))
                .collect();
            (out, last)
        }
    };
    let full = i64::try_from(entries.len()).unwrap_or(i64::MAX) >= PAGE;
    Ok((entries, last.filter(|_| full).map(|c| c.encode())))
}

/// The first page of every list, with a cursor for each that has more.
pub(super) fn list(state: &dyn Host, kid: &str) -> Reply {
    let store = super::browser::open(state).map_err(unavailable)?;
    let now = now_unix_ms();
    let (items, next_items) =
        page(&store, Of::Items, kid, now, &Cursor::START).map_err(unavailable)?;
    let (devices, next_devices) =
        page(&store, Of::Devices, kid, now, &Cursor::START).map_err(unavailable)?;
    let browser = super::browser::waiting(&store, now).map_err(unavailable)?;
    let grants = super::browser::grants(&store, now).map_err(unavailable)?;
    let logins = super::logins::ended(state, &store).map_err(unavailable)?;
    let push = store
        .get_push_subscription(kid)
        .map_err(unavailable)?
        .is_some();
    let vapid = super::sender(state).map(|s| s.public_b64());
    let (passkey, renews) = match presence::load(state.db_path()).map_err(unavailable)? {
        None => (false, false),
        Some(presence::Enrollment::Mac { .. }) => (true, false),
        // The lost device may have held the only one, so a recovered device is offered another.
        Some(presence::Enrollment::Hub { .. }) => {
            let kept = !super::recovery::replaces_passkey(state, kid).map_err(unavailable)?;
            (kept, kept)
        }
    };
    Ok(json!({
        "items": items,
        "browser": browser,
        "grants": grants,
        "logins": logins,
        "viewer": viewer(state),
        "devices": devices,
        "next": {"items": next_items, "devices": next_devices},
        "passkey": passkey,
        "new_recovery": renews,
        "push": push,
        "vapid": vapid,
        "now_ms": now,
    }))
}

/// The relay viewer's address, if one is set and is a plain `https` URL.
fn viewer(state: &dyn Host) -> Option<String> {
    let url = url::Url::parse(&state.viewer()?).ok()?;
    let plain = url.scheme() == "https" && url.username().is_empty() && url.password().is_none();
    plain.then(|| url.into())
}

/// The page of `of` after `after`.
pub(super) fn more(state: &dyn Host, kid: &str, of: Of, after: &str) -> Reply {
    let after = Cursor::decode(after)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, json!({"error": "bad cursor"})))?;
    let store = Store::open(state.db_path()).map_err(unavailable)?;
    let (entries, next) = page(&store, of, kid, now_unix_ms(), &after).map_err(unavailable)?;
    Ok(json!({ "entries": entries, "next": next }))
}

/// Every page of `of`, for the CLI.
fn all(state: &dyn Host, of: Of) -> Result<Vec<Value>, String> {
    let store = Store::open(state.db_path()).map_err(|e| e.to_string())?;
    let now = now_unix_ms();
    let mut after = Cursor::START;
    let mut out = Vec::new();
    loop {
        let (entries, next) = page(&store, of, "", now, &after).map_err(|e| e.to_string())?;
        out.extend(entries);
        match next.as_deref().and_then(Cursor::decode) {
            Some(cursor) => after = cursor,
            None => return Ok(out),
        }
    }
}

pub(super) fn devices_text(state: &dyn Host) -> Result<String, String> {
    let devices = all(state, Of::Devices)?;
    if devices.is_empty() {
        return Ok("No paired devices".into());
    }
    Ok(devices
        .iter()
        .map(|d| {
            format!(
                "{}  {}",
                d["kid"].as_str().unwrap_or_default(),
                d["label"].as_str().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}
