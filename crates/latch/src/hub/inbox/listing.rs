//! What the inbox lists: waiting requests, standing grants and paired devices, a page at a
//! time so none is ever cut off. `list` returns each first page and a cursor per list; `more`
//! returns the next page of one list.

use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::action_card::ActionCard;
use crate::custody::oauth::now_unix_ms;
use crate::gate::format_gate_id;
use crate::hub::state::HubState;
use crate::presence;
use crate::store::Store;
use crate::store::inbox::Cursor;

const PAGE: i64 = 50;

/// One of the inbox's lists.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum Of {
    Items,
    Grants,
    Devices,
}

type Reply = Result<Value, (StatusCode, Value)>;

fn unavailable<E>(_: E) -> (StatusCode, Value) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error": "the Hub could not answer; try again"}),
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
                    "offer": store.get_inbox_offer(gate.id)?,
                }));
            }
            (out, last)
        }
        Of::Grants => {
            let grants = store.list_standing_grants(now, after, PAGE)?;
            let last = grants.last().map(|g| Cursor {
                at_ms: g.expires_at_ms,
                key: g.id.to_vec(),
            });
            let out = grants
                .into_iter()
                .map(|g| {
                    json!({
                        "id": Uuid::from_bytes(g.id).to_string(),
                        "agent": g.scope.agent,
                        "identity": g.scope.identity,
                        "origin": g.scope.origin,
                        "class": g.scope.class,
                        "expires_at_ms": g.expires_at_ms,
                    })
                })
                .collect();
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
pub(super) fn list(state: &HubState, kid: &str) -> Reply {
    let store = Store::open(&state.db_path).map_err(unavailable)?;
    let now = now_unix_ms();
    let (items, next_items) =
        page(&store, Of::Items, kid, now, &Cursor::START).map_err(unavailable)?;
    let (grants, next_grants) =
        page(&store, Of::Grants, kid, now, &Cursor::START).map_err(unavailable)?;
    let (devices, next_devices) =
        page(&store, Of::Devices, kid, now, &Cursor::START).map_err(unavailable)?;
    let passkey = presence::load(&state.db_path)
        .map_err(unavailable)?
        .is_some();
    Ok(json!({
        "items": items,
        "grants": grants,
        "devices": devices,
        "next": {"items": next_items, "grants": next_grants, "devices": next_devices},
        "passkey": passkey,
        "now_ms": now,
    }))
}

/// The page of `of` after `after`.
pub(super) fn more(state: &HubState, kid: &str, of: Of, after: &str) -> Reply {
    let after = Cursor::decode(after)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, json!({"error": "bad cursor"})))?;
    let store = Store::open(&state.db_path).map_err(unavailable)?;
    let (entries, next) = page(&store, of, kid, now_unix_ms(), &after).map_err(unavailable)?;
    Ok(json!({ "entries": entries, "next": next }))
}

/// Every page of `of`, for the CLI.
fn all(state: &HubState, of: Of) -> Result<Vec<Value>, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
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

pub(super) fn devices_text(state: &HubState) -> Result<String, String> {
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

pub(super) fn grants_text(state: &HubState) -> Result<String, String> {
    let grants = all(state, Of::Grants)?;
    if grants.is_empty() {
        return Ok("No standing grants".into());
    }
    let now = now_unix_ms();
    let text = |g: &Value, k: &str| g[k].as_str().unwrap_or_default().to_owned();
    Ok(grants
        .iter()
        .map(|g| {
            let days = (g["expires_at_ms"].as_i64().unwrap_or(now) - now) / 86_400_000;
            format!(
                "{}  {} on {} at {}: {} ({days} days left)",
                text(g, "id"),
                text(g, "agent"),
                text(g, "identity"),
                text(g, "origin"),
                text(g, "class"),
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}
