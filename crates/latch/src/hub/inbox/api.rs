//! What a paired device may ask. Reading, denying, unpairing and revoking a standing grant are
//! safe directions and need only the device's signature. Approving and enrolling the first
//! passkey need a WebAuthn ceremony the Hub started for that device.

use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use passkey_auth::{Challenge, RegistrationState};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::device::Call;
use crate::action_card::ActionCard;
use crate::custody::oauth::now_unix_ms;
use crate::gate::{format_gate_id, parse_gate_id};
use crate::hub::passkey::{configured_origin, relying_party};
use crate::hub::state::HubState;
use crate::presence::{self, Enrollment, Proof};
use crate::store::Store;
use crate::store::grants::DEFAULT_GRANT_TTL_MS;
use crate::store::m2::{GateRow, GateStatus};

/// How long a started ceremony may take.
const CEREMONY_SECS: u64 = 180;
const MAX_CEREMONIES: usize = 64;
const MAX_LISTED_GATES: i64 = 50;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Op {
    List,
    ApproveStart {
        gate: String,
    },
    ApproveFinish {
        ticket: String,
        response: Value,
        #[serde(default)]
        remember: bool,
    },
    Deny {
        gate: String,
    },
    EnrollStart,
    EnrollFinish {
        ticket: String,
        response: Value,
    },
    RevokeGrant {
        id: String,
    },
    Unpair {
        kid: String,
    },
}

pub(super) struct Ceremony {
    kid: String,
    started: Instant,
    origin: String,
    pending: Pending,
}

enum Pending {
    Approve {
        gate: GateRow,
        nonce: Vec<u8>,
        issued: u64,
    },
    Enroll(RegistrationState),
}

type Reply = Result<Value, (StatusCode, Value)>;

fn fail(status: StatusCode, message: &str) -> (StatusCode, Value) {
    (status, json!({ "error": message }))
}

fn unavailable<E>(_: E) -> (StatusCode, Value) {
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "the Hub could not answer; try again",
    )
}

pub(super) async fn handle(state: &HubState, call: Call) -> Reply {
    match call.op {
        Op::List => list(state, &call.kid),
        Op::ApproveStart { gate } => approve_start(state, &call.kid, &gate),
        Op::ApproveFinish {
            ticket,
            response,
            remember,
        } => approve_finish(state, &call.kid, &ticket, response, remember),
        Op::Deny { gate } => {
            let id = parse_gate_id(&gate).map_err(|_| fail(StatusCode::BAD_REQUEST, "bad id"))?;
            match state.gates.decide(id, false, state.hub_owner_id) {
                Ok(true) => Ok(json!({ "denied": gate })),
                Ok(false) => Err(fail(StatusCode::CONFLICT, "already decided or expired")),
                Err(e) => Err(unavailable(e)),
            }
        }
        Op::EnrollStart => enroll_start(state, &call.kid),
        Op::EnrollFinish { ticket, response } => enroll_finish(state, &call.kid, &ticket, response),
        Op::RevokeGrant { id } => revoke_grant(state, &id)
            .map(|()| json!({ "revoked": id }))
            .map_err(|m| fail(StatusCode::CONFLICT, &m)),
        Op::Unpair { kid } => unpair(state, &kid)
            .map(|()| json!({ "unpaired": kid }))
            .map_err(|m| fail(StatusCode::CONFLICT, &m)),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn list(state: &HubState, kid: &str) -> Reply {
    let store = Store::open(&state.db_path).map_err(unavailable)?;
    let now = now_unix_ms();
    let mut items = Vec::new();
    for gate in store
        .list_pending_gates(now, MAX_LISTED_GATES)
        .map_err(unavailable)?
    {
        let card = ActionCard::decode_storage(&gate.display_summary);
        let offer = store.get_inbox_offer(gate.id).map_err(unavailable)?;
        items.push(json!({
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
            "offer": offer,
        }));
    }
    let grants: Vec<Value> = store
        .list_standing_grants(now)
        .map_err(unavailable)?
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
    let devices: Vec<Value> = store
        .list_inbox_devices()
        .map_err(unavailable)?
        .into_iter()
        .map(|d| json!({"kid": d.kid, "label": d.label, "paired_at_ms": d.paired_at_ms, "this": d.kid == kid}))
        .collect();
    let passkey = presence::load(&state.db_path)
        .map_err(unavailable)?
        .is_some();
    Ok(json!({
        "items": items,
        "grants": grants,
        "devices": devices,
        "passkey": passkey,
        "now_ms": now,
    }))
}

fn store_ceremony(state: &HubState, ceremony: Ceremony) -> Result<String, (StatusCode, Value)> {
    let mut all = state
        .inbox
        .ceremonies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|_, c| c.started.elapsed().as_secs() < CEREMONY_SECS);
    if all.len() >= MAX_CEREMONIES {
        return Err(fail(
            StatusCode::TOO_MANY_REQUESTS,
            "too many open approvals",
        ));
    }
    let ticket = Challenge::random().to_b64url();
    all.insert(ticket.clone(), ceremony);
    Ok(ticket)
}

/// Takes the ceremony `ticket` if this device started it and it is still fresh. A ticket is
/// used once, whether the ceremony then succeeds or not.
fn take_ceremony(
    state: &HubState,
    kid: &str,
    ticket: &str,
) -> Result<Ceremony, (StatusCode, Value)> {
    let mut all = state
        .inbox
        .ceremonies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let gone = || fail(StatusCode::GONE, "this approval has ended; start again");
    if all.get(ticket).is_none_or(|c| c.kid != kid) {
        return Err(gone());
    }
    let ceremony = all.remove(ticket).ok_or_else(gone)?;
    if ceremony.started.elapsed().as_secs() >= CEREMONY_SECS {
        return Err(gone());
    }
    Ok(ceremony)
}

fn approve_start(state: &HubState, kid: &str, gate: &str) -> Reply {
    let origin =
        configured_origin(state).map_err(|_| fail(StatusCode::CONFLICT, "set hub.public_url"))?;
    let Some(Enrollment::Hub {
        origin: pinned,
        credential,
    }) = presence::load(&state.db_path).map_err(unavailable)?
    else {
        return Err(fail(StatusCode::CONFLICT, "enroll a passkey first"));
    };
    if pinned != origin {
        return Err(fail(
            StatusCode::CONFLICT,
            "the passkey belongs to another Hub address",
        ));
    }
    let id = parse_gate_id(gate).map_err(|_| fail(StatusCode::BAD_REQUEST, "bad id"))?;
    let gate = Store::open(&state.db_path)
        .and_then(|s| s.get_gate_by_id(id))
        .map_err(unavailable)?
        .filter(|g| g.status == GateStatus::Pending as i64 && g.expires_at_ms > now_unix_ms())
        .ok_or_else(|| fail(StatusCode::CONFLICT, "already decided or expired"))?;
    let rp = relying_party(&origin).map_err(unavailable)?;
    let (mut options, session) = rp.start_authentication(&[credential.id]);
    let nonce = session.challenge.0;
    let issued = session.created_at;
    // The challenge binds this gate, its request digest and expiry (presence::challenge).
    options.challenge = URL_SAFE_NO_PAD.encode(presence::challenge(&gate, &nonce, issued));
    let ticket = store_ceremony(
        state,
        Ceremony {
            kid: kid.to_owned(),
            started: Instant::now(),
            origin,
            pending: Pending::Approve {
                gate,
                nonce,
                issued,
            },
        },
    )?;
    Ok(json!({ "ticket": ticket, "get": options }))
}

fn approve_finish(
    state: &HubState,
    kid: &str,
    ticket: &str,
    response: Value,
    remember: bool,
) -> Reply {
    let ceremony = take_ceremony(state, kid, ticket)?;
    let Pending::Approve {
        gate,
        nonce,
        issued,
    } = ceremony.pending
    else {
        return Err(fail(
            StatusCode::GONE,
            "this approval has ended; start again",
        ));
    };
    if configured_origin(state).ok().as_deref() != Some(ceremony.origin.as_str()) {
        return Err(fail(
            StatusCode::CONFLICT,
            "the Hub address changed; start again",
        ));
    }
    let proof = Proof::Hub {
        nonce,
        issued,
        response,
    };
    presence::save(&state.db_path, &gate, &proof).map_err(|_| {
        fail(
            StatusCode::FORBIDDEN,
            "the passkey did not confirm this request",
        )
    })?;
    match state.gates.decide(gate.id, true, state.hub_owner_id) {
        Ok(true) => {}
        Ok(false) => return Err(fail(StatusCode::CONFLICT, "already decided or expired")),
        Err(e) => return Err(unavailable(e)),
    }
    let mut grant = None;
    if remember {
        let store = Store::open(&state.db_path).map_err(unavailable)?;
        if let Some(scope) = store.get_inbox_offer(gate.id).map_err(unavailable)? {
            let now = now_unix_ms();
            let id = store
                .insert_standing_grant(&scope, now, now + DEFAULT_GRANT_TTL_MS, Some(gate.id))
                .map_err(unavailable)?;
            grant = Some(Uuid::from_bytes(id).to_string());
        }
    }
    Ok(json!({ "approved": format_gate_id(gate.id), "grant": grant }))
}

fn enroll_start(state: &HubState, kid: &str) -> Reply {
    let origin =
        configured_origin(state).map_err(|_| fail(StatusCode::CONFLICT, "set hub.public_url"))?;
    if presence::load(&state.db_path)
        .map_err(unavailable)?
        .is_some()
    {
        return Err(fail(StatusCode::CONFLICT, "a passkey is already enrolled"));
    }
    let rp = relying_party(&origin).map_err(unavailable)?;
    let (options, session) =
        rp.start_registration(&state.hub_owner_id, "operator", "Latch operator", &[]);
    let ticket = store_ceremony(
        state,
        Ceremony {
            kid: kid.to_owned(),
            started: Instant::now(),
            origin,
            pending: Pending::Enroll(session),
        },
    )?;
    Ok(json!({ "ticket": ticket, "create": options }))
}

fn enroll_finish(state: &HubState, kid: &str, ticket: &str, response: Value) -> Reply {
    let ceremony = take_ceremony(state, kid, ticket)?;
    let Pending::Enroll(session) = ceremony.pending else {
        return Err(fail(
            StatusCode::GONE,
            "this enrollment has ended; start again",
        ));
    };
    let refused = || fail(StatusCode::FORBIDDEN, "the passkey was not created");
    let data = serde_json::from_value(response).map_err(|_| refused())?;
    let credential = relying_party(&ceremony.origin)
        .map_err(unavailable)?
        .finish_registration(&session, &data)
        .map_err(|_| refused())?;
    presence::enroll(
        &state.db_path,
        &Enrollment::Hub {
            origin: ceremony.origin,
            credential,
        },
    )
    .map_err(|_| fail(StatusCode::CONFLICT, "a passkey is already enrolled"))?;
    Ok(json!({ "enrolled": true }))
}

pub(super) fn revoke_grant(state: &HubState, id: &str) -> Result<(), String> {
    let uuid = Uuid::parse_str(id).map_err(|_| format!("'{id}' is not a grant id"))?;
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    match store.revoke_standing_grant(*uuid.as_bytes(), now_unix_ms()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("no live grant {id}")),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn unpair(state: &HubState, kid: &str) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    match store.revoke_inbox_device(kid, now_unix_ms()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("no paired device {kid}")),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn devices_text(state: &HubState) -> Result<String, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let devices = store.list_inbox_devices().map_err(|e| e.to_string())?;
    if devices.is_empty() {
        return Ok("No paired devices".into());
    }
    Ok(devices
        .iter()
        .map(|d| format!("{}  {}", d.kid, d.label))
        .collect::<Vec<_>>()
        .join("\n"))
}

pub(super) fn grants_text(state: &HubState) -> Result<String, String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    let now = now_unix_ms();
    let grants = store.list_standing_grants(now).map_err(|e| e.to_string())?;
    if grants.is_empty() {
        return Ok("No standing grants".into());
    }
    Ok(grants
        .iter()
        .map(|g| {
            let days = (g.expires_at_ms - now) / 86_400_000;
            format!(
                "{}  {} on {} at {}: {} ({days} days left)",
                Uuid::from_bytes(g.id),
                g.scope.agent,
                g.scope.identity,
                g.scope.origin,
                g.scope.class
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}
