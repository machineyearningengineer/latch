//! What a paired device may ask. Reading, denying and unpairing are safe directions and need only the device's signature. Approving and enrolling the first
//! passkey need a WebAuthn ceremony the Hub started for that device.

use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use passkey_auth::{Challenge, RegistrationState};
use serde::Deserialize;
use serde_json::{Value, json};

use super::device::Call;
use crate::custody::oauth::now_unix_ms;
use crate::gate::{format_gate_id, parse_gate_id};
use crate::hub::passkey::{configured_origin, relying_party};
use crate::hub::state::HubState;
use crate::presence::{self, Enrollment, Proof};
use crate::store::Store;
use crate::store::m2::{GateRow, GateStatus};

/// How long a started ceremony may take.
const CEREMONY_SECS: u64 = 180;
const MAX_CEREMONIES: usize = 64;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Op {
    List,
    More {
        of: super::listing::Of,
        after: String,
    },
    ApproveStart {
        gate: String,
    },
    ApproveFinish {
        ticket: String,
        response: Value,
    },
    Deny {
        gate: String,
    },
    EnrollStart,
    EnrollFinish {
        ticket: String,
        response: Value,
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
        gate: Box<GateRow>,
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
        Op::List => super::listing::list(state, &call.kid),
        Op::More { of, after } => super::listing::more(state, &call.kid, of, &after),
        Op::ApproveStart { gate } => approve_start(state, &call.kid, &gate),
        Op::ApproveFinish { ticket, response } => {
            approve_finish(state, &call.kid, &ticket, response)
        }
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
        Op::Unpair { kid } => unpair(state, &kid)
            .map(|()| json!({ "unpaired": kid }))
            .map_err(|m| fail(StatusCode::CONFLICT, &m)),
    }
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
    let store = Store::open(&state.db_path).map_err(unavailable)?;
    let gate = store
        .get_gate_by_id(id)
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
                gate: Box::new(gate),
                nonce,
                issued,
            },
        },
    )?;
    Ok(json!({ "ticket": ticket, "get": options }))
}

fn approve_finish(state: &HubState, kid: &str, ticket: &str, response: Value) -> Reply {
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
        Ok(true) => Ok(json!({ "approved": format_gate_id(gate.id) })),
        Ok(false) => Err(fail(StatusCode::CONFLICT, "already decided or expired")),
        Err(e) => {
            // Withdraw the proof only while the gate still waits: if another path approved it
            // meanwhile, its consumption needs the proof.
            let waiting = Store::open(&state.db_path)
                .and_then(|s| s.get_gate_by_id(gate.id))
                .is_ok_and(|g| g.is_some_and(|g| g.status == GateStatus::Pending as i64));
            if waiting && let Err(error) = presence::discard(&state.db_path, &gate) {
                tracing::warn!(%error, "could not withdraw the proof of an approval that failed");
            }
            Err(unavailable(e))
        }
    }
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

pub(super) fn unpair(state: &HubState, kid: &str) -> Result<(), String> {
    let store = Store::open(&state.db_path).map_err(|e| e.to_string())?;
    match store.revoke_inbox_device(kid, now_unix_ms()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("no paired device {kid}")),
        Err(e) => Err(e.to_string()),
    }
}
