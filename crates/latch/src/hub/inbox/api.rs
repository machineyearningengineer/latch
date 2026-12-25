//! What a paired device may ask. Reading, denying, revoking and unpairing are safe directions
//! and need only the device's signature. Approving and enrolling the first passkey need a
//! WebAuthn ceremony the Hub started for that device.

use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use passkey_auth::{Challenge, PasskeyCredential, RegistrationState};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Host;
use super::browser;
use super::device::Call;
use crate::custody::oauth::now_unix_ms;
use crate::gate::{format_gate_id, parse_gate_id};
use crate::hub::passkey::relying_party;
use crate::presence::{self, Enrollment, Proof};
use crate::store::inbox::PushSubscription;
use crate::store::m2::{GateRow, GateStatus};
use crate::store::{BrowserGate, Store, StoreError};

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
    /// Starts the passkey ceremony for a browser request; `remember` also leaves its grant.
    BrowserApproveStart {
        request: String,
        remember: bool,
    },
    /// Denies a browser request or dismisses a human step.
    BrowserDeny {
        request: String,
    },
    RevokeGrant {
        grant: String,
    },
    EnrollStart,
    EnrollFinish {
        ticket: String,
        response: Value,
    },
    Unpair {
        kid: String,
    },
    /// A new recovery code in place of the last. It can replace the passkey, so it needs it.
    RecoveryStart,
    RecoveryFinish {
        ticket: String,
        response: Value,
    },
    /// Stores this device's Web Push subscription (`PushSubscription.toJSON()`'s fields).
    Subscribe {
        endpoint: String,
        p256dh: String,
        auth: String,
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
    Browser {
        gate: Box<BrowserGate>,
        remember: bool,
        credential: Box<PasskeyCredential>,
        nonce: Vec<u8>,
        issued: u64,
    },
    Enroll(RegistrationState),
    Recovery {
        credential: Box<PasskeyCredential>,
        digest: [u8; 32],
        issued: u64,
    },
}

pub(super) type Reply = Result<Value, (StatusCode, Value)>;

pub(super) fn fail(status: StatusCode, message: &str) -> (StatusCode, Value) {
    (status, json!({ "error": message }))
}

pub(super) fn unavailable<E>(_: E) -> (StatusCode, Value) {
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "latch could not answer; try again",
    )
}

pub(super) async fn handle(state: &dyn Host, call: Call) -> Reply {
    match call.op {
        Op::List => super::listing::list(state, &call.kid),
        Op::More { of, after } => super::listing::more(state, &call.kid, of, &after),
        Op::ApproveStart { gate } => approve_start(state, &call.kid, &gate),
        Op::ApproveFinish { ticket, response } => {
            approve_finish(state, &call.kid, &ticket, response)
        }
        Op::Deny { gate } => {
            let id = parse_gate_id(&gate).map_err(|_| fail(StatusCode::BAD_REQUEST, "bad id"))?;
            match state.gates().decide(id, false, state.owner_id()) {
                Ok(true) => Ok(json!({ "denied": gate })),
                Ok(false) => Err(fail(StatusCode::CONFLICT, "already decided or expired")),
                Err(e) => Err(unavailable(e)),
            }
        }
        Op::BrowserApproveStart { request, remember } => {
            browser_approve_start(state, &call.kid, &request, remember)
        }
        Op::BrowserDeny { request } => browser::answer(state, &request, false, false),
        Op::RevokeGrant { grant } => browser::revoke(state, &grant),
        Op::EnrollStart => enroll_start(state, &call.kid),
        Op::EnrollFinish { ticket, response } => enroll_finish(state, &call.kid, &ticket, response),
        Op::Subscribe {
            endpoint,
            p256dh,
            auth,
        } => subscribe(state, call.kid, endpoint, &p256dh, &auth).await,
        Op::RecoveryStart => recovery_start(state, &call.kid),
        Op::RecoveryFinish { ticket, response } => {
            recovery_finish(state, &call.kid, &ticket, &response)
        }
        Op::Unpair { kid } => unpair(state, &kid)
            .map(|()| json!({ "unpaired": kid }))
            .map_err(|m| fail(StatusCode::CONFLICT, &m)),
    }
}

fn store_ceremony(state: &dyn Host, ceremony: Ceremony) -> Result<String, (StatusCode, Value)> {
    let mut all = state
        .runtime()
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
    state: &dyn Host,
    kid: &str,
    ticket: &str,
) -> Result<Ceremony, (StatusCode, Value)> {
    let mut all = state
        .runtime()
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

/// Forgets every ceremony these devices started.
pub(super) fn end_ceremonies(state: &dyn Host, kids: &[String]) {
    state
        .runtime()
        .ceremonies
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|_, c| !kids.contains(&c.kid));
}

/// The Hub's address and the operator's passkey for it.
fn operator_passkey(state: &dyn Host) -> Result<(String, PasskeyCredential), (StatusCode, Value)> {
    let origin = state.origin().map_err(|m| fail(StatusCode::CONFLICT, m))?;
    let Some(Enrollment::Hub {
        origin: pinned,
        credential,
    }) = presence::load(state.db_path()).map_err(unavailable)?
    else {
        return Err(fail(StatusCode::CONFLICT, "enroll a passkey first"));
    };
    if pinned != origin {
        return Err(fail(
            StatusCode::CONFLICT,
            "the passkey belongs to another address",
        ));
    }
    Ok((origin, credential))
}

fn browser_approve_start(state: &dyn Host, kid: &str, request: &str, remember: bool) -> Reply {
    let (origin, credential) = operator_passkey(state)?;
    let gate = browser::approvable(state, request, remember)?;
    let rp = relying_party(&origin).map_err(unavailable)?;
    let (mut options, session) = rp.start_authentication(std::slice::from_ref(&credential.id));
    let nonce = session.challenge.0;
    let issued = session.created_at;
    options.challenge = URL_SAFE_NO_PAD.encode(browser::challenge(&gate, remember, &nonce, issued));
    let ticket = store_ceremony(
        state,
        Ceremony {
            kid: kid.to_owned(),
            started: Instant::now(),
            origin,
            pending: Pending::Browser {
                gate: Box::new(gate),
                remember,
                credential: Box::new(credential),
                nonce,
                issued,
            },
        },
    )?;
    Ok(json!({ "ticket": ticket, "get": options }))
}

fn approve_start(state: &dyn Host, kid: &str, gate: &str) -> Reply {
    let (origin, credential) = operator_passkey(state)?;
    let id = parse_gate_id(gate).map_err(|_| fail(StatusCode::BAD_REQUEST, "bad id"))?;
    let store = Store::open(state.db_path()).map_err(unavailable)?;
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

fn recovery_start(state: &dyn Host, kid: &str) -> Reply {
    let (origin, credential) = operator_passkey(state)?;
    let rp = relying_party(&origin).map_err(unavailable)?;
    let (mut options, session) = rp.start_authentication(std::slice::from_ref(&credential.id));
    // Bound to this purpose, so an approval's assertion is never one for a new code.
    let digest: [u8; 32] = blake3::Hasher::new_derive_key("Latch recovery code v1")
        .update(&session.challenge.0)
        .finalize()
        .into();
    options.challenge = URL_SAFE_NO_PAD.encode(digest);
    let ticket = store_ceremony(
        state,
        Ceremony {
            kid: kid.to_owned(),
            started: Instant::now(),
            origin,
            pending: Pending::Recovery {
                credential: Box::new(credential),
                digest,
                issued: session.created_at,
            },
        },
    )?;
    Ok(json!({ "ticket": ticket, "get": options }))
}

fn recovery_finish(state: &dyn Host, kid: &str, ticket: &str, response: &Value) -> Reply {
    let _settling = state.runtime().settle();
    let ceremony = take_ceremony(state, kid, ticket)?;
    let Pending::Recovery {
        credential,
        digest,
        issued,
    } = ceremony.pending
    else {
        return Err(fail(StatusCode::GONE, "this has ended; start again"));
    };
    crate::hub::passkey::verify(&ceremony.origin, &credential, digest, issued, response)
        .map_err(|_| fail(StatusCode::FORBIDDEN, "the passkey did not confirm this"))?;
    let code = super::recovery::replace(state).map_err(unavailable)?;
    Ok(json!({ "recovery": code }))
}

/// From here on no device may replace the passkey.
fn keep_passkey(state: &dyn Host) -> Result<(), StoreError> {
    Store::open(state.db_path())?.clear_inbox_passkey_replacer()
}

fn approve_finish(state: &dyn Host, kid: &str, ticket: &str, response: Value) -> Reply {
    let _settling = state.runtime().settle();
    let done = approve(state, kid, ticket, response)?;
    // Whoever approves has the passkey, so it is not lost.
    if let Err(error) = keep_passkey(state) {
        tracing::warn!(%error, "a recovered device may still replace the passkey");
    }
    Ok(done)
}

fn approve(state: &dyn Host, kid: &str, ticket: &str, response: Value) -> Reply {
    let ceremony = take_ceremony(state, kid, ticket)?;
    if state.origin().ok().as_deref() != Some(ceremony.origin.as_str()) {
        return Err(fail(
            StatusCode::CONFLICT,
            "the address changed; start again",
        ));
    }
    let refused = || {
        fail(
            StatusCode::FORBIDDEN,
            "the passkey did not confirm this request",
        )
    };
    let (gate, nonce, issued) = match ceremony.pending {
        Pending::Approve {
            gate,
            nonce,
            issued,
        } => (gate, nonce, issued),
        Pending::Browser {
            gate,
            remember,
            credential,
            nonce,
            issued,
        } => {
            let digest = browser::challenge(&gate, remember, &nonce, issued);
            crate::hub::passkey::verify(&ceremony.origin, &credential, digest, issued, &response)
                .map_err(|_| refused())?;
            // A gate row never changes except to settle it, so this answers what was signed.
            return browser::answer(state, &gate.request_id, true, remember);
        }
        Pending::Enroll(_) | Pending::Recovery { .. } => {
            return Err(fail(
                StatusCode::GONE,
                "this approval has ended; start again",
            ));
        }
    };
    let proof = Proof::Hub {
        nonce,
        issued,
        response,
    };
    presence::save(state.db_path(), &gate, &proof).map_err(|_| refused())?;
    match state.gates().decide(gate.id, true, state.owner_id()) {
        Ok(true) => Ok(json!({ "approved": format_gate_id(gate.id) })),
        Ok(false) => Err(fail(StatusCode::CONFLICT, "already decided or expired")),
        Err(e) => {
            // Withdraw the proof only while the gate still waits, under the writer lock so no
            // other path can approve it in between: that approval's consumption needs the proof.
            let withdrawn = Store::open(state.db_path()).and_then(|s| {
                s.while_gate_pending(gate.id, || presence::discard(state.db_path(), &gate))
            });
            if let Ok(Some(Err(error))) | Err(error) = withdrawn {
                tracing::warn!(%error, "could not withdraw the proof of an approval that failed");
            }
            Err(unavailable(e))
        }
    }
}

/// Whether `kid` may create the operator's passkey, and whether that replaces one: only the
/// device that recovered the inbox may, and never a Touch ID enrollment.
fn may_enroll(state: &dyn Host, kid: &str) -> Result<bool, (StatusCode, Value)> {
    match presence::load(state.db_path()).map_err(unavailable)? {
        None => Ok(false),
        Some(Enrollment::Hub { .. })
            if super::recovery::replaces_passkey(state, kid).map_err(unavailable)? =>
        {
            Ok(true)
        }
        Some(_) => Err(fail(StatusCode::CONFLICT, "a passkey is already enrolled")),
    }
}

fn enroll_start(state: &dyn Host, kid: &str) -> Reply {
    let origin = state.origin().map_err(|m| fail(StatusCode::CONFLICT, m))?;
    may_enroll(state, kid)?;
    let rp = relying_party(&origin).map_err(unavailable)?;
    let (options, session) =
        rp.start_registration(&state.owner_id(), "operator", "Latch operator", &[]);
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

fn enroll_finish(state: &dyn Host, kid: &str, ticket: &str, response: Value) -> Reply {
    let _settling = state.runtime().settle();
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
    let enrollment = Enrollment::Hub {
        origin: ceremony.origin,
        credential,
    };
    if may_enroll(state, kid)? {
        presence::replace(state.db_path(), &enrollment).map_err(unavailable)?;
        // The code this device was shown when it recovered still stands.
        keep_passkey(state).map_err(unavailable)?;
        return Ok(json!({ "enrolled": true }));
    }
    presence::enroll(state.db_path(), &enrollment)
        .map_err(|_| fail(StatusCode::CONFLICT, "a passkey is already enrolled"))?;
    let code = super::recovery::replace(state).map_err(unavailable)?;
    Ok(json!({ "enrolled": true, "recovery": code }))
}

async fn subscribe(
    state: &dyn Host,
    kid: String,
    endpoint: String,
    p256dh: &str,
    auth: &str,
) -> Reply {
    let bad = || {
        fail(
            StatusCode::BAD_REQUEST,
            "this push subscription cannot be used",
        )
    };
    let sub = PushSubscription {
        kid,
        endpoint,
        p256dh: URL_SAFE_NO_PAD
            .decode(p256dh.trim_end_matches('='))
            .map_err(|_| bad())?,
        auth: URL_SAFE_NO_PAD
            .decode(auth.trim_end_matches('='))
            .map_err(|_| bad())?,
    };
    let loopback = state.push_loopback();
    if !super::push::valid_subscription(&sub, loopback).await {
        return Err(bad());
    }
    let stored = Store::open(state.db_path())
        .and_then(|s| s.put_push_subscription(&sub, now_unix_ms()))
        .map_err(unavailable)?;
    if !stored {
        return Err(fail(
            StatusCode::CONFLICT,
            "this device is no longer paired",
        ));
    }
    Ok(json!({ "subscribed": true }))
}

pub(super) fn unpair(state: &dyn Host, kid: &str) -> Result<(), String> {
    let _settling = state.runtime().settle();
    let store = Store::open(state.db_path()).map_err(|e| e.to_string())?;
    match store.revoke_inbox_device(kid, now_unix_ms()) {
        Ok(true) => {
            super::recovery::removed(state, &[kid.to_owned()]);
            Ok(())
        }
        Ok(false) => Err(format!("no paired device {kid}")),
        Err(e) => Err(e.to_string()),
    }
}
