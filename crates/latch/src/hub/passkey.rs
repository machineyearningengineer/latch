//! WebAuthn ceremonies are started only on the operator socket. The link
//! fragment identifies a short-lived ceremony and never enters an HTTP URL.
use super::state::{HubCtlResponse, HubState};
use crate::{
    action_card::ActionCard,
    custody::oauth::now_unix_ms,
    gate::parse_gate_id,
    pipe::http_proxy::ProxyBody,
    presence::{self, Enrollment, Proof},
    store::{Store, StoreError, m2::GateRow},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use passkey_auth::{
    Attachment, AuthenticationState, Challenge, PasskeyCredential, RegistrationState, Webauthn,
};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Mutex, time::Instant};

#[derive(Default)]
pub(super) struct Sessions(Mutex<HashMap<String, Session>>);
struct Session {
    started: Instant,
    origin: String,
    options: Value,
    operation: Operation,
}
enum Operation {
    Register(RegistrationState),
    Approve {
        gate: GateRow,
        nonce: Vec<u8>,
        issued: u64,
    },
}

fn relying_party(origin: &str) -> Result<Webauthn, StoreError> {
    let url = url::Url::parse(origin).map_err(|_| StoreError::Presence)?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
        return Err(StoreError::Presence);
    }
    Ok(
        Webauthn::new(url.domain().ok_or(StoreError::Presence)?, "Latch", origin)
            .authenticator_attachment(Attachment::Any)
            .require_user_verification(true)
            .strict_base64(true),
    )
}

fn configured_origin(state: &HubState) -> Result<String, StoreError> {
    let url = state
        .current_config()
        .hub
        .public_url
        .ok_or(StoreError::Presence)?;
    Ok(url.trim_end_matches('/').to_owned())
}

pub(crate) fn verify(
    origin: &str,
    key: &PasskeyCredential,
    digest: [u8; 32],
    issued: u64,
    response: &Value,
) -> Result<(), StoreError> {
    let state = AuthenticationState {
        challenge: Challenge(digest.into()),
        allow_credentials: vec![key.id.clone()],
        created_at: issued,
        user_handle: None,
    };
    let response = serde_json::from_value(response.clone()).map_err(|_| StoreError::Presence)?;
    relying_party(origin)?
        .finish_authentication(&state, &response, key)
        .map_err(|_| StoreError::Presence)?;
    Ok(())
}

pub(super) fn start(state: &HubState, id: Option<String>) -> HubCtlResponse {
    match begin(state, id) {
        Ok(message) => HubCtlResponse::Ok { message },
        Err(e) => HubCtlResponse::Error {
            message: e.to_string(),
        },
    }
}

fn begin(state: &HubState, id: Option<String>) -> Result<String, StoreError> {
    let origin = configured_origin(state).unwrap_or_default();
    let rp = relying_party(&origin)
        .map_err(|_| std::io::Error::other("set hub.public_url to the HTTPS origin of the Hub"))?;
    let (options, operation) = match (id, presence::load(&state.db_path)?) {
        (None, None) => {
            let (options, session) =
                rp.start_registration(&state.hub_owner_id, "operator", "Latch operator", &[]);
            (json!({"create":options}), Operation::Register(session))
        }
        (
            Some(id),
            Some(Enrollment::Hub {
                origin: pinned,
                credential,
            }),
        ) if origin == pinned => {
            let gate = Store::open(&state.db_path)?
                .get_gate_by_id(parse_gate_id(&id).map_err(|_| StoreError::Presence)?)?
                .filter(|g| g.status == 0 && g.expires_at_ms > now_unix_ms())
                .ok_or_else(|| std::io::Error::other("gate is not pending"))?;
            let (mut options, session) = rp.start_authentication(&[credential.id]);
            let nonce = session.challenge.0;
            let issued = session.created_at;
            options.challenge = URL_SAFE_NO_PAD.encode(presence::challenge(&gate, &nonce, issued));
            let card = ActionCard::decode_storage(&gate.display_summary);
            let details = card.render_details(&gate.request_digest, false);
            (
                json!({"get":options,"route":gate.route,"headline":card.headline,"details":details,"digest":blake3::Hash::from(gate.request_digest).to_hex().as_str()}),
                Operation::Approve {
                    gate,
                    nonce,
                    issued,
                },
            )
        }
        _ => {
            return Err(std::io::Error::other(
                "check enrollment and public URL. Existing passkeys cannot be replaced",
            )
            .into());
        }
    };
    let mut sessions = state
        .ceremonies
        .0
        .lock()
        .map_err(|_| StoreError::Presence)?;
    sessions.retain(|_, s| s.started.elapsed().as_secs() < 180);
    if sessions.len() >= 64 {
        return Err(StoreError::Presence);
    }
    let ticket = Challenge::random().to_b64url();
    let link = format!("{origin}/v1/passkey#{ticket}");
    sessions.insert(
        ticket,
        Session {
            started: Instant::now(),
            origin,
            options,
            operation,
        },
    );
    Ok(link)
}

fn submit(
    state: &HubState,
    origin: &str,
    ticket: &str,
    response: Option<Value>,
) -> Result<Value, StoreError> {
    let mut sessions = state
        .ceremonies
        .0
        .lock()
        .map_err(|_| StoreError::Presence)?;
    let session = sessions.get(ticket).ok_or(StoreError::Presence)?;
    if session.started.elapsed().as_secs() >= 180
        || session.origin != origin
        || configured_origin(state)? != origin
    {
        return Err(StoreError::Presence);
    }
    let Some(response) = response else {
        return Ok(session.options.clone());
    };
    let session = sessions.remove(ticket).ok_or(StoreError::Presence)?;
    drop(sessions);
    match session.operation {
        Operation::Register(reg) => {
            let data = serde_json::from_value(response).map_err(|_| StoreError::Presence)?;
            let credential = relying_party(origin)?
                .finish_registration(&reg, &data)
                .map_err(|_| StoreError::Presence)?;
            presence::enroll(
                &state.db_path,
                &Enrollment::Hub {
                    origin: origin.to_owned(),
                    credential,
                },
            )?;
        }
        Operation::Approve {
            gate,
            nonce,
            issued,
        } => {
            presence::save(
                &state.db_path,
                &gate,
                &Proof::Hub {
                    nonce,
                    issued,
                    response,
                },
            )?;
            if !state
                .gates
                .decide(gate.id, true, state.hub_owner_id)
                .map_err(|_| StoreError::Presence)?
            {
                return Err(StoreError::Presence);
            }
        }
    }
    Ok(json!({"ok":true}))
}

async fn post(req: Request<Incoming>, state: &HubState) -> Result<Value, StoreError> {
    let (parts, body) = req.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or(StoreError::Presence)
    };
    let ticket = header("x-latch-ticket")?;
    let origin = header("origin")?;
    if header("content-type")? != "application/json" {
        return Err(StoreError::Presence);
    }
    let body = Limited::new(body, 65536)
        .collect()
        .await
        .map_err(|_| StoreError::Presence)?
        .to_bytes();
    let response = serde_json::from_slice(&body).map_err(|_| StoreError::Presence)?;
    submit(state, origin, ticket, response)
}

pub(super) async fn serve(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let (status, kind, body) = match *req.method() {
        Method::GET => (
            StatusCode::OK,
            "text/html; charset=utf-8",
            ProxyBody::full(include_str!("passkey.html")),
        ),
        Method::POST => match post(req, state).await {
            Ok(data) => (
                StatusCode::OK,
                "application/json",
                ProxyBody::full(data.to_string()),
            ),
            Err(_) => (
                StatusCode::FORBIDDEN,
                "application/json",
                ProxyBody::full("{}"),
            ),
        },
        _ => (
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain",
            ProxyBody::full(""),
        ),
    };
    let mut result = Response::new(body);
    *result.status_mut() = status;
    for (name, value) in [
        ("content-type", kind),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
        ),
    ] {
        result
            .headers_mut()
            .insert(name, http::HeaderValue::from_static(value));
    }
    result
}
