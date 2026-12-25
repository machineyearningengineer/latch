//! Pairs a device with the Hub over SPAKE2+: the code from `latch hub pair` for a root lease.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use serde::Deserialize;
use uuid::Uuid;

use crate::custody::oauth::now_unix_ms;
use crate::hub::dpop::ed25519_jwk_thumbprint;
use crate::hub::proxy::json_error;
use crate::hub::roles::pairing_role;
use crate::hub::server::json_ok;
use crate::hub::spake2::PendingPairing;
use crate::hub::state::HubState;
use crate::pipe::http_proxy::ProxyBody;
use crate::store::Store;
use crate::store::m4::{NewPrincipal, PrincipalKind, PrincipalRole};

/// Default TTL for paired human/device root leases (24 hours).
const DEFAULT_PAIRED_LEASE_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

#[derive(Deserialize)]
struct PairStartBody {
    pair_id: String,
    share_a_b64: String,
}

/// Handles `POST /v1/pair/start`: round 1 for a pairing code.
pub(super) async fn start(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let body = match crate::body::read(req.into_body(), "body", crate::body::SMALL).await {
        Ok(body) => body,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let Ok(parsed) = serde_json::from_slice::<PairStartBody>(&body) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid pair/start JSON");
    };
    let Ok(share_vec) = URL_SAFE_NO_PAD.decode(&parsed.share_a_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid share_a base64");
    };
    let Ok(share_a): Result<[u8; 32], _> = share_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "share_a must be 32 bytes");
    };

    let mut reg = state
        .pairings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match reg.respond_start(&parsed.pair_id, &share_a, now_unix_ms()) {
        Ok((share_b, confirm_b)) => json_ok(&serde_json::json!({
            "hub_pk_b64": state.hub_pk_b64(),
            "share_b_b64": URL_SAFE_NO_PAD.encode(share_b),
            "confirm_b_b64": URL_SAFE_NO_PAD.encode(confirm_b),
        })),
        Err(e) => json_error(StatusCode::UNAUTHORIZED, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct PairFinishBody {
    pair_id: String,
    confirm_a_b64: String,
    device_pk_b64: String,
}

/// Handles `POST /v1/pair/finish`: round 2, which gives the device its lease.
pub(super) async fn finish(req: Request<Incoming>, state: &HubState) -> Response<ProxyBody> {
    let body = match crate::body::read(req.into_body(), "body", crate::body::SMALL).await {
        Ok(body) => body,
        Err((status, msg)) => return json_error(status, &msg),
    };
    let Ok(parsed) = serde_json::from_slice::<PairFinishBody>(&body) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid pair/finish JSON");
    };
    let Ok(confirm_vec) = URL_SAFE_NO_PAD.decode(&parsed.confirm_a_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid confirm_a");
    };
    let Ok(confirm_a): Result<[u8; 32], _> = confirm_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "confirm_a must be 32 bytes");
    };
    let Ok(pk_vec) = URL_SAFE_NO_PAD.decode(&parsed.device_pk_b64) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid device_pk");
    };
    let Ok(device_pk): Result<[u8; 32], _> = pk_vec.try_into() else {
        return json_error(StatusCode::BAD_REQUEST, "device_pk must be 32 bytes");
    };

    let done = state
        .pairings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .finish(&parsed.pair_id, &confirm_a, now_unix_ms());
    match done {
        Ok(pairing) => grant(state, pairing, device_pk),
        Err(e) => json_error(StatusCode::UNAUTHORIZED, &e.to_string()),
    }
}

/// Gives the device its lease by what `hub.toml` says now, which may have changed since the
/// code was made. No change is applied until the lease is recorded, so the next one finds it.
fn grant(state: &HubState, pairing: PendingPairing, device_pk: [u8; 32]) -> Response<ProxyBody> {
    let _changing = state
        .config_change
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(e) = state.reload_if_changed() {
        tracing::warn!("no device can pair until hub.toml is readable: {e}");
        let message = "the hub cannot read its configuration: ask for a new pairing code";
        return json_error(StatusCode::SERVICE_UNAVAILABLE, message);
    }
    let cfg = state.current_config();
    let subject = pairing.subject;
    let role_by = |from_config| pairing_role(&cfg, &subject, pairing.role.clone(), from_config);
    // A role that was given holds until hub.toml lists another one.
    let relisted = pairing.listed.is_some() && role_by(true).ok() != pairing.listed;
    let Ok(role_str) = role_by(pairing.role_from_config || relisted) else {
        let message = "this person is not in the hub's configuration";
        return json_error(StatusCode::FORBIDDEN, message);
    };

    let role = PrincipalRole::parse(&role_str).unwrap_or(PrincipalRole::Member);
    let Ok(store) = Store::open(&state.db_path) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "store open failed");
    };
    let now = now_unix_ms();

    let principal = match store.get_principal_by_subject(&subject) {
        Ok(Some(existing)) => {
            if let Err(e) = store.update_principal_role_and_key(
                existing.id,
                role,
                Some("ed25519"),
                Some(&device_pk),
            ) {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
            }
            match store.get_principal_by_id(existing.id) {
                Ok(Some(p)) => p,
                _ => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "principal load failed"),
            }
        }
        Ok(None) => {
            let Ok(id) = store.insert_principal(&NewPrincipal {
                kind: PrincipalKind::Human,
                role,
                subject: &subject,
                owner_id: None,
                invited_by: Some(state.hub_owner_id),
                key_alg: Some("ed25519"),
                public_key: Some(&device_pk),
                now_ms: now,
            }) else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "principal insert failed");
            };
            match store.get_principal_by_id(id) {
                Ok(Some(p)) => p,
                _ => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "principal load failed"),
            }
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    let (routes, budget, read_only) = cfg
        .member(&subject)
        .map(|m| (m.routes.clone(), m.budget_micros, m.read_only))
        .unwrap_or_else(|| (Vec::new(), None, false));
    let dpop_jkt = ed25519_jwk_thumbprint(&device_pk);

    match state.mint_root_lease(
        &store,
        &principal,
        None,
        device_pk,
        dpop_jkt,
        &routes,
        budget,
        read_only,
        DEFAULT_PAIRED_LEASE_TTL_MS,
    ) {
        Ok((chain, lease_chain_b64, expires_at_ms)) => {
            let member_routes: Vec<&str> = if routes.iter().any(|r| r == "*") {
                cfg.routes.iter().map(|r| r.key.as_str()).collect()
            } else {
                routes.iter().map(String::as_str).collect()
            };
            json_ok(&serde_json::json!({
                "subject": subject,
                "role": role.as_str(),
                "hub_pk_b64": state.hub_pk_b64(),
                "root_lease_id": Uuid::from_bytes(chain.root.root_lease_id.0).to_string(),
                "lease_chain_b64": lease_chain_b64,
                "expires_at_ms": expires_at_ms,
                "routes": member_routes,
            }))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e),
    }
}
