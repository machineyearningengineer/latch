//! Tells why a login was not renewed: in the error, the log and `latch doctor`.

use std::path::Path;

use crate::custody::client_auth::{Fault, TokenError};
use crate::custody::oauth::now_unix_ms;
use crate::custody::{CustodyError, NotRenewed};
use crate::store::{FailedRenewal, SealedSecretRow, Store};

/// The error for a provider that refused a refresh. It asks for a login only if the login may be
/// at fault: a provider that finds fault with the request has said nothing about the login.
pub(super) fn refused(route_key: &str, status: u16, refusal: Option<&TokenError>) -> CustodyError {
    let (code, fault) = match refusal {
        Some(e) => e
            .code()
            .unwrap_or(("an error code latch doesn't know", Fault::Unclear)),
        None => ("no error code", Fault::Unclear),
    };
    let needs_login = match fault {
        Fault::Login => true,
        Fault::Request => false,
        Fault::Unclear => matches!(status, 400 | 401),
    };
    let route_key = route_key.to_owned();
    let why = NotRenewed::Refused { status, code };
    if needs_login {
        CustodyError::AuthRequired {
            route_key,
            why: Some(why),
        }
    } else {
        CustodyError::NotRenewed { route_key, why }
    }
}

/// Keeps why `secret` was not renewed for `latch doctor`, and logs it unless it was the same the
/// last time: an agent may try again and again. `over` is whether its access token's time is up.
pub(super) fn note(
    db_path: &Path,
    account_id: [u8; 16],
    (secret, over): (&SealedSecretRow, bool),
    route_key: &str,
    err: &CustodyError,
) {
    let (why, needs_login) = match err {
        // Here only the server said no, perhaps to this one request. The provider was not asked.
        CustodyError::AuthRequired {
            why: Some(why @ NotRenewed::NoRefreshToken),
            ..
        } => (why, over),
        CustodyError::AuthRequired { why: Some(why), .. } => (why, true),
        CustodyError::NotRenewed { why, .. } => (why, false),
        // No try to renew it, such as while latch stops.
        _ => return,
    };
    let failed = FailedRenewal {
        why: why.to_string(),
        needs_login,
        at_ms: now_unix_ms(),
    };
    let news = Store::open(db_path)
        .and_then(|store| store.record_failed_renewal(account_id, &secret.ciphertext, &failed));
    // Not stored, it is at least logged.
    if news.unwrap_or(true) {
        eprintln!("warning: the login for '{route_key}' was not renewed: {why}");
    }
}
