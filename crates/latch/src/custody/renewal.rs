//! Why a login was not renewed, in words for errors, the log and `latch doctor`.

use std::fmt;
use std::path::Path;

use crate::custody::CustodyError;
use crate::custody::client_auth::TokenError;
use crate::custody::oauth::now_unix_ms;
use crate::store::{FailedRenewal, SealedSecretRow, Store};

/// Why a stored login was not renewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRenewed {
    /// The provider never gave a refresh token, so there was nothing to ask it with.
    NoRefreshToken,
    /// The provider answered with an error.
    Refused {
        status: u16,
        /// Its error code (RFC 6749 section 5.2), if it gave one. Nothing else it says is
        /// repeated: it may hold what was sent.
        code: Option<String>,
    },
    /// The provider could not be reached, or did not answer in time.
    NoAnswer,
    /// The provider's answer was no error, but held no usable token either.
    Unusable,
}

impl fmt::Display for NotRenewed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRefreshToken => f.write_str(
                "its access token no longer works, and the provider gave no refresh token",
            ),
            Self::Refused { status, code } => {
                let code = code.as_deref().unwrap_or("no usable error code");
                write!(f, "the provider refused the refresh: HTTP {status}, {code}")
            }
            Self::NoAnswer => f.write_str("the provider did not answer"),
            Self::Unusable => f.write_str("the provider's answer can't be read"),
        }
    }
}

/// The error for a provider that refused a refresh. It asks for a login only if the login may be
/// at fault: a provider that finds fault with the request has said nothing about the login.
/// `secrets` are those the request held.
pub(super) fn refused(
    route_key: &str,
    status: u16,
    refusal: Option<&TokenError>,
    secrets: &[&str],
) -> CustodyError {
    let needs_login = match refusal {
        Some(e) => e.needs_login() || matches!(status, 400 | 401) && !e.blames_request(),
        None => matches!(status, 400 | 401),
    };
    let route_key = route_key.to_owned();
    let code = refusal.and_then(|e| e.code(secrets));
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
/// last time: an agent may try again and again.
pub(super) fn note(
    db_path: &Path,
    account_id: [u8; 16],
    secret: &SealedSecretRow,
    route_key: &str,
    err: &CustodyError,
) {
    let (why, needs_login) = match err {
        CustodyError::AuthRequired { why: Some(why), .. } => (why, true),
        CustodyError::NotRenewed { why, .. } => (why, false),
        // Nothing was sent.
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
