//! Why a login was not renewed, in words for errors, the log and `latch doctor`.

use std::fmt;
use std::path::Path;

use crate::custody::CustodyError;
use crate::custody::client_auth::{Fault, TokenError};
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
        /// Its error code (RFC 6749 section 5.2) if latch knows it, or else that it does not.
        /// These are latch's own words: the provider's may hold what it was sent.
        code: &'static str,
    },
    /// The provider could not be found or reached, or did not answer in time.
    NoAnswer,
    /// Its address is one that latch sends nothing to, such as a private one.
    Blocked,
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
                write!(f, "the provider refused the refresh: HTTP {status}, {code}")
            }
            Self::NoAnswer => f.write_str("the provider can't be reached, or did not answer"),
            Self::Blocked => f.write_str(
                "the provider's address is private or otherwise blocked, so nothing was sent",
            ),
            Self::Unusable => f.write_str("the provider's answer can't be read"),
        }
    }
}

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
