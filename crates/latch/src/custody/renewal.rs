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
        /// Its error code (RFC 6749 section 5.2), if it gave one.
        code: Option<String>,
        /// Its code and description, without secrets.
        words: String,
    },
    /// The provider's answer was no error, but had no token in it either.
    Unusable,
}

impl NotRenewed {
    /// For the log and `latch doctor`: of the provider's words, only its error code.
    pub(crate) fn brief(&self) -> String {
        match self {
            Self::NoRefreshToken => {
                "its access token no longer works, and the provider gave no refresh token"
                    .to_owned()
            }
            Self::Refused { status, code, .. } => {
                let code = code.as_deref().unwrap_or("no error code");
                format!("the provider refused the refresh: HTTP {status}, {code}")
            }
            Self::Unusable => "the provider's answer had no token in it".to_owned(),
        }
    }
}

impl fmt::Display for NotRenewed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { status, words, .. } if !words.is_empty() => {
                write!(
                    f,
                    "the provider refused the refresh: HTTP {status}, {words}"
                )
            }
            _ => f.write_str(&self.brief()),
        }
    }
}

/// The error for a provider that refused a refresh. It asks for a login only if the login may be
/// at fault: a provider that finds fault with the request has said nothing about the login.
pub(super) fn refused(
    route_key: &str,
    status: u16,
    refusal: Option<&TokenError>,
    (code, words): (Option<String>, String),
) -> CustodyError {
    let needs_login = match refusal {
        Some(e) => e.needs_login() || matches!(status, 400 | 401) && !e.blames_request(),
        None => matches!(status, 400 | 401),
    };
    let route_key = route_key.to_owned();
    let why = NotRenewed::Refused {
        status,
        code,
        words,
    };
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
        CustodyError::AuthRequired { why: Some(why), .. } => (why.brief(), true),
        CustodyError::NotRenewed { why, .. } => (why.brief(), false),
        CustodyError::Http(_) => ("the provider did not answer".to_owned(), false),
        // Nothing was sent.
        _ => return,
    };
    let failed = FailedRenewal {
        why,
        needs_login,
        at_ms: now_unix_ms(),
    };
    let news = Store::open(db_path)
        .and_then(|store| store.record_failed_renewal(account_id, &secret.ciphertext, &failed));
    // Not stored, it is at least logged.
    if news.unwrap_or(true) {
        eprintln!(
            "warning: the login for '{route_key}' was not renewed: {}",
            failed.why
        );
    }
}
