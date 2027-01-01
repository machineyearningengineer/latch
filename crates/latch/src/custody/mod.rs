//! Secret custody, AEAD sealing, and single-writer OAuth 2.1 lifecycle.

pub(crate) mod client_auth;
pub mod crypto;
pub mod http;
pub(crate) mod moving;
pub(crate) mod new_url;
pub mod oauth;
pub mod refresh;
pub(crate) mod renewal;
#[cfg(not(target_os = "macos"))]
mod service_key;

use std::cell::LazyCell;
use std::fmt;
use std::io::{IsTerminal, Write};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::add::ApiKeySecret;
use crate::process::scrubbed_command;
use crate::store::{AccountRow, Store, StoreError};

pub use renewal::NotRenewed;

/// Distinct CLI exit code when a non-interactive call requires `latch login <server>`.
pub const AUTH_REQUIRED_EXIT_CODE: u8 = 10;

/// Custody and OAuth errors.
#[derive(Debug, Error)]
pub enum CustodyError {
    #[error(
        "authentication required for '{route_key}'{} — run: {} login {route_key}",
        why.as_ref().map(|why| format!(": {why}")).unwrap_or_default(),
        latch_kernel::brand::APP_NAME
    )]
    AuthRequired {
        route_key: String,
        /// Why the login there is can't be renewed.
        why: Option<NotRenewed>,
    },
    #[error(
        "the login for '{route_key}' was not renewed: {why}. It may still be good, so try again. If this goes on, run: {} login {route_key}",
        latch_kernel::brand::APP_NAME
    )]
    NotRenewed { route_key: String, why: NotRenewed },
    #[error("the token for '{route_key}' is being refreshed or moved; try again")]
    Busy { route_key: String },
    #[error(
        "the token for '{route_key}' is held: its move to another machine was not confirmed. Settle it with {settle}"
    )]
    Held { route_key: String, settle: String },
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("keychain error: {0}")]
    Keychain(String),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("SSRF blocked: {0}")]
    SsrfBlocked(String),
    #[error("OAuth error: {0}")]
    OAuth(String),
}

/// Optional static OAuth 2.1 client overrides (e.g., `porkbun` static client + redirect URI).
/// It is written to the config, so a client secret never goes here: see `client_auth`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthStaticConfig {
    pub client_id: Option<String>,
    pub redirect_url: Option<String>,
    pub requested_scope: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub cimd_url: Option<String>,
}

/// Sealed OAuth 2.1 token payload persisted inside `account_secrets.ciphertext`.
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthTokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub token_type: String,
    pub scope: Option<String>,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub token_endpoint: String,
    pub token_endpoint_auth_method: String,
    pub issuer: String,
    /// What the login named as the server the token is for (RFC 8707), to be named again at each
    /// refresh. Builds up to 0.4.0 neither store it nor mind it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl OAuthTokenSet {
    /// Whether an unsealed secret is a login and not an API key. What is stored says so: a
    /// route's kind can be edited in the config while its login stays.
    pub(crate) fn is_in(secret: &[u8]) -> bool {
        serde_json::from_slice::<Self>(secret).is_ok()
    }
}

/// Deletes the account's login, stored or held for a move. An API key stays: revoking a route
/// ends what was signed in, not what a person entered. An earlier build could leave a held
/// login beside a key.
pub(crate) fn revoke_login(
    store: &Store,
    account: &AccountRow,
    master_key: impl FnOnce() -> Result<crypto::MasterKey, CustodyError>,
) -> Result<bool, CustodyError> {
    let oauth = account.kind == "oauth2";
    let master_key = LazyCell::new(master_key);
    // Repeated if what is stored changed since it was read, as when a refresh ended or a move
    // held it or put it back.
    loop {
        let Some(row) = store.get_secret(account.id)? else {
            if let Some(ended) = store.end_login(account.id, None, false)? {
                return Ok(ended);
            }
            continue;
        };
        let opened = match &*master_key {
            Ok(key) => key
                .unseal(&account.id, &row.ciphertext)
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        let is_login = match &opened {
            Ok(secret) if oauth => !ApiKeySecret::is_in(secret.as_slice()),
            Ok(secret) => OAuthTokenSet::is_in(secret.as_slice()),
            // On an `oauth2` route, what can't be opened counts as a login.
            Err(_) => oauth,
        };
        let ended = store.end_login(account.id, Some(&row.ciphertext), is_login)?;
        let Some(ended) = ended else { continue };
        return match opened {
            Err(e) if !is_login => Err(CustodyError::Crypto(format!(
                "could not tell whether what is stored for '{}' is a login, so it was kept; the route's leases and sessions were stopped: {e}",
                account.route_key
            ))),
            _ => Ok(ended),
        };
    }
}

/// Names the client and provider; never prints a token or the client secret.
impl fmt::Debug for OAuthTokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenSet")
            .field("client_id", &self.client_id)
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Cycle-free UI/CLI prompt boundary for interactive OAuth authorization.
pub trait AuthPrompt: Send + Sync {
    fn present_auth_url(&self, route_key: &str, url: &str) -> Result<(), CustodyError>;

    /// Asks for the client secret of a static client whose config says it has one, when none
    /// was entered or stored.
    fn client_secret(&self, route_key: &str) -> Result<Zeroizing<String>, CustodyError> {
        Err(CustodyError::OAuth(format!(
            "'{route_key}' needs its client secret; repeat the login with --client-secret-stdin"
        )))
    }

    /// Says where a secret just entered will be sent, and may refuse. The MCP server's metadata
    /// chose it, and a browser can come back at once without the person approving anything.
    fn confirm_secret_destination(
        &self,
        _route_key: &str,
        _origin: &str,
    ) -> Result<(), CustodyError> {
        Ok(())
    }
}

/// Fail-closed prompt used by non-interactive CLI commands (`latch mcp list`, `latch mcp call`).
/// Never opens a browser headlessly.
#[derive(Debug, Default)]
pub struct NonInteractivePrompt;

impl AuthPrompt for NonInteractivePrompt {
    fn present_auth_url(&self, route_key: &str, _url: &str) -> Result<(), CustodyError> {
        Err(CustodyError::AuthRequired {
            route_key: route_key.to_owned(),
            why: None,
        })
    }
}

pub(crate) fn is_yes(answer: &str) -> bool {
    let answer = answer.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

/// Interactive browser prompt used exclusively by `latch login <server>`.
#[derive(Debug, Default)]
pub struct InteractiveBrowserPrompt;

impl AuthPrompt for InteractiveBrowserPrompt {
    fn confirm_secret_destination(
        &self,
        route_key: &str,
        origin: &str,
    ) -> Result<(), CustodyError> {
        let mut err = std::io::stderr();
        let _ = writeln!(err, "The client secret for {route_key} goes to {origin}");
        // A piped secret leaves nobody to ask.
        if !std::io::stdin().is_terminal() {
            return Ok(());
        }
        let _ = write!(err, "Continue? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if is_yes(&answer) {
            Ok(())
        } else {
            Err(CustodyError::OAuth(
                "stopped; the client secret was not sent".to_owned(),
            ))
        }
    }

    fn present_auth_url(&self, route_key: &str, url: &str) -> Result<(), CustodyError> {
        let _ = writeln!(std::io::stderr(), "Sign in to {route_key}:\n  {url}");
        #[cfg(target_os = "macos")]
        {
            if let Ok(mut cmd) = scrubbed_command("/usr/bin/open", Vec::<(&str, &str)>::new()) {
                let _ = cmd.arg(url).spawn();
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(mut cmd) = scrubbed_command("xdg-open", Vec::<(&str, &str)>::new()) {
                let _ = cmd.arg(url).spawn();
            }
        }
        Ok(())
    }

    fn client_secret(&self, route_key: &str) -> Result<Zeroizing<String>, CustodyError> {
        if !std::io::stdin().is_terminal() {
            return NonInteractivePrompt.client_secret(route_key);
        }
        let raw = crate::add::read_hidden_tty(&format!("Client secret for {route_key}"))?;
        let secret = Zeroizing::new(raw.trim().to_owned());
        if secret.is_empty() {
            return Err(CustodyError::OAuth("empty client secret".to_owned()));
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::is_yes;

    #[test]
    fn only_a_clear_yes_sends_the_secret() {
        assert!(["y\n", "Y\r\n", "yes\n", "Yes"].into_iter().all(is_yes));
        assert!(!["", "\n", "n\n", "no", "yn", "ok"].into_iter().any(is_yes));
    }
}

#[cfg(test)]
#[path = "revoke_tests.rs"]
mod revoke_tests;
