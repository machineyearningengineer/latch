//! Secret custody, AEAD sealing, and single-writer OAuth 2.1 lifecycle.

pub mod crypto;
pub mod http;
pub(crate) mod moving;
pub mod oauth;
pub mod refresh;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod service_key;

use std::io::Write;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process::scrubbed_command;
use crate::store::StoreError;

/// Distinct CLI exit code when a non-interactive call requires `latch login <server>`.
pub const AUTH_REQUIRED_EXIT_CODE: u8 = 10;

/// Custody and OAuth errors.
#[derive(Debug, Error)]
pub enum CustodyError {
    #[error(
        "authentication required for '{route_key}' — run: {} login {route_key}",
        latch_kernel::brand::APP_NAME
    )]
    AuthRequired { route_key: String },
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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthStaticConfig {
    pub client_id: Option<String>,
    pub redirect_url: Option<String>,
    pub requested_scope: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub cimd_url: Option<String>,
}

/// Sealed OAuth 2.1 token payload persisted inside `account_secrets.ciphertext`.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

/// Cycle-free UI/CLI prompt boundary for interactive OAuth authorization.
pub trait AuthPrompt: Send + Sync {
    fn present_auth_url(&self, route_key: &str, url: &str) -> Result<(), CustodyError>;
}

/// Fail-closed prompt used by non-interactive CLI commands (`latch mcp list`, `latch mcp call`).
/// Never opens a browser headlessly.
#[derive(Debug, Default)]
pub struct NonInteractivePrompt;

impl AuthPrompt for NonInteractivePrompt {
    fn present_auth_url(&self, route_key: &str, _url: &str) -> Result<(), CustodyError> {
        Err(CustodyError::AuthRequired {
            route_key: route_key.to_owned(),
        })
    }
}

/// Interactive browser prompt used exclusively by `latch login <server>`.
#[derive(Debug, Default)]
pub struct InteractiveBrowserPrompt;

impl AuthPrompt for InteractiveBrowserPrompt {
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
}
