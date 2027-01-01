use serde::{Deserialize, Serialize};

/// Optional static OAuth 2.1 client overrides (e.g., `porkbun` static client + redirect URI).
/// It is written to the config, so a client secret never goes here: see `custody::client_auth`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthStaticConfig {
    pub client_id: Option<String>,
    pub redirect_url: Option<String>,
    pub requested_scope: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub cimd_url: Option<String>,
}
