use http::{HeaderMap, Method};
use serde::{Deserialize, Serialize};

use super::HubH2Client;

/// Health & capability payload returned by `GET /v1/health`.
/// All new fields default cleanly so older `v0.1.0` Hubs still deserialize without error.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HubHealthInfo {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub protocol: Option<u16>,
    #[serde(default)]
    pub min_protocol: Option<u16>,
    #[serde(default)]
    pub max_protocol: Option<u16>,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub hub_pk_b64: String,
    #[serde(default)]
    pub kx: String,
    #[serde(default)]
    pub routes: Vec<String>,
}

/// Probes a paired Hub's `GET /v1/health` endpoint for `latch doctor --hubs`.
pub async fn probe_hub_health(
    endpoint: &str,
    ca_cert_pem: Option<&[u8]>,
) -> Result<HubHealthInfo, String> {
    let mut client = HubH2Client::connect(endpoint, ca_cert_pem)
        .await
        .map_err(|e| e.to_string())?;
    let (status, body) = client
        .send_json(Method::GET, "/v1/health", None, HeaderMap::new())
        .await
        .map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!(
            "HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body)
        ));
    }
    serde_json::from_slice(&body).map_err(|e| format!("invalid /v1/health JSON: {e}"))
}
