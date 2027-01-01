use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::TunnelError;
use crate::crypto::MasterKey;

/// Sealed client credentials stored locally after pairing with a Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedHubSession {
    pub alias: String,
    pub endpoint: String,
    pub hub_pk_b64: String,
    pub subject: String,
    pub role: String,
    pub root_lease_id: String,
    pub lease_chain_b64: String,
    pub device_seed_b64: String,
    pub expires_at_ms: i64,
    pub routes: Vec<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

/// Saves a paired Hub session sealed with the local master wrapping key (`0600`).
pub fn save_sealed_hub_session(
    state_root: &Path,
    master_key: &MasterKey,
    session: &PairedHubSession,
) -> Result<(), TunnelError> {
    let hubs_dir = state_root.join("hubs");
    std::fs::create_dir_all(&hubs_dir).map_err(|e| TunnelError::Storage(e.to_string()))?;
    let raw = Zeroizing::new(
        serde_json::to_vec(session).map_err(|e| TunnelError::Storage(e.to_string()))?,
    );
    let aad = format!("paired-hub-session:{}", session.alias);
    let sealed = master_key
        .seal(aad.as_bytes(), &raw)
        .map_err(|e| TunnelError::Storage(e.to_string()))?;
    let path = hubs_dir.join(format!("{}.sealed", session.alias));
    std::fs::write(&path, sealed).map_err(|e| TunnelError::Storage(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Loads a paired Hub session sealed inside `~/.latch/hubs/<alias>.sealed`.
pub fn load_sealed_hub_session(
    state_root: &Path,
    master_key: &MasterKey,
    alias: &str,
) -> Result<Option<PairedHubSession>, TunnelError> {
    let path = state_root.join("hubs").join(format!("{alias}.sealed"));
    if !path.is_file() {
        return Ok(None);
    }
    let sealed = std::fs::read(&path).map_err(|e| TunnelError::Storage(e.to_string()))?;
    let aad = format!("paired-hub-session:{alias}");
    let raw = master_key
        .unseal(aad.as_bytes(), &sealed)
        .map_err(|e| TunnelError::Storage(e.to_string()))?;
    let sess =
        serde_json::from_slice(raw.as_slice()).map_err(|e| TunnelError::Storage(e.to_string()))?;
    Ok(Some(sess))
}
