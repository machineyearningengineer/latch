//! Portable offline-attenuated grant bundles for ephemeral & cloned VMs (`latch grant`,
//! `latch up --grant-stdin | --grant-file`, and stateless `latch run --grant-file`).
//!
//! Security rules:
//! - Grants are NEVER accepted via environment variables or CLI positional argv.
//! - Grant files and `--holder-key-file` files MUST be owner-only (`mode & 0o077 == 0`) on Unix.
//! - When `--holder-pk` is used, `holder_seed_b64` is omitted so no private key crosses the wire.

use std::io::{Read, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::custody::crypto::MasterKey;
use crate::pipe::tunnel::{PairedHubSession, TunnelError};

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

/// Current portable grant JSON schema version.
pub const PORTABLE_GRANT_VERSION: u8 = 1;

/// Self-contained JSON grant emitted by `latch grant` and consumed via `stdin` or `0600` tmpfs file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableGrant {
    #[serde(default = "default_grant_version")]
    pub version: u8,
    pub jti: String,
    pub root_lease_id: String,
    pub endpoint: String,
    pub hub_pk_b64: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default = "default_member_role")]
    pub role: String,
    pub lease_chain_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_seed_b64: Option<String>,
    pub expires_at_ms: i64,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
}

fn default_grant_version() -> u8 {
    PORTABLE_GRANT_VERSION
}

fn default_member_role() -> String {
    "member".to_owned()
}

/// Fails closed on Unix if `path` is group- or world-readable/writable/executable (`mode & 0o077 != 0`).
pub fn ensure_private_file_mode(path: &Path, label: &str) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{label} '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{label} '{}' has unsafe permissions {mode:04o} (must be 0600 or 0400; run `chmod 600 {}`)",
                path.display(),
                path.display()
            ));
        }
    }
    Ok(())
}

/// Overwrites `path` with zeros and unlinks it (best-effort ephemeral secret cleanup).
pub fn shred_file(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = usize::try_from(meta.len().min(1024 * 1024)).unwrap_or(0);
        if len > 0
            && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
}

/// Loads a [`PortableGrant`] from a `0600`/`0400` file, optionally shredding the file after read.
pub fn load_grant_from_file(path: &Path, shred: bool) -> Result<PortableGrant, String> {
    ensure_private_file_mode(path, "grant file")?;
    let raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| format!("failed reading grant file '{}': {e}", path.display()))?,
    );
    let parsed = parse_grant_bytes(&raw);
    if shred {
        shred_file(path);
    }
    parsed
}

/// Loads a [`PortableGrant`] from standard input (`latch up --grant-stdin`).
pub fn load_grant_from_stdin() -> Result<PortableGrant, String> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(256 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed reading grant from stdin: {e}"))?;
    parse_grant_bytes(&raw)
}

fn parse_grant_bytes(raw: &[u8]) -> Result<PortableGrant, String> {
    let grant: PortableGrant =
        serde_json::from_slice(raw).map_err(|e| format!("invalid grant JSON: {e}"))?;
    if grant.version != PORTABLE_GRANT_VERSION {
        return Err(format!(
            "unsupported grant version {} (expected {PORTABLE_GRANT_VERSION})",
            grant.version
        ));
    }
    if grant.endpoint.trim().is_empty() || grant.lease_chain_b64.trim().is_empty() {
        return Err("grant JSON missing required endpoint or lease_chain_b64".to_owned());
    }
    Ok(grant)
}

/// Decodes a 32-byte Ed25519 key from base64url (padded or unpadded), standard base64, or 64-char hex.
pub fn decode_ed25519_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let s = raw.trim();
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(s)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return Ok(arr);
    }
    if let Ok(bytes) = URL_SAFE.decode(s)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return Ok(arr);
    }
    if let Ok(bytes) = STANDARD.decode(s)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return Ok(arr);
    }
    if s.len() == 64 {
        let mut out = [0u8; 32];
        let b = s.as_bytes();
        for i in 0..32 {
            let hi = (b[i * 2] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex in {label}"))?;
            let lo = (b[i * 2 + 1] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex in {label}"))?;
            out[i] = u8::try_from((hi << 4) | lo).map_err(|_| format!("invalid hex in {label}"))?;
        }
        return Ok(out);
    }
    Err(format!(
        "invalid {label}: expected 32-byte base64url/base64/hex Ed25519 key"
    ))
}

/// Loads a 32-byte Ed25519 holder seed from a `0600`/`0400` file and returns it as base64url.
pub fn load_holder_seed_file(path: &Path) -> Result<Zeroizing<String>, String> {
    ensure_private_file_mode(path, "holder key file")?;
    let raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| format!("failed reading holder key file '{}': {e}", path.display()))?,
    );
    let seed = if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Zeroizing::new(arr)
    } else {
        let text = Zeroizing::new(
            std::str::from_utf8(&raw)
                .map_err(|_| "holder key file must be 32 raw bytes or UTF-8 base64/hex".to_owned())?
                .to_owned(),
        );
        Zeroizing::new(decode_ed25519_32(&text, "holder key file")?)
    };
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(*seed)))
}

impl PortableGrant {
    /// Converts this grant into a [`PairedHubSession`], reading the holder private key from
    /// `holder_key_file` when `--holder-pk` was used (zero private key in transit).
    pub fn into_paired_session(
        &self,
        alias: String,
        holder_key_file: Option<&Path>,
    ) -> Result<PairedHubSession, String> {
        let seed_b64 = if let Some(key_path) = holder_key_file {
            load_holder_seed_file(key_path)?
        } else if let Some(inline) = self.holder_seed_b64.as_deref()
            && !inline.trim().is_empty()
        {
            let arr = Zeroizing::new(decode_ed25519_32(inline, "holder_seed_b64")?);
            Zeroizing::new(URL_SAFE_NO_PAD.encode(*arr))
        } else {
            return Err(
                "grant omits holder_seed_b64 (bound to --holder-pk); pass --holder-key-file <0600-path>"
                    .to_owned(),
            );
        };

        Ok(PairedHubSession {
            alias,
            endpoint: self.endpoint.clone(),
            hub_pk_b64: self.hub_pk_b64.clone(),
            subject: if self.subject.is_empty() {
                format!("grant:{}", self.jti)
            } else {
                self.subject.clone()
            },
            role: self.role.clone(),
            root_lease_id: self.root_lease_id.clone(),
            lease_chain_b64: self.lease_chain_b64.clone(),
            device_seed_b64: seed_b64.as_str().to_owned(),
            expires_at_ms: self.expires_at_ms,
            routes: self.routes.clone(),
            ca_cert_pem: self.ca_cert_pem.clone(),
        })
    }
}
