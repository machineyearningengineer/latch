//! Encrypted Hub disaster-recovery backup & restore (`latch hub backup` / `latch hub restore`).
//!
//! Packages an online SQLite WAL snapshot + Hub master wrapping key + Hub Ed25519
//! identity key into a single ChaCha20-Poly1305 AEAD archive encrypted with a
//! PBKDF2-HMAC-SHA256 key derived from an operator passphrase.

use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::pbkdf2;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::custody::crypto::MasterKey;
use crate::store::Store;

const DR_MAGIC: &[u8; 16] = b"LATCH-HUB-DR-V1\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const PBKDF2_ITERS: u32 = 210_000;

/// Errors returned by Hub backup and restore operations.
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] crate::store::StoreError),
    #[error("passphrase must be at least 12 characters")]
    WeakPassphrase,
    #[error("invalid or corrupted DR backup archive")]
    InvalidArchive,
    #[error("backup authentication failed (wrong passphrase or tampered archive)")]
    AuthFailed,
    #[error("crypto error: {0}")]
    Crypto(String),
}

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    version: u8,
    master_key_bytes: Vec<u8>,
    hub_identity_seed: Vec<u8>,
    sqlite_db_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment: Option<crate::presence::Enrollment>,
}

/// Summary returned after creating or restoring a DR backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    pub archive_bytes: usize,
    pub sqlite_bytes: usize,
    pub hub_public_key_hex: String,
}

/// Loads or creates the Hub's persistent 32-byte Ed25519 identity signing key inside `state_dir`.
pub fn load_or_create_hub_identity(
    state_dir: &Path,
    master_key: &MasterKey,
) -> Result<SigningKey, BackupError> {
    let key_path = state_dir.join("hub-identity.sealed");
    if key_path.is_file() {
        let sealed = std::fs::read(&key_path)?;
        let raw = master_key
            .unseal(b"hub-identity-ed25519-v1", &sealed)
            .map_err(|e| BackupError::Crypto(e.to_string()))?;
        let seed: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| BackupError::Crypto("invalid hub identity seed length".to_owned()))?;
        return Ok(SigningKey::from_bytes(&seed));
    }

    std::fs::create_dir_all(state_dir)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| BackupError::Crypto(format!("rng failed: {e}")))?;
    let sealed = master_key
        .seal(b"hub-identity-ed25519-v1", &*seed)
        .map_err(|e| BackupError::Crypto(e.to_string()))?;
    std::fs::write(&key_path, &sealed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(SigningKey::from_bytes(&seed))
}

/// Creates an encrypted DR archive containing an online SQLite backup, the master key,
/// and the Hub Ed25519 identity key.
pub fn create_hub_backup(
    state_dir: &Path,
    master_key: &MasterKey,
    passphrase: &str,
    out_file: &Path,
) -> Result<BackupReport, BackupError> {
    if passphrase.len() < 12 {
        return Err(BackupError::WeakPassphrase);
    }

    let db_path = state_dir.join("state.db");
    if !db_path.is_file() {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no Hub database found at {}", db_path.display()),
        )));
    }
    let store = Store::open(&db_path)?;
    let hub_identity = load_or_create_hub_identity(state_dir, master_key)?;

    // Online SQLite backup into a temp snapshot file.
    let tmp_snap = state_dir.join(format!("dr-snap-{}.db", uuid::Uuid::now_v7()));
    store.backup_to_file(&tmp_snap)?;
    let sqlite_db_bytes = std::fs::read(&tmp_snap)?;
    let _ = std::fs::remove_file(&tmp_snap);

    let seed = Zeroizing::new(hub_identity.to_bytes());
    let payload = BackupPayload {
        version: 1,
        master_key_bytes: master_key.as_bytes().to_vec(),
        hub_identity_seed: seed.to_vec(),
        sqlite_db_bytes: sqlite_db_bytes.clone(),
        enrollment: crate::presence::load(&db_path)?,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| BackupError::Crypto(e.to_string()))?,
    );

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| BackupError::Crypto(format!("salt rng failed: {e}")))?;
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| BackupError::Crypto(format!("nonce rng failed: {e}")))?;

    let derived = derive_passphrase_key(passphrase.as_bytes(), &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*derived)
        .map_err(|_| BackupError::Crypto("invalid derived key".to_owned()))?;
    let mut aad = Vec::with_capacity(DR_MAGIC.len() + SALT_LEN);
    aad.extend_from_slice(DR_MAGIC);
    aad.extend_from_slice(&salt);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| BackupError::Crypto("backup encryption failed".to_owned()))?;

    let mut archive = Vec::with_capacity(DR_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    archive.extend_from_slice(DR_MAGIC);
    archive.extend_from_slice(&salt);
    archive.extend_from_slice(&nonce_bytes);
    archive.extend_from_slice(&ciphertext);

    if let Some(parent) = out_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out_file, &archive)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out_file, std::fs::Permissions::from_mode(0o600));
    }

    Ok(BackupReport {
        archive_bytes: archive.len(),
        sqlite_bytes: sqlite_db_bytes.len(),
        hub_public_key_hex: hex_encode(&hub_identity.verifying_key().to_bytes()),
    })
}

/// Decrypts and restores a Hub DR archive into `target_state_dir`, verifying DB + key integrity.
pub fn restore_hub_backup(
    archive_file: &Path,
    passphrase: &str,
    target_state_dir: &Path,
) -> Result<BackupReport, BackupError> {
    let raw = std::fs::read(archive_file)?;
    let min_len = DR_MAGIC.len() + SALT_LEN + NONCE_LEN + 16;
    if raw.len() < min_len || &raw[..DR_MAGIC.len()] != DR_MAGIC {
        return Err(BackupError::InvalidArchive);
    }

    let salt = &raw[DR_MAGIC.len()..DR_MAGIC.len() + SALT_LEN];
    let nonce_start = DR_MAGIC.len() + SALT_LEN;
    let nonce_bytes = &raw[nonce_start..nonce_start + NONCE_LEN];
    let ciphertext = &raw[nonce_start + NONCE_LEN..];

    let derived = derive_passphrase_key(passphrase.as_bytes(), salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*derived)
        .map_err(|_| BackupError::Crypto("invalid derived key".to_owned()))?;
    let mut aad = Vec::with_capacity(DR_MAGIC.len() + SALT_LEN);
    aad.extend_from_slice(DR_MAGIC);
    aad.extend_from_slice(salt);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| BackupError::AuthFailed)?,
    );

    let payload: BackupPayload =
        serde_json::from_slice(&plaintext).map_err(|_| BackupError::InvalidArchive)?;
    if payload.version != 1 {
        return Err(BackupError::InvalidArchive);
    }
    let mk_bytes: [u8; 32] = payload
        .master_key_bytes
        .try_into()
        .map_err(|_| BackupError::InvalidArchive)?;
    let id_seed: [u8; 32] = payload
        .hub_identity_seed
        .try_into()
        .map_err(|_| BackupError::InvalidArchive)?;

    let master_key = MasterKey::from_bytes(mk_bytes);
    let hub_identity = SigningKey::from_bytes(&id_seed);

    std::fs::create_dir_all(target_state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target_state_dir, std::fs::Permissions::from_mode(0o700));
    }

    let db_path = target_state_dir.join("state.db");
    // Install the pin before replacing the database. Never import live assertions.
    if let Some(enrollment) = payload.enrollment {
        if !matches!(enrollment, crate::presence::Enrollment::Hub { .. }) {
            return Err(BackupError::InvalidArchive);
        }
        match crate::presence::load(&db_path)? {
            None => crate::presence::enroll(&db_path, &enrollment)?,
            Some(key) if serde_json::to_vec(&key).ok() == serde_json::to_vec(&enrollment).ok() => {}
            Some(_) => return Err(BackupError::InvalidArchive),
        }
    }
    let _ = std::fs::remove_file(target_state_dir.join("state.db-wal"));
    let _ = std::fs::remove_file(target_state_dir.join("state.db-shm"));
    std::fs::write(&db_path, &payload.sqlite_db_bytes)?;

    let mk_path = target_state_dir.join("master.key");
    let mk_hex = master_key.encode_hex();
    std::fs::write(&mk_path, mk_hex.as_bytes())?;

    let sealed_id = master_key
        .seal(b"hub-identity-ed25519-v1", &id_seed)
        .map_err(|e| BackupError::Crypto(e.to_string()))?;
    let id_path = target_state_dir.join("hub-identity.sealed");
    std::fs::write(&id_path, &sealed_id)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&db_path, &mk_path, &id_path] {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
        }
    }

    // Verify restored SQLite DB opens cleanly.
    let _verified_store = Store::open(&db_path)?;

    Ok(BackupReport {
        archive_bytes: raw.len(),
        sqlite_bytes: payload.sqlite_db_bytes.len(),
        hub_public_key_hex: hex_encode(&hub_identity.verifying_key().to_bytes()),
    })
}

fn derive_passphrase_key(
    passphrase: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    let iters = NonZeroU32::new(PBKDF2_ITERS)
        .ok_or_else(|| BackupError::Crypto("zero pbkdf2 iterations".to_owned()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase,
        &mut *out,
    );
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::UpsertAccount;

    #[test]
    fn backup_restore_roundtrip_and_wrong_passphrase_fails() {
        let base = std::env::temp_dir().join(format!("latch-dr-test-{}", uuid::Uuid::now_v7()));
        let src = base.join("src");
        let dst = base.join("dst");
        let archive = base.join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();

        let mk = MasterKey::generate().unwrap();
        let mut store = Store::open(&src.join("state.db")).unwrap();
        let owner = store.ensure_local_owner(1_000).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "openai",
                kind: "api-key",
                destination_origin: "https://api.openai.com",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1_000,
            })
            .unwrap();
        let ct = mk.seal(&acct.id, b"sk-dr-secret-value").unwrap();
        store.put_or_cas_secret(acct.id, None, &ct, 1_001).unwrap();

        let rep = create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
        assert!(rep.archive_bytes > 64);

        // Wrong passphrase must fail authentication.
        assert!(matches!(
            restore_hub_backup(&archive, "wrong-passphrase-1234", &dst),
            Err(BackupError::AuthFailed)
        ));

        // Correct passphrase restores DB, master key, and Hub Ed25519 identity intact.
        let restored = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
        assert_eq!(restored.hub_public_key_hex, rep.hub_public_key_hex);

        let restored_mk =
            MasterKey::parse_hex(&std::fs::read_to_string(dst.join("master.key")).unwrap())
                .unwrap();
        let restored_store = Store::open(&dst.join("state.db")).unwrap();
        let restored_acct = restored_store
            .get_account(owner, "openai")
            .unwrap()
            .unwrap();
        let secret_row = restored_store
            .get_secret(restored_acct.id)
            .unwrap()
            .unwrap();
        let plain = restored_mk
            .unseal(&restored_acct.id, &secret_row.ciphertext)
            .unwrap();
        assert_eq!(plain.as_slice(), b"sk-dr-secret-value");

        let _ = std::fs::remove_dir_all(&base);
    }
}
