//! Encrypted Hub disaster-recovery backup & restore (`latch hub backup` / `latch hub restore`).
//!
//! Packages an online SQLite WAL snapshot + Hub master wrapping key + Hub Ed25519
//! identity key into a single ChaCha20-Poly1305 AEAD archive encrypted with a
//! PBKDF2-HMAC-SHA256 key derived from an operator passphrase.
//!
//! The archive also carries the Hub's OIDC issuer state (`oidc/issuer.json`):
//! its keys and every grant name it has used or retired, so a restored Hub
//! never signs for a retired name again. Old archives without it still
//! restore. A Secure Enclave issuer key cannot leave the Mac that made it: on
//! any other machine it refuses to sign until `oidc rotate` replaces it.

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
use crate::oidc::{Issuer, IssuerKey, KeyBackend, KeyState};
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
    #[error("OIDC issuer state: {0}")]
    Oidc(#[from] crate::oidc::OidcError),
    #[error("{0} already holds a different OIDC issuer; restore into an empty state directory")]
    IssuerConflict(String),
}

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    version: u8,
    master_key_bytes: Vec<u8>,
    hub_identity_seed: Vec<u8>,
    sqlite_db_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment: Option<crate::presence::Enrollment>,
    /// Added after v1 shipped; absent in older archives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oidc_issuer: Option<Issuer>,
}

/// Summary returned after creating or restoring a DR backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    pub archive_bytes: usize,
    pub sqlite_bytes: usize,
    pub hub_public_key_hex: String,
    /// Whether the archive carries an OIDC issuer.
    pub oidc_issuer: bool,
    /// Issuer keys that sign or will sign and live in a Secure Enclave: they
    /// work only on the Mac that created them.
    pub enclave_keys: Vec<String>,
    /// Grant names the restored issuer still signs for. One retired after
    /// the backup was taken is among them and must be retired again.
    pub live_grants: Vec<String>,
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
    let oidc_issuer = Issuer::load(state_dir)?;
    let payload = BackupPayload {
        // An archive with an issuer is version 2, so a binary that predates
        // the issuer refuses it rather than restoring without it.
        version: if oidc_issuer.is_some() { 2 } else { 1 },
        master_key_bytes: master_key.as_bytes().to_vec(),
        hub_identity_seed: seed.to_vec(),
        sqlite_db_bytes: sqlite_db_bytes.clone(),
        enrollment: crate::presence::load(&db_path)?,
        oidc_issuer,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| BackupError::Crypto(e.to_string()))?,
    );

    let archive = seal_archive(&plaintext, passphrase)?;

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
        oidc_issuer: payload.oidc_issuer.is_some(),
        enclave_keys: enclave_keys(payload.oidc_issuer.as_ref()),
        live_grants: live_grants(payload.oidc_issuer.as_ref()),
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
    match (payload.version, payload.oidc_issuer.is_some()) {
        (1, false) | (2, true) => {}
        _ => return Err(BackupError::InvalidArchive),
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

    // Refuse before writing anything if the target already has another
    // issuer (or the archive has none): replacing the master key would
    // leave it unable to sign, and replacing it could drop retired names.
    // The issuer goes in first, so a restore that fails later still leaves
    // its tombstones in place and `oidc init` refused.
    let issuer_lock = Issuer::lock(target_state_dir)?;
    // Every check that can refuse runs before the first write, so a refused
    // restore leaves the target as it was.
    let db_path = target_state_dir.join("state.db");
    let enroll = match payload.enrollment {
        None => None,
        Some(e) if !matches!(e, crate::presence::Enrollment::Hub { .. }) => {
            return Err(BackupError::InvalidArchive);
        }
        Some(e) => match crate::presence::load(&db_path)? {
            None => Some(e),
            Some(key) if serde_json::to_vec(&key).ok() == serde_json::to_vec(&e).ok() => None,
            Some(_) => return Err(BackupError::InvalidArchive),
        },
    };
    match (issuer_lock.load()?, &payload.oidc_issuer) {
        (Some(existing), Some(issuer)) if same_issuer(&existing, issuer) => {}
        (Some(_), _) => {
            return Err(BackupError::IssuerConflict(
                target_state_dir.display().to_string(),
            ));
        }
        (None, Some(issuer)) => issuer_lock.save(issuer)?,
        (None, None) => {}
    }

    // Install the pin before replacing the database. Never import live assertions.
    if let Some(enrollment) = enroll {
        crate::presence::enroll(&db_path, &enrollment)?;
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

    drop(issuer_lock);

    // Verify restored SQLite DB opens cleanly.
    let _verified_store = Store::open(&db_path)?;

    Ok(BackupReport {
        archive_bytes: raw.len(),
        sqlite_bytes: payload.sqlite_db_bytes.len(),
        hub_public_key_hex: hex_encode(&hub_identity.verifying_key().to_bytes()),
        oidc_issuer: payload.oidc_issuer.is_some(),
        enclave_keys: enclave_keys(payload.oidc_issuer.as_ref()),
        live_grants: live_grants(payload.oidc_issuer.as_ref()),
    })
}

/// The same issuer with the same keys, key material included, and grant
/// history; publication times may differ.
fn same_issuer(a: &Issuer, b: &Issuer) -> bool {
    let keys = |i: &Issuer| -> Vec<(IssuerKey, KeyState)> {
        i.keys().map(|(k, s)| (k.clone(), s)).collect()
    };
    a.issuer() == b.issuer()
        && a.instance() == b.instance()
        && keys(a) == keys(b)
        && a.grants().eq(b.grants())
}

/// What `hub restore` tells the operator after restoring into `dir`.
#[must_use]
pub fn restore_notes(rep: &BackupReport, dir: &Path) -> Vec<String> {
    let app = latch_kernel::brand::APP_NAME;
    let q = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "'\\''"));
    let (dir_q, key_q) = (q(dir), q(&dir.join("master.key")));
    let mut notes = Vec::new();
    if cfg!(target_os = "macos") {
        notes.push(format!(
            "the restored master key is {key_q}; this Mac uses its Keychain key unless told \
             otherwise, so pass --master-key-file {key_q} to hub serve and oidc commands"
        ));
    }
    if rep.oidc_issuer {
        let live = if rep.live_grants.is_empty() {
            "none".to_owned()
        } else {
            rep.live_grants.join(", ")
        };
        notes.push(format!(
            "restored the OIDC issuer with the grant names retired as of this backup. Before \
             serving, retire again every grant retired since, listed here or not: {app} oidc \
             retire-grant --hub --state-dir {dir_q} --grant <name>. Grants this backup still \
             signs for: {live}"
        ));
    } else {
        notes.push(
            "this archive has no OIDC issuer; if the Hub had one, its retired grant names are \
             not restored, so do not reuse them"
                .to_owned(),
        );
    }
    let key_flag = if cfg!(target_os = "macos") {
        format!(" --master-key-file {key_q}")
    } else {
        String::new()
    };
    for kid in &rep.enclave_keys {
        notes.push(format!(
            "issuer key {kid} lives in the Secure Enclave of the Mac that made this backup and \
             signs nowhere else. On any other machine run `{app} oidc rotate --prepare --hub \
             --state-dir {dir_q}{key_flag}` (it replaces a pending Enclave key), `{app} oidc \
             publish --hub --state-dir {dir_q}{key_flag} --out <dir>`, upload the files, then `{app} oidc rotate --activate --hub --state-dir \
             {dir_q}{key_flag}`"
        ));
    }
    notes
}

/// Grant names the issuer can still sign for.
fn live_grants(issuer: Option<&Issuer>) -> Vec<String> {
    issuer
        .into_iter()
        .flat_map(Issuer::grants)
        .filter(|(_, r)| r.retired.is_none())
        .map(|(n, _)| n.to_owned())
        .collect()
}

/// The kids of active or next issuer keys held by a Secure Enclave.
fn enclave_keys(issuer: Option<&Issuer>) -> Vec<String> {
    issuer
        .into_iter()
        .flat_map(Issuer::keys)
        .filter(|(key, state)| {
            key.backend() == KeyBackend::Enclave && !matches!(state, KeyState::Retired { .. })
        })
        .map(|(key, _)| key.kid().to_owned())
        .collect()
}

/// Encrypts a serialized payload into a `LATCH-HUB-DR-V1` archive.
fn seal_archive(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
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
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| BackupError::Crypto("backup encryption failed".to_owned()))?;

    let mut archive = Vec::with_capacity(DR_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    archive.extend_from_slice(DR_MAGIC);
    archive.extend_from_slice(&salt);
    archive.extend_from_slice(&nonce_bytes);
    archive.extend_from_slice(&ciphertext);
    Ok(archive)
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

    /// A Hub with a database and an issuer whose `ci` grant is retired.
    fn hub_with_retired_grant(dir: &Path) -> MasterKey {
        let mk = MasterKey::generate().unwrap();
        Store::open(&dir.join("state.db"))
            .unwrap()
            .ensure_local_owner(1_000)
            .unwrap();
        let key = crate::oidc::IssuerKey::create(KeyBackend::Software, &mk).unwrap();
        let mut issuer = Issuer::new("https://issuer.example.com/latch", "hub-1", key, 1).unwrap();
        issuer
            .bind_grant("ci", "aws:arn:aws:iam::123456789012:role/ci", 2)
            .unwrap();
        issuer.retire_grant("ci", 3).unwrap();
        Issuer::lock(dir).unwrap().save(&issuer).unwrap();
        mk
    }

    #[test]
    fn restore_keeps_retired_grant_names() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        let mk = hub_with_retired_grant(&src);

        let rep = create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
        assert!(rep.oidc_issuer);
        assert!(rep.enclave_keys.is_empty());
        let restored = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
        assert!(restored.oidc_issuer);
        assert!(restored.live_grants.is_empty());

        let issuer = Issuer::load(&dst).unwrap().unwrap();
        assert_eq!(issuer.instance(), "hub-1");
        let (_, record) = issuer.grants().find(|(n, _)| *n == "ci").unwrap();
        assert_eq!(record.retired, Some(3));
        let err = issuer.check_grant("ci", "aws:arn:aws:iam::123456789012:role/ci");
        assert!(err.unwrap_err().to_string().contains("retired"));
        // The software key still unseals under the restored master key.
        let restored_mk =
            MasterKey::parse_hex(&std::fs::read_to_string(dst.join("master.key")).unwrap())
                .unwrap();
        let (key, _) = issuer.keys().next().unwrap();
        key.sign(&restored_mk, b"probe").unwrap();
        // `oidc init` refuses an issuer that already exists, so the retired
        // name cannot come back under a fresh issuer with the same id.
        assert!(Issuer::lock(&dst).unwrap().load().unwrap().is_some());

        // Restoring the same archive again is a no-op for the issuer, even
        // after the issuer was republished since.
        let lock = Issuer::lock(&dst).unwrap();
        let mut republished = lock.load().unwrap().unwrap();
        republished.publish(&base.path().join("site"), 99).unwrap();
        lock.save(&republished).unwrap();
        drop(lock);
        restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
    }

    #[test]
    fn an_archive_without_an_issuer_never_replaces_one() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst, old) = (
            base.path().join("src"),
            base.path().join("dst"),
            base.path().join("old"),
        );
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&old).unwrap();
        let mk = MasterKey::generate().unwrap();
        Store::open(&old.join("state.db")).unwrap();
        create_hub_backup(&old, &mk, "correct-horse-battery-staple", &archive).unwrap();
        hub_with_retired_grant(&dst);

        let err = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap_err();
        assert!(matches!(err, BackupError::IssuerConflict(_)), "{err}");
        assert!(!dst.join("master.key").exists());
        // Into an empty directory it still restores, and says it has no issuer.
        let rep = restore_hub_backup(&archive, "correct-horse-battery-staple", &src).unwrap();
        assert!(!rep.oidc_issuer);
    }

    #[test]
    fn the_issuer_is_restored_before_anything_else() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        let mk = hub_with_retired_grant(&src);
        create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
        // The issuer cannot be written: its directory is read-only.
        let oidc = dst.join("oidc");
        drop(Issuer::lock(&dst).unwrap());
        std::fs::set_permissions(&oidc, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(oidc.join("probe"), b"").is_ok() {
            return; // running as root: permissions cannot fail the write
        }
        assert!(restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).is_err());
        std::fs::set_permissions(&oidc, std::fs::Permissions::from_mode(0o700)).unwrap();
        for file in ["state.db", "master.key", "hub-identity.sealed"] {
            assert!(!dst.join(file).exists(), "{file} was written");
        }
    }

    const PASS: &str = "correct-horse-battery-staple";

    fn write_archive(path: &Path, payload: &BackupPayload) {
        let plain = serde_json::to_vec(payload).unwrap();
        std::fs::write(path, seal_archive(&plain, PASS).unwrap()).unwrap();
    }

    fn payload(mk: &MasterKey, version: u8, issuer: Option<Issuer>) -> BackupPayload {
        BackupPayload {
            version,
            master_key_bytes: mk.as_bytes().to_vec(),
            hub_identity_seed: vec![0x11; 32],
            sqlite_db_bytes: Vec::new(),
            enrollment: None,
            oidc_issuer: issuer,
        }
    }

    #[test]
    fn a_refused_restore_leaves_the_target_unchanged() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        let mk = hub_with_retired_grant(&src);
        let issuer = Issuer::load(&src).unwrap().unwrap();
        // The issuer checks pass; the enrollment is refused after them.
        let mut bad_pin = payload(&mk, 2, Some(issuer.clone()));
        bad_pin.enrollment = Some(crate::presence::Enrollment::Mac {
            public: vec![1],
            wrapped: vec![2],
        });
        // The version says whether an issuer is present, so a binary that
        // predates it refuses an archive with one instead of dropping it.
        let refused = [
            bad_pin,
            payload(&mk, 1, Some(issuer.clone())),
            payload(&mk, 2, None),
            payload(&mk, 3, Some(issuer)),
        ];
        for (i, p) in refused.iter().enumerate() {
            write_archive(&archive, p);
            let err = restore_hub_backup(&archive, PASS, &dst).unwrap_err();
            assert!(
                matches!(err, BackupError::InvalidArchive),
                "case {i}: {err}"
            );
            assert!(Issuer::load(&dst).unwrap().is_none(), "case {i}");
            for file in ["state.db", "master.key", "hub-identity.sealed"] {
                assert!(!dst.join(file).exists(), "case {i}: {file} was written");
            }
        }
        create_hub_backup(&src, &mk, PASS, &archive).unwrap();
        restore_hub_backup(&archive, PASS, &dst).unwrap();
        assert!(Issuer::load(&dst).unwrap().is_some());
    }

    #[test]
    fn restore_refuses_the_same_key_id_with_other_material() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        let mk = hub_with_retired_grant(&src);
        create_hub_backup(&src, &mk, PASS, &archive).unwrap();
        let mut state = serde_json::to_value(Issuer::load(&src).unwrap().unwrap()).unwrap();
        state["keys"][0]["key"]["material"] = "ZGFtYWdlZA==".into();
        let damaged: Issuer = serde_json::from_value(state).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        Issuer::lock(&dst).unwrap().save(&damaged).unwrap();
        let err = restore_hub_backup(&archive, PASS, &dst).unwrap_err();
        assert!(matches!(err, BackupError::IssuerConflict(_)), "{err}");
        assert!(!dst.join("master.key").exists());
    }

    #[test]
    fn restore_notes_always_ask_for_later_retirements_and_quote_paths() {
        let rep = BackupReport {
            archive_bytes: 0,
            sqlite_bytes: 0,
            hub_public_key_hex: String::new(),
            oidc_issuer: true,
            enclave_keys: vec!["k1".to_owned()],
            live_grants: Vec::new(),
        };
        let notes = restore_notes(&rep, Path::new("/srv/hub's state")).join("\n");
        assert!(
            notes.contains("retire again every grant retired since"),
            "{notes}"
        );
        assert!(notes.contains("still signs for: none"), "{notes}");
        assert!(
            notes.contains("--state-dir '/srv/hub'\\''s state'"),
            "{notes}"
        );
        assert!(notes.contains("rotate --prepare"), "{notes}");
    }

    #[test]
    fn restore_refuses_to_replace_a_different_issuer() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        let mk = hub_with_retired_grant(&src);
        create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();

        let other = MasterKey::generate().unwrap();
        let key = crate::oidc::IssuerKey::create(KeyBackend::Software, &other).unwrap();
        let theirs = Issuer::new("https://issuer.example.com/latch", "hub-1", key, 9).unwrap();
        Issuer::lock(&dst).unwrap().save(&theirs).unwrap();

        let err = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap_err();
        assert!(matches!(err, BackupError::IssuerConflict(_)), "{err}");
        assert!(!dst.join("state.db").exists());
        assert!(!dst.join("master.key").exists());
        let kept = Issuer::load(&dst).unwrap().unwrap();
        assert_eq!(kept.grants().count(), 0);
    }

    #[test]
    fn enclave_issuer_keys_are_reported_and_never_sign_elsewhere() {
        let base = tempfile::tempdir().unwrap();
        let (src, dst) = (base.path().join("src"), base.path().join("dst"));
        let archive = base.path().join("hub.dr");
        std::fs::create_dir_all(&src).unwrap();
        let mk = hub_with_retired_grant(&src);
        // Mark the key as Enclave-held, the way a Mac Hub writes it. Its
        // material is then a wrapped blob only that Enclave can open.
        let path = src.join("oidc").join("issuer.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        state["keys"][0]["key"]["backend"] = "enclave".into();
        state["keys"][0]["key"]["material"] = "bm90LWEtd3JhcHBlZC1rZXk=".into();
        state["keys"][0]["state"] = "active".into();
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();

        let rep = create_hub_backup(&src, &mk, "correct-horse-battery-staple", &archive).unwrap();
        assert_eq!(rep.enclave_keys.len(), 1);
        let restored = restore_hub_backup(&archive, "correct-horse-battery-staple", &dst).unwrap();
        assert_eq!(restored.enclave_keys, rep.enclave_keys);
        let issuer = Issuer::load(&dst).unwrap().unwrap();
        assert!(
            issuer
                .grants()
                .any(|(n, r)| n == "ci" && r.retired.is_some())
        );
        #[cfg(not(target_os = "macos"))]
        {
            let (key, _) = issuer.keys().next().unwrap();
            let err = key.sign(&mk, b"probe").unwrap_err().to_string();
            assert!(err.contains("rotate the issuer key"), "{err}");
        }
    }
}
