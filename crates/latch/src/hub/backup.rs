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

use std::io::ErrorKind;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use aws_lc_rs::pbkdf2;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::SigningKey;
use latch_kernel::brand::APP_NAME;
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::custody::CustodyError;
use crate::custody::crypto::{MasterKey, key_before_file};
use crate::oidc::store::write_atomic;
use crate::oidc::{Issuer, IssuerKey, KeyBackend, KeyState, OidcError};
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
    #[error(
        "{} holds another master key, which {APP_NAME} would use instead of the restored one, so nothing was restored. Restore into an empty state directory",
        .0.display()
    )]
    StoredKey(PathBuf),
    #[error(
        "this directory already has a master key, which {APP_NAME} would use instead of the restored one, and it can't be read, so nothing was restored: {0}. Restore into an empty state directory"
    )]
    ClosedKey(CustodyError),
}

#[derive(Serialize, Deserialize)]
struct BackupPayload {
    version: u8,
    master_key_bytes: Vec<u8>,
    hub_identity_seed: Vec<u8>,
    sqlite_db_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment: Option<crate::store::presence::Enrollment>,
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
    /// The issuer's pending (next) key and where it is held, if any.
    pub pending_key: Option<(String, KeyBackend)>,
    /// Software keys that sign or will sign but do not open with the
    /// backup's master key: no restore of this archive can use them.
    pub unusable_keys: Vec<String>,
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
    let snapshot = store
        .backup_to_file(&tmp_snap)
        .map_err(BackupError::from)
        .and_then(|()| Ok(std::fs::read(&tmp_snap)?));
    let _ = std::fs::remove_file(&tmp_snap);
    let sqlite_db_bytes = snapshot?;

    let seed = Zeroizing::new(hub_identity.to_bytes());
    let oidc_issuer = Issuer::load(state_dir)?;
    let payload = BackupPayload {
        // An archive with an issuer is version 2, so a binary that predates
        // the issuer refuses it rather than restoring without it.
        version: if oidc_issuer.is_some() { 2 } else { 1 },
        master_key_bytes: master_key.as_bytes().to_vec(),
        hub_identity_seed: seed.to_vec(),
        sqlite_db_bytes: sqlite_db_bytes.clone(),
        enrollment: crate::store::presence::load(&db_path)?,
        oidc_issuer,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|e| BackupError::Crypto(e.to_string()))?,
    );

    let archive = seal_archive(&plaintext, passphrase)?;

    if let Some(parent) = out_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_archive(out_file, &archive)?;

    Ok(BackupReport {
        archive_bytes: archive.len(),
        sqlite_bytes: sqlite_db_bytes.len(),
        hub_public_key_hex: hex_encode(&hub_identity.verifying_key().to_bytes()),
        oidc_issuer: payload.oidc_issuer.is_some(),
        enclave_keys: enclave_keys(payload.oidc_issuer.as_ref()),
        live_grants: live_grants(payload.oidc_issuer.as_ref()),
        pending_key: pending_key(payload.oidc_issuer.as_ref()),
        unusable_keys: unusable_keys(payload.oidc_issuer.as_ref(), master_key),
    })
}

/// Puts the finished archive in place of the last one, which a failed write leaves as it was.
fn write_archive(out_file: &Path, archive: &[u8]) -> Result<(), BackupError> {
    // A link stays; the file it names is replaced.
    let target = std::fs::canonicalize(out_file).or_else(|_| std::path::absolute(out_file))?;
    if std::fs::symlink_metadata(&target).map_or(true, |m| m.is_file()) {
        match write_atomic(&target, archive, 0o600) {
            Err(OidcError::Io(e)) if must_write_in_place(&e) => {}
            Err(OidcError::Io(e)) => return Err(e.into()),
            done => return Ok(done?),
        }
    }
    std::fs::write(&target, archive)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// True for a file mounted on its own, a directory closed to us, or a share that cannot sync.
fn must_write_in_place(e: &std::io::Error) -> bool {
    // macOS says ENOTSUP for a share that cannot sync. Older Rust has no `ErrorKind` for it.
    Errno::from_io_error(e) == Some(Errno::NOTSUP)
        || matches!(
            e.kind(),
            ErrorKind::ResourceBusy
                | ErrorKind::PermissionDenied
                | ErrorKind::ReadOnlyFilesystem
                | ErrorKind::InvalidInput
                | ErrorKind::Unsupported
        )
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

    if let Some(issuer) = &payload.oidc_issuer {
        issuer.check_version()?;
    }
    let stored = key_before_file(target_state_dir, &master_key).map_err(BackupError::ClosedKey)?;
    if let Some(stored) = stored {
        return Err(BackupError::StoredKey(stored));
    }
    std::fs::create_dir_all(target_state_dir)?;

    // Refuse before writing anything if the target already has another
    // issuer (or the archive has none): replacing the master key would
    // leave it unable to sign, and replacing it could drop retired names.
    // The issuer goes in first, so a restore that fails later still leaves
    // its tombstones in place and `oidc init` refused.
    let issuer_lock = Issuer::lock(target_state_dir)?;
    // Every check that can refuse runs before the first write, so a refused
    // restore leaves the target's state as it was (only the lock file and
    // the directory itself may be created).
    let db_path = target_state_dir.join("state.db");
    let enroll = match payload.enrollment {
        None => None,
        Some(e) if !matches!(e, crate::store::presence::Enrollment::Hub { .. }) => {
            return Err(BackupError::InvalidArchive);
        }
        Some(e) => match crate::store::presence::load(&db_path)? {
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

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target_state_dir, std::fs::Permissions::from_mode(0o700));
    }
    // Install the pin before replacing the database. Never import live assertions.
    if let Some(enrollment) = enroll {
        crate::store::presence::enroll(&db_path, &enrollment)?;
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
        pending_key: pending_key(payload.oidc_issuer.as_ref()),
        unusable_keys: unusable_keys(payload.oidc_issuer.as_ref(), &master_key),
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

/// What a Hub needs that the archive does not hold, and what happens without it. `hub backup`
/// and `hub restore` both print it.
pub const NOT_IN_ARCHIVE: &str = "  hub.toml, and the files and environment variables it names: the Hub does not start without it
  the login for an external vault, such as OP_SERVICE_ACCOUNT_TOKEN or BW_SESSION: the vault
    does not sync
  hub-tls.crt and hub-tls.key, if the Hub made its own: it makes new ones, and a laptop paired
    with --ca-cert refuses them until it pairs again
  presets/: routes lose the custom presets
  inbox-vapid.p8: the Hub makes a new one, and each phone must turn notifications on again";

/// What `hub restore` tells the operator after restoring into `dir`.
#[must_use]
pub fn restore_notes(rep: &BackupReport, dir: &Path) -> Vec<String> {
    let app = latch_kernel::brand::APP_NAME;
    let q = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "'\\''"));
    let (dir_q, key_q) = (q(dir), q(&dir.join("master.key")));
    let mut notes = vec![format!(
        "the archive does not hold these. Put your own copies back before `{app} hub serve`. Set \
         the vault login in the Hub's environment; all the others but hub.toml and what it names \
         go in {dir_q}:\n{NOT_IN_ARCHIVE}"
    )];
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
    if !rep.enclave_keys.is_empty() {
        let flags = format!("--hub --state-dir {dir_q}{key_flag}");
        let publish = format!("`{app} oidc publish {flags} --out <dir>`, upload the files");
        let activate = format!("`{app} oidc rotate --activate {flags}`");
        let steps = match &rep.pending_key {
            Some((kid, KeyBackend::Software)) => {
                format!(
                    "publish and activate the pending software key {kid}: {publish}, then {activate}"
                )
            }
            Some((kid, KeyBackend::Enclave)) => format!(
                "run `{app} oidc rotate --prepare --replace-next {flags}` (it replaces the \
                 pending key {kid}), {publish}, then {activate}"
            ),
            None => {
                format!("run `{app} oidc rotate --prepare {flags}`, {publish}, then {activate}")
            }
        };
        notes.push(format!(
            "issuer keys {} live in the Secure Enclave of the Mac that made this backup and \
             sign nowhere else. On any other machine, {steps}",
            rep.enclave_keys.join(", ")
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

/// The issuer's next key, if one is prepared.
fn pending_key(issuer: Option<&Issuer>) -> Option<(String, KeyBackend)> {
    issuer?
        .keys()
        .find(|(_, state)| *state == KeyState::Next)
        .map(|(key, _)| (key.kid().to_owned(), key.backend()))
}

/// Active or next software keys that do not sign with `master`.
fn unusable_keys(issuer: Option<&Issuer>, master: &MasterKey) -> Vec<String> {
    issuer
        .into_iter()
        .flat_map(Issuer::keys)
        .filter(|(key, state)| {
            key.backend() == KeyBackend::Software
                && !matches!(state, KeyState::Retired { .. })
                && key.sign(master, b"latch hub backup key probe").is_err()
        })
        .map(|(key, _)| key.kid().to_owned())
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
#[path = "backup_tests.rs"]
mod tests;
