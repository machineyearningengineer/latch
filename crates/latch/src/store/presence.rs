//! Operator enrollment lives outside SQLite. Changing a gate status alone
//! cannot authorize an enrolled host. Proofs are checked again at consumption.
use crate::store::{StoreError, m2::GateRow};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use passkey_auth::{Attachment, AuthenticationState, Challenge, PasskeyCredential, Webauthn};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

mod local;
pub(crate) use local::Signed;
#[cfg(target_os = "macos")]
pub(crate) use local::run_enclave_script;
pub(crate) use local::{configure, sign, sign_browser};

#[derive(Serialize, Deserialize)]
pub(crate) enum Enrollment {
    Mac {
        public: Vec<u8>,
        wrapped: Vec<u8>,
    },
    Hub {
        origin: String,
        credential: PasskeyCredential,
    },
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Proof {
    Mac(Vec<u8>),
    Hub {
        nonce: Vec<u8>,
        issued: u64,
        response: serde_json::Value,
    },
}

fn directory(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(".presence");
    name.into()
}

pub(crate) fn load(db: &Path) -> Result<Option<Enrollment>, StoreError> {
    let dir = directory(db);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(meta) if !meta.is_dir() => return Err(StoreError::Presence),
        _ => {}
    }
    serde_json::from_slice(&fs::read(dir.join("operator"))?)
        .map(Some)
        .map_err(|_| StoreError::Presence)
}

fn write(path: &Path, data: &impl Serialize) -> Result<(), StoreError> {
    let bytes = serde_json::to_vec(data).map_err(|_| StoreError::Presence)?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn enroll(db: &Path, enrollment: &Enrollment) -> Result<(), StoreError> {
    let dir = directory(db);
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    write(&dir.join("operator"), enrollment)
}

/// Puts `enrollment` in place of the enrolled one. Every approval the old one signed and nobody
/// used yet stops verifying.
pub(crate) fn replace(db: &Path, enrollment: &Enrollment) -> Result<(), StoreError> {
    let dir = directory(db);
    let next = dir.join("operator.next");
    match fs::remove_file(&next) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    write(&next, enrollment)?;
    fs::rename(&next, dir.join("operator"))?;
    fs::File::open(&dir)?.sync_all()?;
    Ok(())
}

pub(crate) fn challenge(gate: &GateRow, nonce: &[u8], issued: u64) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("Latch approval v1");
    hash.update(&gate.id);
    hash.update(&gate.lease_id);
    hash.update(&gate.request_digest);
    hash.update(&gate.expires_at_ms.to_be_bytes());
    hash.update(&issued.to_be_bytes());
    hash.update(nonce);
    *hash.finalize().as_bytes()
}

pub(crate) fn relying_party(origin: &str) -> Result<Webauthn, StoreError> {
    let url = url::Url::parse(origin).map_err(|_| StoreError::Presence)?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
        return Err(StoreError::Presence);
    }
    Ok(
        Webauthn::new(url.domain().ok_or(StoreError::Presence)?, "Latch", origin)
            .authenticator_attachment(Attachment::Any)
            .require_user_verification(true)
            .strict_base64(true),
    )
}

pub(crate) fn verify_passkey(
    origin: &str,
    key: &PasskeyCredential,
    digest: [u8; 32],
    issued: u64,
    response: &serde_json::Value,
) -> Result<(), StoreError> {
    let state = AuthenticationState {
        challenge: Challenge(digest.into()),
        allow_credentials: vec![key.id.clone()],
        created_at: issued,
        user_handle: None,
    };
    let response = serde_json::from_value(response.clone()).map_err(|_| StoreError::Presence)?;
    relying_party(origin)?
        .finish_authentication(&state, &response, key)
        .map_err(|_| StoreError::Presence)?;
    Ok(())
}

fn verify(key: &Enrollment, gate: &GateRow, proof: &Proof) -> Result<(), StoreError> {
    match (key, proof) {
        (Enrollment::Mac { public, .. }, Proof::Mac(sig)) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
                .verify(&challenge(gate, &[], 0), sig)
                .map_err(|_| StoreError::Presence)
        }
        (
            Enrollment::Hub { origin, credential },
            Proof::Hub {
                nonce,
                issued,
                response,
            },
        ) => verify_passkey(
            origin,
            credential,
            challenge(gate, nonce, *issued),
            *issued,
            response,
        ),
        _ => Err(StoreError::Presence),
    }
}

/// Uses up the proof of `request_id`'s browser approval, which must sign `challenge`. Without an
/// enrolled key there is none to check, and it returns false.
pub(crate) fn check_browser(
    db: &Path,
    request_id: uuid::Uuid,
    challenge: &[u8; 32],
) -> Result<bool, StoreError> {
    super::home::ensure_enrolled(Some(db))?;
    let public = match load(db)? {
        None => return Ok(false),
        Some(Enrollment::Mac { public, .. }) => public,
        Some(Enrollment::Hub { .. }) => return Err(StoreError::Presence),
    };
    let path = directory(db).join(request_id.to_string());
    let bytes = fs::read(&path).map_err(|_| StoreError::Presence)?;
    fs::remove_file(path)?;
    match serde_json::from_slice(&bytes) {
        Ok(Proof::Mac(sig)) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
            .verify(challenge, &sig)
            .map(|()| true)
            .map_err(|_| StoreError::Presence),
        _ => Err(StoreError::Presence),
    }
}

fn proof_path(db: &Path, gate: &GateRow) -> PathBuf {
    directory(db).join(uuid::Uuid::from_bytes(gate.id).to_string())
}

pub(crate) fn save(db: &Path, gate: &GateRow, proof: &Proof) -> Result<(), StoreError> {
    let key = load(db)?.ok_or(StoreError::Presence)?;
    verify(&key, gate, proof)?;
    write(&proof_path(db, gate), proof)
}

/// Withdraws a saved proof whose approval could not be recorded, so a later ceremony for the
/// same pending gate can save its own. Removing a proof only ever takes an approval away.
pub(crate) fn discard(db: &Path, gate: &GateRow) -> Result<(), StoreError> {
    match fs::remove_file(proof_path(db, gate)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

pub(crate) fn check(db: Option<&Path>, gate: &GateRow, consume: bool) -> Result<(), StoreError> {
    super::home::ensure_enrolled(db)?;
    let Some(db) = db else { return Ok(()) };
    let Some(key) = load(db)? else { return Ok(()) };
    let path = proof_path(db, gate);
    let bytes = fs::read(&path).map_err(|_| StoreError::Presence)?;
    let proof = serde_json::from_slice(&bytes).map_err(|_| StoreError::Presence)?;
    verify(&key, gate, &proof)?;
    if consume {
        fs::remove_file(path)?;
    }
    Ok(())
}
