//! AEAD secret sealing and master wrapping key custody (macOS Keychain + file/memory).

use std::fmt;
#[cfg(target_os = "macos")]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Stdio;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use latch_kernel::brand;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::process::scrubbed_command;
use crate::secret::SecretBytes;
use crate::store::{Store, StoreError};

#[cfg(not(target_os = "macos"))]
mod service_key;

const SEAL_VERSION_V1: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
#[cfg(target_os = "macos")]
const KEYCHAIN_ACCOUNT: &str = "master-wrapping-key";
#[cfg(target_os = "macos")]
const ERR_SEC_ITEM_NOT_FOUND: i32 = 44;

/// Why a stored login was not renewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRenewed {
    /// The provider never gave a refresh token, so there was nothing to ask it with.
    NoRefreshToken,
    /// The provider answered with an error.
    Refused {
        status: u16,
        /// Its error code (RFC 6749 section 5.2) if latch knows it, or else that it does not.
        /// These are latch's own words: the provider's may hold what it was sent.
        code: &'static str,
    },
    /// The provider could not be found or reached, or did not answer in time.
    NoAnswer,
    /// Its address is one that latch sends nothing to, such as a private one.
    Blocked,
    /// The provider's answer was no error, but held no usable token either.
    Unusable,
}

impl fmt::Display for NotRenewed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRefreshToken => f.write_str(
                "its access token no longer works, and the provider gave no refresh token",
            ),
            Self::Refused { status, code } => {
                write!(f, "the provider refused the refresh: HTTP {status}, {code}")
            }
            Self::NoAnswer => f.write_str("the provider can't be reached, or did not answer"),
            Self::Blocked => f.write_str(
                "the provider's address is private or otherwise blocked, so nothing was sent",
            ),
            Self::Unusable => f.write_str("the provider's answer can't be read"),
        }
    }
}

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
    /// The server rejected a tool call, which is not sent twice. The next one has a new login.
    #[error(
        "the server for '{route_key}' rejected this call's login. The login is renewed now, so try the call again. If this goes on, '{route_key}' needs a new login"
    )]
    Renewed { route_key: String },
    #[error("the token for '{route_key}' is being refreshed or moved; try again")]
    Busy { route_key: String },
    #[error(
        "the token for '{route_key}' is held: its move to another machine was not confirmed. Settle it with {settle}"
    )]
    Held { route_key: String, settle: String },
    #[error(
        "home is being moved to another machine, and the login for '{route_key}' with it. Try again when that is done. If it was cut, go on with {settle}"
    )]
    Moving { route_key: String, settle: String },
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

/// Active custody backend used to load or create the master wrapping key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyBackend {
    MacOsKeychain,
    SystemdCreds(PathBuf),
    AgeFile(PathBuf),
    EnvVar(String),
    ExplicitKeyFile(PathBuf),
    LocalKeyFile(PathBuf),
}

impl fmt::Display for CustodyBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MacOsKeychain => write!(f, "macOS Keychain"),
            Self::SystemdCreds(p) => write!(f, "systemd-creds ({})", p.display()),
            Self::AgeFile(p) => write!(f, "age file ({})", p.display()),
            Self::EnvVar(var) => write!(f, "env ({var})"),
            Self::ExplicitKeyFile(p) => write!(f, "file ({})", p.display()),
            Self::LocalKeyFile(p) => write!(f, "file ({})", p.display()),
        }
    }
}

/// Master wrapping key paired with the custody backend it was loaded from.
#[derive(Clone)]
pub struct LoadedMasterKey {
    pub key: MasterKey,
    pub backend: CustodyBackend,
}

/// 32-byte master DB wrapping key zeroized on drop.
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    /// Wraps a raw 32-byte key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generates a fresh random 32-byte master key from OS CSPRNG.
    pub fn generate() -> Result<Self, CustodyError> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|e| CustodyError::Crypto(format!("rng failed: {e}")))?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Seals plaintext bytes with ChaCha20-Poly1305 bound to `aad`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CustodyError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| CustodyError::Crypto(format!("nonce rng failed: {e}")))?;

        let cipher = ChaCha20Poly1305::new_from_slice(&*self.0)
            .map_err(|_| CustodyError::Crypto("invalid master key length".to_owned()))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CustodyError::Crypto("aead encryption failed".to_owned()))?;

        let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        out.push(SEAL_VERSION_V1);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Unseals AEAD ciphertext bound to `aad` into [`SecretBytes`].
    pub fn unseal(&self, aad: &[u8], sealed: &[u8]) -> Result<SecretBytes, CustodyError> {
        if sealed.len() < 1 + NONCE_LEN + 16 {
            return Err(CustodyError::Crypto("sealed blob too short".to_owned()));
        }
        if sealed[0] != SEAL_VERSION_V1 {
            return Err(CustodyError::Crypto(format!(
                "unsupported seal version {}",
                sealed[0]
            )));
        }
        let nonce = Nonce::from_slice(&sealed[1..=NONCE_LEN]);
        let ct = &sealed[1 + NONCE_LEN..];

        let cipher = ChaCha20Poly1305::new_from_slice(&*self.0)
            .map_err(|_| CustodyError::Crypto("invalid master key length".to_owned()))?;
        let plaintext = cipher
            .decrypt(nonce, Payload { msg: ct, aad })
            .map_err(|_| CustodyError::Crypto("aead authentication failed".to_owned()))?;
        Ok(SecretBytes::from_vec(plaintext))
    }

    /// Returns raw key bytes for encrypted DR archive sealing (never log or display).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Parses a 64-char hex string into a [`MasterKey`].
    pub fn parse_hex(raw: &str) -> Result<Self, CustodyError> {
        Self::from_hex(raw)
    }

    /// Formats the key as a zeroized hex string for `0600` file persistence.
    #[must_use]
    pub fn encode_hex(&self) -> Zeroizing<String> {
        self.to_hex()
    }

    pub(super) fn to_hex(&self) -> Zeroizing<String> {
        let mut out = String::with_capacity(KEY_LEN * 2);
        for b in self.0.iter() {
            out.push_str(&format!("{b:02x}"));
        }
        Zeroizing::new(out)
    }

    fn from_hex(raw: &str) -> Result<Self, CustodyError> {
        let trimmed = raw.trim();
        if trimmed.len() != KEY_LEN * 2 {
            return Err(CustodyError::Crypto(
                "invalid hex master key length".to_owned(),
            ));
        }
        let mut out = [0u8; KEY_LEN];
        let bytes = trimmed.as_bytes();
        for i in 0..KEY_LEN {
            let hi = decode_hex_nibble(bytes[i * 2])?;
            let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self::from_bytes(out))
    }
}

/// Loads or initializes the Hub master wrapping key and reports the active [`CustodyBackend`].
///
/// Order:
/// 1. Explicit `key_file_override` (e.g. `LATCH_MASTER_KEY_FILE` or CLI flag).
/// 2. `LATCH_MASTER_KEY` hex environment variable (zeroized immediately).
/// 3. `systemd-creds` (`$CREDENTIALS_DIRECTORY/latch-master-key`).
/// 4. `age`-encrypted key file (`LATCH_MASTER_KEY_AGE_FILE` + `LATCH_AGE_IDENTITY`).
/// 5. Standard `load_or_create_master_key_with_backend` (strict Keychain on macOS, `0600` file on Linux).
pub fn load_hub_master_key_with_backend(
    state_dir: &Path,
    key_file_override: Option<&Path>,
) -> Result<LoadedMasterKey, CustodyError> {
    if let Some(path) = key_file_override {
        return Ok(LoadedMasterKey {
            key: load_or_create_file_key(path)?,
            backend: CustodyBackend::ExplicitKeyFile(path.to_path_buf()),
        });
    }

    let key_file_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());
    if let Some(env_path) = std::env::var_os(&key_file_env)
        && !env_path.is_empty()
    {
        let p = PathBuf::from(env_path);
        return Ok(LoadedMasterKey {
            key: load_or_create_file_key(&p)?,
            backend: CustodyBackend::ExplicitKeyFile(p),
        });
    }

    let env_key_name = format!("{}_MASTER_KEY", brand::APP_NAME.to_ascii_uppercase());
    if let Ok(raw) = std::env::var(&env_key_name) {
        let z = Zeroizing::new(raw);
        if !z.trim().is_empty() {
            return Ok(LoadedMasterKey {
                key: MasterKey::from_hex(&z)?,
                backend: CustodyBackend::EnvVar(env_key_name),
            });
        }
    }

    if let Some(creds_dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
        let cred_path = Path::new(&creds_dir).join(format!("{}-master-key", brand::APP_NAME));
        if cred_path.is_file() {
            let content = Zeroizing::new(std::fs::read_to_string(&cred_path)?);
            return Ok(LoadedMasterKey {
                key: MasterKey::from_hex(&content)?,
                backend: CustodyBackend::SystemdCreds(cred_path),
            });
        }
    }

    let age_file_var = format!(
        "{}_MASTER_KEY_AGE_FILE",
        brand::APP_NAME.to_ascii_uppercase()
    );
    let age_id_var = format!("{}_AGE_IDENTITY", brand::APP_NAME.to_ascii_uppercase());
    if let (Some(age_file), Some(age_id)) = (
        std::env::var_os(&age_file_var),
        std::env::var_os(&age_id_var),
    ) {
        let out = scrubbed_command("age", Vec::<(&str, &str)>::new())
            .map_err(|e| CustodyError::Crypto(format!("age command error: {e}")))?
            .args([
                "-d",
                "-i",
                &age_id.to_string_lossy(),
                &age_file.to_string_lossy(),
            ])
            .output()?;
        if !out.status.success() {
            return Err(CustodyError::Crypto(format!(
                "age decryption failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let hex = Zeroizing::new(String::from_utf8_lossy(&out.stdout).into_owned());
        return Ok(LoadedMasterKey {
            key: MasterKey::from_hex(&hex)?,
            backend: CustodyBackend::AgeFile(PathBuf::from(age_file)),
        });
    }

    load_or_create(state_dir, None, NewKey::InFile)
}

/// Loads or initializes the Hub master wrapping key for headless Linux / server custody.
pub fn load_hub_master_key(
    state_dir: &Path,
    key_file_override: Option<&Path>,
) -> Result<MasterKey, CustodyError> {
    load_hub_master_key_with_backend(state_dir, key_file_override).map(|loaded| loaded.key)
}

/// Loads or initializes the master wrapping key and reports the active [`CustodyBackend`].
///
/// Order:
/// 1. Explicit key file in `key_file_override` (tests, CI, or `LATCH_MASTER_KEY_FILE`).
/// 2. On macOS: Login Keychain (`brand::KEYCHAIN_SERVICE`), failing loudly on Keychain errors
///    instead of silently downgrading to a plaintext `master.key` file.
/// 3. On non-macOS: the key `state_dir` has in systemd's credential store, else
///    `state_dir/master.key` (`0600`), else a new one in the store, else a new file. The store
///    comes first: an older latch that finds no `master.key` writes one that opens nothing.
pub fn load_or_create_master_key_with_backend(
    state_dir: &Path,
    key_file_override: Option<&Path>,
) -> Result<LoadedMasterKey, CustodyError> {
    load_or_create(state_dir, key_file_override, NewKey::InStore)
}

/// Where a missing key is made.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NewKey {
    /// In systemd's credential store where that works, else in a file.
    InStore,
    /// Not in the store. A Hub can run without a user, and names a credential in its own unit.
    InFile,
    /// Nowhere: a missing key is an error.
    Never,
}

fn load_or_create(
    state_dir: &Path,
    key_file_override: Option<&Path>,
    new: NewKey,
) -> Result<LoadedMasterKey, CustodyError> {
    if let Some(path) = key_file_override {
        return Ok(LoadedMasterKey {
            key: file_key(path, new)?,
            backend: CustodyBackend::ExplicitKeyFile(path.to_path_buf()),
        });
    }

    let key_file_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());
    if let Some(env_path) = std::env::var_os(&key_file_env)
        && !env_path.is_empty()
    {
        let p = PathBuf::from(env_path);
        return Ok(LoadedMasterKey {
            key: file_key(&p, new)?,
            backend: CustodyBackend::ExplicitKeyFile(p),
        });
    }

    #[cfg(target_os = "macos")]
    {
        let _ = state_dir;
        let key = load_or_create_macos_keychain_key(new)?;
        Ok(LoadedMasterKey {
            key,
            backend: CustodyBackend::MacOsKeychain,
        })
    }

    #[cfg(not(target_os = "macos"))]
    {
        let path = state_dir.join("master.key");
        // Asked again without making one: another process may just have.
        for make in [new == NewKey::InStore && !path.exists(), false] {
            let found = service_key::load_or_create("systemd-creds", state_dir, make)?;
            if let Some((key, path)) = found {
                return Ok(LoadedMasterKey {
                    key,
                    backend: CustodyBackend::SystemdCreds(path),
                });
            }
        }
        let key = file_key(&path, new)?;
        Ok(LoadedMasterKey {
            key,
            backend: CustodyBackend::LocalKeyFile(path),
        })
    }
}

/// The file in `state_dir` whose key latch would use before a `master.key` holding `key`, unless
/// both are the same key. One that does not open is an error: latch stops at it.
pub(crate) fn key_before_file(
    state_dir: &Path,
    key: &MasterKey,
) -> Result<Option<PathBuf>, CustodyError> {
    #[cfg(target_os = "macos")]
    {
        let _ = (state_dir, key);
        Ok(None)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let stored = service_key::load_or_create("systemd-creds", state_dir, false)?;
        let other = stored.filter(|(stored, _)| stored.as_bytes() != key.as_bytes());
        Ok(other.map(|(_, path)| path))
    }
}

/// Loads or initializes the master wrapping key.
pub fn load_or_create_master_key(
    state_dir: &Path,
    key_file_override: Option<&Path>,
) -> Result<MasterKey, CustodyError> {
    load_or_create_master_key_with_backend(state_dir, key_file_override).map(|loaded| loaded.key)
}

/// Loads the master wrapping key [`load_or_create_master_key`] would, and never makes one: for
/// what must work on a home whose key is missing, and leave it as it is.
pub(crate) fn load_master_key(
    state_dir: &Path,
    key_file_override: Option<&Path>,
) -> Result<MasterKey, CustodyError> {
    load_or_create(state_dir, key_file_override, NewKey::Never).map(|loaded| loaded.key)
}

fn load_or_create_file_key(path: &Path) -> Result<MasterKey, CustodyError> {
    file_key(path, NewKey::InFile)
}

fn file_key(path: &Path, new: NewKey) -> Result<MasterKey, CustodyError> {
    if path.exists() {
        let content = Zeroizing::new(std::fs::read_to_string(path)?);
        return MasterKey::from_hex(&content);
    }
    if new == NewKey::Never {
        let missing = format!("there is no master key at {}", path.display());
        return Err(CustodyError::Crypto(missing));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = MasterKey::generate()?;
    let hex = key.to_hex();
    std::fs::write(path, hex.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

#[cfg(target_os = "macos")]
fn load_or_create_macos_keychain_key(new: NewKey) -> Result<MasterKey, CustodyError> {
    // 1. Attempt read from Login Keychain via Apple-signed `/usr/bin/security`
    //    (prevents repeated Keychain prompts across local dev rebuilds).
    let read_out = scrubbed_command("/usr/bin/security", Vec::<(&str, &str)>::new())
        .map_err(|e| CustodyError::Keychain(e.to_string()))?
        .args([
            "find-generic-password",
            "-s",
            brand::KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
        ])
        .output()?;

    if read_out.status.success() {
        let hex = Zeroizing::new(String::from_utf8_lossy(&read_out.stdout).into_owned());
        return MasterKey::from_hex(&hex);
    }

    let stderr = String::from_utf8_lossy(&read_out.stderr).trim().to_owned();
    let item_not_found = read_out.status.code() == Some(ERR_SEC_ITEM_NOT_FOUND)
        || stderr.to_ascii_lowercase().contains("could not be found");
    if !item_not_found {
        return Err(CustodyError::Keychain(format!(
            "macOS Keychain access failed ({stderr}). Unlock your Login Keychain or set {}_MASTER_KEY_FILE to an explicit key file.",
            brand::APP_NAME.to_ascii_uppercase()
        )));
    }

    if new == NewKey::Never {
        let missing = "there is no master key in the Login Keychain".to_owned();
        return Err(CustodyError::Keychain(missing));
    }

    // 2. Item genuinely does not exist yet: generate and store via `security -i` on stdin
    //    so the key never enters argv/ps.
    let key = MasterKey::generate()?;
    let hex = key.to_hex();
    let mut child = scrubbed_command("/usr/bin/security", Vec::<(&str, &str)>::new())
        .map_err(|e| CustodyError::Keychain(e.to_string()))?
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        let line = Zeroizing::new(format!(
            "add-generic-password -U -s \"{}\" -a \"{}\" -w \"{}\"\n",
            brand::KEYCHAIN_SERVICE,
            KEYCHAIN_ACCOUNT,
            hex.as_str()
        ));
        stdin.write_all(line.as_bytes())?;
    }

    let out = child.wait_with_output()?;
    if !out.status.success() {
        let add_err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CustodyError::Keychain(format!(
            "failed storing master key in macOS Keychain ({add_err}). Unlock your Login Keychain or set {}_MASTER_KEY_FILE.",
            brand::APP_NAME.to_ascii_uppercase()
        )));
    }

    Ok(key)
}

fn decode_hex_nibble(b: u8) -> Result<u8, CustodyError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CustodyError::Crypto("invalid hex character".to_owned())),
    }
}

impl Store {
    /// Verifies `master_key` against the database's `key_canary`, or seeds the canary on first
    /// open (after verifying against any existing sealed `account_secrets` row on legacy DBs).
    pub fn verify_or_seed_master_key(&self, master_key: &MasterKey) -> Result<(), StoreError> {
        const CANARY_AAD: &[u8] = b"latch:master-key-canary:v1";
        const CANARY_PLAINTEXT: &[u8] = b"latch:ok:v1";

        if let Some(blob) = self.key_canary()? {
            let plain = master_key
                .unseal(CANARY_AAD, &blob)
                .map_err(|_| StoreError::MasterKeyMismatch)?;
            if plain.as_slice() != CANARY_PLAINTEXT {
                return Err(StoreError::MasterKeyMismatch);
            }
            return Ok(());
        }

        // No canary yet: if the DB already holds sealed secrets for local-owner, verify the key
        // decrypts at least one row before seeding so a wrong key never poisons the canary.
        if let Some(owner_raw) = self.local_owner()?
            && let Ok(owner_id) = <[u8; 16]>::try_from(owner_raw.as_slice())
        {
            for acct in self.list_accounts(owner_id)? {
                if let Some(secret) = self.get_secret(acct.id)? {
                    master_key
                        .unseal(&acct.id, &secret.ciphertext)
                        .map_err(|_| StoreError::MasterKeyMismatch)?;
                    break;
                }
            }
        }

        let verifier = master_key
            .seal(CANARY_AAD, CANARY_PLAINTEXT)
            .map_err(|_| StoreError::MasterKeyMismatch)?;
        self.seed_key_canary(&verifier)
    }
}

#[cfg(test)]
mod tests {
    use super::{CustodyBackend, MasterKey, load_or_create_master_key_with_backend};

    #[test]
    fn aead_seal_unseal_and_aad_binding() {
        let key = MasterKey::generate().unwrap();
        let sealed = key.seal(b"acct-1", b"secret-token-value").unwrap();
        let unsealed = key.unseal(b"acct-1", &sealed).unwrap();
        assert_eq!(unsealed.as_slice(), b"secret-token-value");

        // Swapping AAD (cross-account ciphertext transplant) must fail authentication.
        assert!(key.unseal(b"acct-2", &sealed).is_err());

        // Flipping any ciphertext byte must fail authentication.
        let mut tampered = sealed;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        assert!(key.unseal(b"acct-1", &tampered).is_err());
    }

    #[test]
    fn explicit_key_file_reports_backend_and_persists() {
        let dir = std::env::temp_dir().join(format!("latch-custody-test-{}", uuid::Uuid::now_v7()));
        let key_path = dir.join("explicit.key");
        let first = load_or_create_master_key_with_backend(&dir, Some(&key_path)).unwrap();
        assert_eq!(
            first.backend,
            CustodyBackend::ExplicitKeyFile(key_path.clone())
        );
        assert!(first.backend.to_string().contains("explicit.key"));

        let second = load_or_create_master_key_with_backend(&dir, Some(&key_path)).unwrap();
        assert_eq!(first.key.as_bytes(), second.key.as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
