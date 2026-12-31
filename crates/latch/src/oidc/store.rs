//! Issuer state on disk: one private file in a private directory, changed
//! only under an exclusive lock so two commands never interleave a rotation.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::OidcError;
use super::issuer::{Issuer, STATE_DIR, state_path};

const LOCK_FILE: &str = "issuer.lock";

/// Exclusive hold on an issuer's state for one load-modify-save. Released
/// when dropped.
#[derive(Debug)]
pub struct IssuerLock {
    _file: File,
    state_dir: PathBuf,
}

impl Issuer {
    /// Takes the issuer's state lock under `state_dir`, creating its `0700`
    /// directory if needed. Blocks while another command holds it.
    pub fn lock(state_dir: &Path) -> Result<IssuerLock, OidcError> {
        let dir = state_dir.join(STATE_DIR);
        private_dir(&dir)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))?;
        file.lock()?;
        Ok(IssuerLock {
            _file: file,
            state_dir: state_dir.to_owned(),
        })
    }
}

impl IssuerLock {
    /// The issuer as it stands now, read under the lock.
    pub fn load(&self) -> Result<Option<Issuer>, OidcError> {
        Issuer::load(&self.state_dir)
    }

    /// Replaces the issuer state atomically (`0600` file, synced, renamed,
    /// directory synced).
    pub fn save(&self, issuer: &Issuer) -> Result<(), OidcError> {
        let mut bytes = serde_json::to_vec_pretty(issuer)?;
        bytes.push(b'\n');
        write_atomic(&state_path(&self.state_dir), &bytes, 0o600)
    }
}

/// Ensures `dir` is a real directory only its owner can enter: refuses a
/// symlink or non-directory, and narrows a permissive mode to `0700`.
fn private_dir(dir: &Path) -> Result<(), OidcError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(OidcError::Invalid(
            format!("{} must be a directory, not a link or file", dir.display()),
        )),
        Ok(meta) => {
            if meta.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Writes `bytes` to `path` through a uniquely named temporary file in the
/// same directory, so a reader sees the old file or the new one, never part.
/// After an error the file may be the new one: its directory was not synced.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), OidcError> {
    Ok(replace(path, bytes, mode)??)
}

/// As [`write_atomic`], but tells the two errors apart. The outer one left the
/// old file. With the inner one the new file is in place, and only a power
/// cut could still undo that.
fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<std::io::Result<()>, OidcError> {
    Ok(Staged::write(path, bytes, mode)?.commit()?)
}

/// A new version of a file, written and synced beside it. Deleted if it is dropped before
/// [`Self::commit`].
pub(crate) struct Staged {
    tmp: PathBuf,
    path: PathBuf,
}

impl Staged {
    pub(crate) fn write(path: &Path, bytes: &[u8], mode: u32) -> Result<Self, OidcError> {
        let parent = path
            .parent()
            .ok_or_else(|| OidcError::Invalid(format!("{} has no directory", path.display())))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| OidcError::Invalid(format!("{} has no file name", path.display())))?;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| OidcError::Key("rng failed".to_owned()))?;
        let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let staged = Self {
            tmp: parent.join(format!(".{name}.{suffix}.tmp")),
            path: path.to_owned(),
        };
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&staged.tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(staged)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Puts it in place. The errors are those of [`replace`].
    pub(crate) fn commit(self) -> std::io::Result<std::io::Result<()>> {
        fs::rename(&self.tmp, &self.path)?;
        let parent = self.path.parent().unwrap_or(Path::new("."));
        Ok(File::open(parent).and_then(|dir| dir.sync_all()))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Gone already once it is in place.
        let _ = fs::remove_file(&self.tmp);
    }
}
