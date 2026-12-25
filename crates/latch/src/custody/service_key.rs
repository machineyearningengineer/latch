//! The master key of a Linux machine without a Keychain, encrypted by systemd's credential
//! store. The store's own key belongs to root, so a copy of latch's directory does not open.
//!
//! Only a new home gets one, and only where `systemd-creds --user` works (systemd 256 and
//! later). Everywhere else the key stays in a `0600` file, as `latch doctor` shows.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use zeroize::Zeroizing;

use super::CustodyError;
use super::crypto::MasterKey;
use crate::process::scrubbed_command;

const NAME: &str = "--name=latch-master-key";

fn file(state_dir: &Path) -> PathBuf {
    state_dir.join("master.key.cred")
}

/// The key `state_dir` has in the credential store, or a new one for a home that has no key.
/// `None` where the store cannot be used. A key that is there but does not open is an error:
/// making another would strand every secret sealed with it.
pub(super) fn load_or_create(
    program: &str,
    state_dir: &Path,
) -> Result<Option<(MasterKey, PathBuf)>, CustodyError> {
    let path = file(state_dir);
    if !path.exists() {
        let key = MasterKey::generate()?;
        let Some(sealed) = creds(program, "encrypt", key.to_hex().as_bytes()) else {
            return Ok(None);
        };
        // Read back before anything is sealed with it.
        let opened = creds(program, "decrypt", &sealed);
        if opened.is_none_or(|hex| hex.as_slice() != key.to_hex().as_bytes()) {
            return Ok(None);
        }
        store(&path, &sealed)?;
    }
    let hex = creds(program, "decrypt", &fs::read(&path)?).ok_or_else(|| {
        CustodyError::Crypto(format!(
            "systemd-creds could not open {}. It opens only for this user on this machine",
            path.display()
        ))
    })?;
    let hex = std::str::from_utf8(&hex)
        .map_err(|_| CustodyError::Crypto("invalid hex master key".to_owned()))?;
    Ok(Some((MasterKey::parse_hex(hex)?, path)))
}

/// Writes the credential unless another process just did; then that one stands.
fn store(path: &Path, sealed: &[u8]) -> Result<(), CustodyError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".master.key.cred.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(sealed)?;
        file.sync_all()?;
        match fs::hard_link(&tmp, path) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
            _ => fs::File::open(dir)?.sync_all(),
        }
    })();
    let _ = fs::remove_file(&tmp);
    Ok(written?)
}

/// Runs `systemd-creds` over pipes, so the key is in no argument, variable or file.
fn creds(program: &str, action: &str, input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut command = scrubbed_command(program, Vec::<(&str, &str)>::new()).ok()?;
    command.args(["--user", action, NAME]);
    if action == "encrypt" {
        // Not the TPM: a firmware update would then lock the person out.
        command.arg("--with-key=host");
    }
    let mut child = command
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // A few hundred bytes: they fit the pipe, so writing first cannot block.
    let sent = child.stdin.take()?.write_all(input);
    let out = child.wait_with_output().ok()?;
    let text = Zeroizing::new(out.stdout);
    (sent.is_ok() && out.status.success() && !text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// A stand-in that reverses each line, and stops working once `broken` exists beside it.
    fn stand_in(dir: &Path) -> String {
        let path = dir.join("creds");
        let script = "#!/bin/sh\n[ \"$1\" = --user ] && [ ! -e \"$0.broken\" ] || exit 1\nrev\n";
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_new_home_keeps_one_key_that_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let program = stand_in(dir.path());
        let home = dir.path().join("home");
        let (key, path) = load_or_create(&program, &home).unwrap().unwrap();
        let (again, _) = load_or_create(&program, &home).unwrap().unwrap();
        assert_eq!(key.as_bytes(), again.as_bytes());
        let sealed = fs::read_to_string(&path).unwrap();
        assert!(!sealed.contains(&*key.to_hex()));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&home).unwrap().count(), 1);

        fs::write(dir.path().join("creds.broken"), "").unwrap();
        assert!(load_or_create(&program, &home).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), sealed);
        let other = dir.path().join("other");
        assert!(load_or_create(&program, &other).unwrap().is_none());
        assert!(!file(&other).exists());
        assert!(
            load_or_create("/no/such/program", &other)
                .unwrap()
                .is_none()
        );
    }
}
