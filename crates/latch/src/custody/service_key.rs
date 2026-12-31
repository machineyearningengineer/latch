//! The master key of a Linux machine without a Keychain, encrypted by systemd's credential
//! store. The store's own key belongs to root, so a copy of latch's directory does not open.
//!
//! Only a new home gets one, and only where `systemd-creds --user` works (systemd 256 and
//! later) and seals with that key alone. With a TPM it seals to the TPM as well, whatever it is
//! asked, and a firmware update or a new mainboard would then lock the person out for good.
//! Everywhere else the key stays in a `0600` file, as `latch doctor` shows.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use base64::Engine as _;
use zeroize::Zeroizing;

use super::CustodyError;
use super::crypto::MasterKey;
use crate::process::scrubbed_command;

const NAME: &str = "--name=latch-master-key";
/// How a credential starts that is sealed for one user with the host's key and no TPM
/// (`CRED_AES256_GCM_BY_HOST_SCOPED` in systemd's `creds-util.h`).
const HOST_ONLY: [u8; 16] = [
    0x55, 0xb9, 0xed, 0x1d, 0x38, 0x59, 0x4d, 0x43, 0xa8, 0x31, 0x9d, 0x2e, 0xbb, 0x33, 0x2a, 0xc6,
];

fn host_only(sealed: &[u8]) -> bool {
    let text: Vec<u8> = sealed
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .is_ok_and(|bytes| bytes.starts_with(&HOST_ONLY))
}

pub(super) fn file(state_dir: &Path) -> PathBuf {
    state_dir.join("master.key.cred")
}

/// The key `state_dir` has in the credential store, or with `make` a new one if it has none.
/// `None` where there is none or the store cannot be used. A key that is there but does not open is an error:
/// making another would strand every secret sealed with it.
pub(super) fn load_or_create(
    program: &str,
    state_dir: &Path,
    make: bool,
) -> Result<Option<(MasterKey, PathBuf)>, CustodyError> {
    let path = file(state_dir);
    if !path.exists() {
        if !make {
            return Ok(None);
        }
        let key = MasterKey::generate()?;
        let Some(sealed) = creds(program, "encrypt", key.to_hex().as_bytes()) else {
            return Ok(None);
        };
        if !host_only(&sealed) {
            return Ok(None);
        }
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
        // Later versions may honour it for a person's own service. `host_only` checks.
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

    /// A stand-in that writes the real header and stops working once `broken` exists beside
    /// it. With `tpm` beside it, the header is that of a key sealed to a TPM.
    fn stand_in(dir: &Path) -> String {
        let path = dir.join("creds");
        let header = |bytes: [u8; 16]| bytes.map(|b| format!("\\{b:03o}")).concat();
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = --user ] && [ ! -e \"$0.broken\" ] || exit 1\n\
             if [ \"$2\" = decrypt ]; then base64 -d | tail -c +17; exit; fi\n\
             head='{}'; [ ! -e \"$0.tpm\" ] || head='{}'\n\
             {{ printf \"$head\"; cat; }} | base64\n",
            header(HOST_ONLY),
            header([0x2a; 16]),
        );
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_new_home_keeps_one_key_that_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let program = stand_in(dir.path());
        let home = dir.path().join("home");
        let (key, path) = load_or_create(&program, &home, true).unwrap().unwrap();
        let (again, _) = load_or_create(&program, &home, true).unwrap().unwrap();
        assert_eq!(key.as_bytes(), again.as_bytes());
        let sealed = fs::read_to_string(&path).unwrap();
        assert!(!sealed.contains(&*key.to_hex()));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&home).unwrap().count(), 1);

        let sealed_to_tpm = dir.path().join("creds.tpm");
        fs::write(&sealed_to_tpm, "").unwrap();
        let laptop = dir.path().join("laptop");
        assert!(load_or_create(&program, &laptop, true).unwrap().is_none());
        assert!(!file(&laptop).exists());
        fs::remove_file(sealed_to_tpm).unwrap();
        assert!(load_or_create(&program, &laptop, false).unwrap().is_none());

        fs::write(dir.path().join("creds.broken"), "").unwrap();
        assert!(load_or_create(&program, &home, true).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), sealed);
        let other = dir.path().join("other");
        assert!(load_or_create(&program, &other, true).unwrap().is_none());
        assert!(!file(&other).exists());
        assert!(
            load_or_create("/no/such/program", &other, true)
                .unwrap()
                .is_none()
        );
    }
}
