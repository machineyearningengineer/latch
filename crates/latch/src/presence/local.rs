//! CryptoKit wraps a non-exportable enclave key to this device. No Keychain
//! access group or shared signing identity is needed by the standalone CLI.
use super::*;
use std::process::ExitCode;

pub(crate) fn configure(db: &Path, enrolling: bool) -> ExitCode {
    let action = if enrolling { "enroll" } else { "unenroll" };
    match change(db, enrolling) {
        Ok(()) => {
            println!("{action}ed local gate approvals");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn change(db: &Path, enrolling: bool) -> Result<(), StoreError> {
    match (enrolling, load(db)?) {
        (true, None) => {
            let (public, wrapped, sig) = invoke(&[], b"Latch enrollment v1")?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public)
                .verify(b"Latch enrollment v1", &sig)
                .map_err(|_| StoreError::Presence)?;
            enroll(db, &Enrollment::Mac { public, wrapped })
        }
        (false, Some(Enrollment::Mac { public, wrapped })) => {
            let mut nonce = [0; 32];
            getrandom::fill(&mut nonce).map_err(|_| StoreError::Presence)?;
            let (_, _, sig) = invoke(&wrapped, &nonce)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
                .verify(&nonce, &sig)
                .map_err(|_| StoreError::Presence)?;
            fs::remove_dir_all(directory(db))?;
            Ok(())
        }
        _ => Err(
            io::Error::other("check gate enrollment first, existing keys cannot be replaced")
                .into(),
        ),
    }
}

pub(crate) fn sign(db: &Path, gate: &GateRow) -> Result<(), StoreError> {
    match load(db)? {
        None => Ok(()),
        Some(Enrollment::Mac { wrapped, .. }) => {
            let (_, _, sig) = invoke(&wrapped, &challenge(gate, &[], 0))?;
            save(db, gate, &Proof::Mac(sig))
        }
        Some(Enrollment::Hub { .. }) => Err(StoreError::Presence),
    }
}

/// Signs a browser approval's `challenge` for [`check_browser`], replacing a proof never used.
pub(crate) fn sign_browser(
    db: &Path,
    request_id: uuid::Uuid,
    challenge: &[u8; 32],
) -> Result<(), StoreError> {
    match load(db)? {
        None => Ok(()),
        Some(Enrollment::Mac { wrapped, .. }) => {
            let (_, _, sig) = invoke(&wrapped, challenge)?;
            let path = directory(db).join(request_id.to_string());
            match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
            write(&path, &Proof::Mac(sig))
        }
        Some(Enrollment::Hub { .. }) => Err(StoreError::Presence),
    }
}

pub(crate) type Signed = (Vec<u8>, Vec<u8>, Vec<u8>);

#[cfg(not(target_os = "macos"))]
fn invoke(_: &[u8], _: &[u8]) -> Result<Signed, StoreError> {
    Err(io::Error::other("local enrollment requires macOS with a Secure Enclave").into())
}

#[cfg(target_os = "macos")]
fn invoke(wrapped: &[u8], message: &[u8]) -> Result<Signed, StoreError> {
    run_enclave_script(include_str!("enclave.swift"), wrapped, message)?.ok_or_else(|| {
        io::Error::other(
            "Secure Enclave verification failed. Check Touch ID and the Xcode Command Line Tools.",
        )
        .into()
    })
}

/// Runs a CryptoKit helper script that reads a base64 wrapped key (empty to
/// create one) and a base64 message on stdin, and prints the base64 public
/// key, wrapped key and signature. `None` when the helper exits non-zero.
#[cfg(target_os = "macos")]
pub(crate) fn run_enclave_script(
    script: &str,
    wrapped: &[u8],
    message: &[u8],
) -> io::Result<Option<Signed>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::process::Stdio;
    let mut child =
        crate::process::scrubbed_command("/usr/bin/swift", std::iter::empty::<(&str, &str)>())
            .map_err(io::Error::other)?
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["-e", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("Secure Enclave helper has no stdin"))?;
    writeln!(input, "{}", STANDARD.encode(wrapped))?;
    writeln!(input, "{}", STANDARD.encode(message))?;
    drop(input);
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let mut lines = output.stdout.split(|b| *b == b'\n');
    let mut next = || {
        lines
            .next()
            .and_then(|line| STANDARD.decode(line).ok())
            .ok_or_else(|| io::Error::other("malformed Secure Enclave helper output"))
    };
    Ok(Some((next()?, next()?, next()?)))
}
