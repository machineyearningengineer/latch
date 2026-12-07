//! Safe child-process spawning with scrubbed environment and control-plane lease guard.

use std::ffi::{OsStr, OsString};
use std::process::Command;

use latch_kernel::brand;
use thiserror::Error;

const SAFE_INHERITED_ENV: &[&str] = &["PATH", "HOME", "USER", "LANG", "LC_ALL", "TERM", "TMPDIR"];

/// Errors related to process environment isolation and control-plane separation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProcessError {
    #[error("operator control-plane command refused while lease env '{0}' is set")]
    RefusedInsideLease(&'static str),
    #[error("refused to inject scrubbed environment key '{0}' into child process")]
    ScrubbedEnvKey(String),
}

/// Hard-refuses operator control-plane commands when invoked from inside a lease.
pub fn ensure_not_inside_lease() -> Result<(), ProcessError> {
    if std::env::var_os(brand::LEASE_ENV).is_some() {
        return Err(ProcessError::RefusedInsideLease(brand::LEASE_ENV));
    }
    Ok(())
}

/// Builds a child [`Command`] with a cleared environment, inheriting only a minimal
/// baseline and stripping every key in [`brand::SCRUBBED_ENV_KEYS`].
pub fn scrubbed_command<S, K, V>(
    program: S,
    extra_env: impl IntoIterator<Item = (K, V)>,
) -> Result<Command, ProcessError>
where
    S: AsRef<OsStr>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let mut cmd = Command::new(program);
    cmd.env_clear();

    for &key in SAFE_INHERITED_ENV {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    for (raw_k, raw_v) in extra_env {
        let key: OsString = raw_k.as_ref().to_os_string();
        if let Some(key_str) = key.to_str()
            && brand::SCRUBBED_ENV_KEYS
                .iter()
                .any(|&blocked| blocked.eq_ignore_ascii_case(key_str))
        {
            return Err(ProcessError::ScrubbedEnvKey(key_str.to_owned()));
        }
        cmd.env(key, raw_v);
    }

    for &blocked in brand::SCRUBBED_ENV_KEYS {
        cmd.env_remove(blocked);
    }

    Ok(cmd)
}

/// Builds a child [`Command`] for `latch run` with a cleared environment,
/// injecting ONLY the scoped `LATCH_LEASE` capability token and safe proxy URLs,
/// while strictly stripping `OSC7577_TOKEN` and never inheriting raw secrets.
pub fn scoped_run_command<S, K, V>(
    program: S,
    lease_token: &str,
    extra_env: impl IntoIterator<Item = (K, V)>,
) -> Result<Command, ProcessError>
where
    S: AsRef<OsStr>,
    K: AsRef<OsStr>,
    V: AsRef<OsStr>,
{
    let mut cmd = Command::new(program);
    cmd.env_clear();

    for &key in SAFE_INHERITED_ENV {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    for (raw_k, raw_v) in extra_env {
        let key: OsString = raw_k.as_ref().to_os_string();
        if let Some(key_str) = key.to_str()
            && key_str.eq_ignore_ascii_case(brand::OSC7577_TOKEN_ENV)
        {
            return Err(ProcessError::ScrubbedEnvKey(key_str.to_owned()));
        }
        cmd.env(key, raw_v);
    }

    cmd.env(brand::LEASE_ENV, lease_token);
    cmd.env_remove(brand::OSC7577_TOKEN_ENV);
    Ok(cmd)
}
