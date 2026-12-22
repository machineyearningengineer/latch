//! Follow atomic replacements of the installed executable. The package manager
//! chooses the build. The daemon chooses a quiet moment to switch to it.
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedRwLockWriteGuard;

use crate::compat::{IPC_PROTOCOL_VERSION, current_version, parse_semver};
use crate::custody::oauth::now_unix_ms;
use crate::pipe::http_proxy::HttpProxyState;
use crate::process::scrubbed_command;
use crate::store::{Store, schema::SCHEMA_VERSION};

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Build {
    pub version: String,
    pub schema: i64,
    pub ipc: u16,
}

impl Build {
    fn current() -> Self {
        Self {
            version: current_version().into(),
            schema: SCHEMA_VERSION,
            ipc: IPC_PROTOCOL_VERSION,
        }
    }

    fn compatible(&self) -> bool {
        self.ipc == IPC_PROTOCOL_VERSION
            && self.schema >= SCHEMA_VERSION
            && !self.version.contains('-')
            && parse_semver(&self.version)
                .is_some_and(|v| Some(v) >= parse_semver(current_version()))
    }
}

pub(crate) fn print_version(json: bool) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if json {
        let _ = serde_json::to_writer(&mut out, &Build::current());
        let _ = writeln!(out);
    } else {
        let _ = writeln!(
            out,
            "{} {}",
            latch_kernel::brand::APP_NAME,
            current_version()
        );
    }
}

/// Homebrew resolves current_exe into a versioned keg which disappears during
/// cleanup. Only follow the stable opt link if it already identifies this file.
pub(crate) fn install_path(exe: &Path) -> PathBuf {
    if let Some(keg) = exe.ancestors().nth(3)
        && keg.ends_with("Cellar/latch")
        && let Some(prefix) = keg.ancestors().nth(2)
    {
        let opt = prefix.join("opt/latch/bin/latch");
        if opt.canonicalize().is_ok_and(|p| p == exe) {
            return opt;
        }
    }
    exe.to_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity(u64, u64, u32, i64, i64);

fn identity(path: &Path) -> Option<Identity> {
    let m = path.metadata().ok()?;
    if !m.is_file() || m.mode() & 0o6022 != 0 || m.mode() & 0o111 == 0 {
        return None;
    }
    Some(Identity(
        m.dev(),
        m.ino(),
        m.uid(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

// Check both the opt link's parents and the resolved Homebrew keg. Only
// root-owned sticky temporary directories may be world writable.
fn trusted_path(path: &Path, uid: u32) -> bool {
    let Ok(target) = path.canonicalize() else {
        return false;
    };
    [path, &target].into_iter().all(|p| {
        p.ancestors().skip(1).all(|dir| {
            let Ok(m) = dir.metadata() else { return false };
            let sticky = m.uid() == 0 && m.mode() & 0o1000 != 0;
            let admin = cfg!(target_os = "macos") && m.gid() == 80;
            (m.uid() == 0 || m.uid() == uid)
                && (sticky || (m.mode() & 2 == 0 && (m.mode() & 0o020 == 0 || admin)))
        })
    })
}

pub(crate) fn daemon_command(
    path: &Path,
) -> Result<std::process::Command, crate::process::ProcessError> {
    let env = [
        "LATCH_HOME",
        "LATCH_MASTER_KEY_FILE",
        "LATCH_HTTP_PORT",
        "LATCH_AUTO_RESTART",
        "LATCH_LOG_FORMAT",
        "RUST_LOG",
    ]
    .into_iter()
    .filter_map(|name| std::env::var_os(name).map(|v| (name, v)));
    scrubbed_command(path, env)
}

async fn probe(path: &Path) -> Option<Build> {
    let base = scrubbed_command(path, std::iter::empty::<(&str, &str)>()).ok()?;
    let mut cmd = tokio::process::Command::from(base);
    cmd.env_clear()
        .args(["--version", "--json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

pub(super) struct Replacement {
    path: PathBuf,
    id: Identity,
    _idle: OwnedRwLockWriteGuard<()>,
}

impl Replacement {
    pub(super) fn exec(self) -> Result<(), String> {
        if !trusted_path(&self.path, self.id.2) || identity(&self.path) != Some(self.id) {
            return Err("Latch changed again during handover".into());
        }
        let err = daemon_command(&self.path)
            .map_err(|e| e.to_string())?
            .args(["up", "--foreground"])
            .exec();
        Err(format!("could not switch Latch executables: {err}"))
    }
}

/// Longest new requests are held back for the running ones to finish.
const HOLD: Duration = Duration::from_secs(5);

/// How soon to hold them back again when a request ran longer than that. Doubles each time.
const HOLD_EVERY: Duration = Duration::from_secs(60);
const HOLD_EVERY_MOST: Duration = Duration::from_secs(15 * 60);

pub(super) async fn when_idle(
    state: Arc<HttpProxyState>,
    router: &crate::pipe::mcp::McpRouter,
) -> Replacement {
    let Some((path, original)) = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            let path = install_path(&exe);
            identity(&path).map(|id| (path, id))
        })
        .filter(|_| std::env::var_os("LATCH_AUTO_RESTART").as_deref() != Some("0".as_ref()))
    else {
        return std::future::pending().await;
    };
    // A call waiting for a person, or a lease in use, can last for hours. Holding new requests
    // back would not end it.
    let waits_long = || {
        router.parked_eval_vms() > 0
            || router.running_tasks() > 0
            || !state.active_lease_summaries().is_empty()
            || !Store::open(&state.paths.db_file)
                .and_then(|store| store.list_pending_gates(now_unix_ms(), 1))
                .is_ok_and(|gates| gates.is_empty())
    };
    let mut hold_every = HOLD_EVERY;
    let mut hold_at = tokio::time::Instant::now();
    let mut checked: Option<(Identity, bool)> = None;
    let mut retry_at = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(10)).await;
        let Some(id) = identity(&path) else { continue };
        if id == original || id.2 != original.2 {
            continue;
        }
        if checked
            .is_none_or(|(last, ok)| last != id || (!ok && tokio::time::Instant::now() >= retry_at))
        {
            let ok = trusted_path(&path, original.2)
                && probe(&path).await.is_some_and(|build| build.compatible());
            if !ok {
                retry_at = tokio::time::Instant::now() + Duration::from_secs(60);
                if checked.is_none_or(|(last, _)| last != id) {
                    eprintln!("Installed Latch failed update checks. Keeping the running daemon.");
                }
            }
            checked = Some((id, ok));
        }
        if checked != Some((id, true)) {
            continue;
        }
        // Admission and idle check must be indivisible. IPC connections,
        // HTTP bodies and upstream settlement tasks hold the read side.
        if waits_long() {
            continue;
        }
        let idle = match state.activity.clone().try_write_owned() {
            Ok(idle) => idle,
            Err(_) if tokio::time::Instant::now() < hold_at => continue,
            // Busy agents may leave no quiet moment. Asking for the lock holds new requests back
            // while the running ones finish; giving up lets them all go on.
            Err(_) => {
                let whole = state.activity.clone().write_owned();
                let Ok(idle) = tokio::time::timeout(HOLD, whole).await else {
                    hold_at = tokio::time::Instant::now() + hold_every;
                    hold_every = (hold_every * 2).min(HOLD_EVERY_MOST);
                    continue;
                };
                idle
            }
        };
        if !waits_long() && identity(&path) == Some(id) {
            return Replacement {
                path,
                id,
                _idle: idle,
            };
        }
    }
}

/// What the scheduled updater (`scripts/auto-update.py`) last installed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Updates {
    /// It manages the binary: the channel, and the commit an Edge build came from.
    On(String),
    /// It will not touch the binary, and what puts that right.
    Stopped(String),
}

/// Whether the scheduled updater set up under `home` still manages its binary. `None` when none
/// is set up. It stops for good, and says so only in its own log, once another install replaces
/// the binary, so `latch doctor` says it too.
pub(crate) fn scheduled(home: &Path) -> Option<Updates> {
    use sha2::{Digest, Sha256};
    #[derive(serde::Deserialize)]
    struct Channel {
        channel: String,
        binary: String,
    }
    let raw = std::fs::read(home.join(".local/share/latch/channel.json")).ok()?;
    let stopped = |why: String| Some(Updates::Stopped(why));
    let Ok(Channel { channel, binary }) = serde_json::from_slice(&raw) else {
        return stopped("its settings are not readable".into());
    };
    let path = home.join(&binary);
    let Ok(bytes) = std::fs::read(&path) else {
        return stopped(format!("{} is not readable", path.display()));
    };
    let receipt = std::fs::read_to_string(path.with_file_name(".latch-release"));
    let receipt = receipt.unwrap_or_default();
    let mut fields = receipt.split_whitespace();
    let marker = fields.next().unwrap_or_default();
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !fields.any(|known| known == digest) {
        return stopped(format!(
            "another install replaced {}. To keep it and resume updates, run from a Latch checkout: \
             python3 scripts/auto-update.py enable --channel {channel} --adopt --bin {binary}",
            path.display()
        ));
    }
    Some(Updates::On(match marker.strip_prefix("edge:") {
        Some(commit) if commit != "initial" => {
            format!("{channel} ({})", commit.get(..7).unwrap_or(commit))
        }
        _ => channel,
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_replaced_binary_stops_scheduled_updates() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        assert_eq!(scheduled(home), None);
        let settings = home.join(".local/share/latch");
        std::fs::create_dir_all(&settings).unwrap();
        std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        std::fs::write(
            settings.join("channel.json"),
            r#"{"channel":"edge","binary":".cargo/bin/latch"}"#,
        )
        .unwrap();
        let receipt = home.join(".cargo/bin/.latch-release");
        // sha256("abc")
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let commit = "a".repeat(40);
        std::fs::write(home.join(".cargo/bin/latch"), "abc").unwrap();
        for (text, want) in [
            (format!("edge:initial {abc}\n"), "edge"),
            (format!("edge:{commit} {abc}\n"), "edge (aaaaaaa)"),
            // During a swap the receipt covers both files.
            (format!("edge:{commit} new {abc}\n"), "edge (aaaaaaa)"),
        ] {
            std::fs::write(&receipt, text).unwrap();
            assert_eq!(scheduled(home), Some(Updates::On(want.into())));
        }
        std::fs::write(home.join(".cargo/bin/latch"), "another build").unwrap();
        let Some(Updates::Stopped(why)) = scheduled(home) else {
            unreachable!("a replaced binary is reported");
        };
        assert!(why.contains("--channel edge --adopt --bin .cargo/bin/latch"));
    }

    #[test]
    fn require_compatible_successor() {
        let mut build = Build::current();
        assert!(build.compatible());
        build.schema -= 1;
        assert!(!build.compatible());
        build.schema += 1;
        build.ipc += 1;
        assert!(!build.compatible());
        build.ipc -= 1;
        build.version = "0.0.1".into();
        assert!(!build.compatible());
        build.version = "invalid".into();
        assert!(!build.compatible());
    }
}
