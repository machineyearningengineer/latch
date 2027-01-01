//! Safe child-process spawning with scrubbed environment and control-plane lease guard.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::OnceLock;

use latch_kernel::brand;
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use tokio::signal::unix::{Signal, SignalKind, signal};

/// Hidden first argument that turns the `latch` binary into a TCC-disclaiming exec trampoline.
pub const EXEC_DISCLAIMED_ARG: &str = "__exec-disclaimed";

static EXEC_TRAMPOLINE: OnceLock<PathBuf> = OnceLock::new();

/// Called by the `latch` binary (which handles [`EXEC_DISCLAIMED_ARG`]) so [`disclaimed_command`]
/// can route through it. Library embedders that never call this spawn children directly.
pub fn enable_exec_trampoline(latch_binary: PathBuf) {
    let _ = EXEC_TRAMPOLINE.set(latch_binary);
}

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

/// Parent of `pid`, or `None` once the process is gone or cannot be read.
#[must_use]
pub fn parent_pid(pid: u32) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        // The command name may contain spaces or ')', so read the fields after its last ')'.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(')')?
            .1
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = Command::new("/bin/ps")
            .args(["-o", "ppid=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()?.trim().parse().ok()
    }
}

/// Command line of `pid`, its arguments joined by spaces, or `None` once it cannot be read.
#[must_use]
pub fn command_line(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let words: Vec<_> = raw
            .split(|b| *b == 0)
            .filter(|w| !w.is_empty())
            .map(String::from_utf8_lossy)
            .collect();
        Some(words.join(" "))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = Command::new("/bin/ps")
            .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

/// Whether `pid` is one of `roots` or runs beneath one; `None` if its ancestry cannot be read.
#[must_use]
pub fn descends_from(pid: u32, roots: &BTreeSet<u32>) -> Option<bool> {
    let mut current = pid;
    for _ in 0..1024 {
        if roots.contains(&current) {
            return Some(true);
        }
        if current <= 1 {
            return Some(false);
        }
        current = parent_pid(current)?;
    }
    None
}

/// How the wait for a command ended.
pub(crate) enum Ended {
    /// The command ended by itself.
    Command(ExitStatus),
    /// By this signal, which latch must now end by too, so that a script that runs it stops.
    Signal(SignalKind),
}

/// Waits for the command `latch run` started, so that latch can end its lease first whatever
/// signal comes. After Ctrl-C or Ctrl-\\, which reach the command from the terminal, it goes on
/// waiting, as a shell does. SIGTERM and SIGHUP end the wait.
///
/// None is passed on: latch cannot tell one sent to it alone from one the command got as well,
/// and a second one can cut short the command's cleanup.
///
/// For a command that has started: it inherits the signals latch was told to ignore, as by
/// `nohup`, and latch goes on ignoring them.
pub(crate) async fn wait_through_signals(child: &mut Child) -> std::io::Result<Ended> {
    const ENDING: [SignalKind; 4] = [
        SignalKind::terminate(),
        SignalKind::hangup(),
        SignalKind::interrupt(),
        SignalKind::quit(),
    ];
    let [terminate, hangup, interrupt, quit] = ENDING;
    let mut on_terminate = unless_ignored(terminate)?;
    let mut on_hangup = unless_ignored(hangup)?;
    let mut on_interrupt = unless_ignored(interrupt)?;
    let mut on_quit = unless_ignored(quit)?;
    let mut caught = None;
    let status = loop {
        tokio::select! {
            biased;
            () = received(&mut on_terminate) => return Ok(Ended::Signal(terminate)),
            () = received(&mut on_hangup) => return Ok(Ended::Signal(hangup)),
            () = received(&mut on_interrupt) => caught = Some(interrupt),
            () = received(&mut on_quit) => caught = Some(quit),
            status = child.wait() => break status?,
        }
    };
    // The command's death by a signal sent to both can be seen before latch's own signal.
    let died_of = status.signal().map(SignalKind::from_raw);
    let signal = died_of.filter(|kind| ENDING.contains(kind)).or(caught);
    Ok(signal.map_or(Ended::Command(status), Ended::Signal))
}

/// Catches `kind`, unless latch was told to ignore it.
pub(crate) fn unless_ignored(kind: SignalKind) -> std::io::Result<Option<Signal>> {
    if latch_disclaim::is_ignored(kind.as_raw_value()) {
        return Ok(None);
    }
    signal(kind).map(Some)
}

/// Returns when the signal comes: never for one that is ignored.
pub(crate) async fn received(signal: &mut Option<Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

pub(crate) fn peer_pid(stream: &UnixStream) -> Option<u32> {
    let pid = stream.peer_cred().ok()?.pid()?;
    u32::try_from(pid).ok()
}

pub(crate) fn bind_private_socket(path: &Path) -> Result<UnixListener, String> {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| format!("failed binding socket {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed setting 0600 on {}: {e}", path.display()))?;
    }
    Ok(listener)
}

/// Records a local runner without relying on the child's environment.
pub(crate) struct RunnerLock {
    path: PathBuf,
    _lock: std::fs::File,
}

impl RunnerLock {
    pub(crate) fn acquire(dir: &std::path::Path) -> std::io::Result<Self> {
        let path = dir.join(format!("run-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        file.try_lock()?;
        Ok(Self { path, _lock: file })
    }

    pub(crate) fn ensure_operator(dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
        let mut pid = std::process::id();
        for _ in 0..1024 {
            if pid <= 1 {
                return Ok(());
            }
            pid = parent_pid(pid).ok_or("cannot verify operator ancestry")?;
            match std::fs::File::open(dir.join(format!("run-{pid}"))) {
                Ok(file) => match file.try_lock() {
                    Ok(()) => {} // stale marker after a crash
                    Err(std::fs::TryLockError::WouldBlock) => {
                        return Err(
                            "settlement must come from the operator outside latch run".into()
                        );
                    }
                    Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("cannot verify operator ancestry".into())
    }
}

impl Drop for RunnerLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The first file named `program` on `PATH`.
pub(crate) fn find_on_path(program: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
}

/// Whether a page may be opened in the person's browser, not only its link printed. Setting
/// `LATCH_NO_OPEN`, other than to `0`, turns that off.
pub(crate) fn may_open_browser() -> bool {
    std::env::var_os("LATCH_NO_OPEN").is_none_or(|v| v.is_empty() || v == "0")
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

/// Runs this program's next build in this process, with the same arguments. Returns only if it
/// could not. Never for a child: the environment stays whole, `env` added. The next build is to
/// see what this one saw, such as the lease it runs inside, and nothing else comes to see it.
pub(crate) fn exec_next_build(build: &Path, env: (&str, &str)) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    let err = Command::new(build)
        .args(std::env::args_os().skip(1))
        .env(env.0, env.1)
        .exec();
    latch_disclaim::ignore_sigpipe();
    err
}

/// Builds a scrubbed [`Command`] for a long-running third-party child (`stdio` MCP servers).
///
/// On macOS (once [`enable_exec_trampoline`] ran) the child is launched through
/// `latch __exec-disclaimed -- <program> <args>`, which
/// `exec`s the program with `responsibility_spawnattrs_setdisclaim`. TCC then attributes the
/// child's privacy/App Management requests to the child itself instead of blaming `latch`, and
/// grants a user gives `latch` never leak to the MCP servers it hosts. Same PID, pipes and env.
pub fn disclaimed_command(program: &str, args: &[String]) -> Result<Command, ProcessError> {
    if cfg!(target_os = "macos")
        && let Some(exe) = EXEC_TRAMPOLINE.get()
    {
        let mut cmd = scrubbed_command(exe, Vec::<(&str, &str)>::new())?;
        cmd.args([EXEC_DISCLAIMED_ARG, "--", program]).args(args);
        Ok(cmd)
    } else {
        let mut cmd = scrubbed_command(program, Vec::<(&str, &str)>::new())?;
        cmd.args(args);
        Ok(cmd)
    }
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

/// Whether the process runs, or is one we may not ask about.
pub(crate) fn lives(pid: u32) -> bool {
    let pid = i32::try_from(pid).ok();
    pid.and_then(rustix::process::Pid::from_raw)
        .is_some_and(|pid| rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH))
}
