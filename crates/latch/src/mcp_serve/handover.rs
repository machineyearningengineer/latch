//! Switches a running `mcp serve` to a newly installed build, between requests.
//!
//! The process execs the new build on the same stdin and stdout, so its client stays connected.
//! What the new build must know goes through a pipe that only this process holds: the session's
//! key and lease never reach the disk, the environment or the arguments.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use latch_kernel::brand;
use rustix::io::{FdFlags, fcntl_setfd, ioctl_fionbio};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::admission::Admission;
use super::catalog::Seen;
use super::surface::Surface;
use crate::daemon::session_client::HeldSession;
use crate::daemon::update::{Approved, Watch};

/// The form of [`State`]. A build only takes over from one that writes the form it reads.
pub(crate) const STATE_FORM: u16 = 2;

/// Longest state a new build reads.
const MAX_STATE: u64 = 1 << 20;

/// What one build tells the next.
#[derive(Serialize, Deserialize)]
pub(super) struct State {
    /// `None` with a daemon that predates sessions.
    pub(super) session: Option<HeldSession>,
    /// The client opened with `initialize`.
    pub(super) legacy_session: bool,
    /// The routes and blocks this client was started with. They are not worked out again: a
    /// changed config or repo manifest applies to new sessions only.
    pub(super) servers: Option<Vec<String>>,
    pub(super) blocked: Vec<String>,
    pub(super) surface: Surface,
    /// Whether the catalog the client was shown is the compact one. `None` if it saw none.
    pub(super) compact: Option<bool>,
    /// The tool definitions the client has read.
    pub(super) seen: Seen,
}

fn state_env() -> String {
    format!("{}_SERVE_STATE_FD", brand::APP_NAME.to_ascii_uppercase())
}

impl State {
    /// What the build this process ran before left, if it ran one.
    pub(super) fn take() -> Result<Option<Self>, String> {
        let Some(fd) = std::env::var_os(state_env()) else {
            return Ok(None);
        };
        let lost = |why: String| format!("the previous build's session could not be read: {why}");
        let fd = fd
            .to_str()
            .and_then(|fd| fd.parse().ok())
            .ok_or_else(|| lost("not a descriptor".to_owned()))?;
        let mut raw = Zeroizing::new(Vec::new());
        latch_disclaim::inherited_fd(fd)
            .and_then(|pipe| {
                std::fs::File::from(pipe)
                    .take(MAX_STATE)
                    .read_to_end(&mut raw)
            })
            .map_err(|e| lost(e.to_string()))?;
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| lost(e.to_string()))
    }

    /// Runs the new build in this process. Returns only if it could not.
    pub(super) fn exec(&self, build: &Approved) -> Result<std::convert::Infallible, String> {
        if !build.still_there() {
            return Err("the installed build changed again".to_owned());
        }
        let failed = |e: std::io::Error| e.to_string();
        let raw = Zeroizing::new(serde_json::to_vec(self).map_err(|e| e.to_string())?);
        let (state, mut into) = std::io::pipe().map_err(failed)?;
        // Nobody reads until the new build runs, so all of it must fit.
        ioctl_fionbio(&into, true).map_err(|e| failed(e.into()))?;
        into.write_all(&raw)
            .map_err(|e| format!("the session's state does not fit: {e}"))?;
        drop(into);
        fcntl_setfd(&state, FdFlags::empty()).map_err(|e| failed(e.into()))?;
        let fd = state.as_raw_fd().to_string();
        let err = crate::process::exec_next_build(&build.path, (&state_env(), &fd));
        // `state` closes here, and its descriptor with it.
        Err(failed(err))
    }
}

/// Waits for a newly installed build and a moment to switch to it.
pub(super) struct Handover {
    build: watch::Receiver<Option<Approved>>,
    not_before: Instant,
    /// Zero until a switch has failed.
    retry_in: Duration,
}

const RETRY: Duration = Duration::from_secs(60);
const RETRY_MOST: Duration = Duration::from_secs(15 * 60);

impl Handover {
    /// Watches for a new build. One is never offered where `possible` is false.
    pub(super) fn watch(possible: bool) -> Self {
        let (tx, build) = watch::channel(None);
        if let Some(mut watch) = possible
            .then(|| Watch::new(|build| build.takes_serve_state()))
            .flatten()
        {
            tokio::spawn(async move {
                loop {
                    let next = tokio::select! {
                        next = watch.next() => next,
                        () = tx.closed() => return,
                    };
                    let _ = tx.send(Some(next));
                }
            });
        }
        Self {
            build,
            not_before: Instant::now(),
            retry_in: Duration::ZERO,
        }
    }

    /// The new build, once it is installed and no request is in flight.
    pub(super) async fn ready(&mut self, admission: &Admission) -> Approved {
        tokio::time::sleep_until(self.not_before.into()).await;
        let build = match self.build.wait_for(Option::is_some).await {
            Ok(build) => build.clone(),
            Err(_) => None,
        };
        let Some(build) = build else {
            return std::future::pending().await;
        };
        admission.quiet(true).await;
        build
    }

    /// Not again for `wait`.
    pub(super) fn postpone(&mut self, wait: Duration) {
        self.not_before = Instant::now() + wait;
    }

    /// Not again for a while, longer each time: every try ends the client's event streams. Says
    /// why once.
    pub(super) fn failed(&mut self, why: &str) {
        if self.retry_in.is_zero() {
            eprintln!("latch: still on the build it started with: {why}");
            self.retry_in = RETRY;
        }
        self.postpone(self.retry_in);
        self.retry_in = (self.retry_in * 2).min(RETRY_MOST);
    }
}
