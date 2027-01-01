//! Cross-platform `UserPresence` trait and digest-bound single-use `GateBroker`.

use std::collections::BTreeSet;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use latch_kernel::{ApprovalProof, LeaseId, brand};
use thiserror::Error;
use tokio::sync::Notify;

use crate::action_card::{ActionCard, stderr_supports_color};
use crate::browser::card;
use crate::browser::policy::{self, BrowserPolicyError, By};
use crate::custody::oauth::now_unix_ms;
use crate::process::{command_line, descends_from, parent_pid};
use crate::store::m2::GateStatus;
use crate::store::{Store, StoreError};

const DEFAULT_GATE_TTL_MS: i64 = 600_000;

/// How long an MCP tool call waits for an operator to decide its gate.
pub const GATE_WAIT: Duration = Duration::from_secs(600);

/// How often a call waiting for approval tells its agent so, if the agent asked for progress.
const WAITING_STATUS: Duration = Duration::from_secs(10);

/// Errors produced during operator presence verification or gate approval.
#[derive(Debug, Error)]
pub enum GateError {
    #[error("operator approval needs an interactive terminal")]
    CiNonInteractive,
    #[error("operator declined approval")]
    Declined,
    #[error("approval timed out")]
    TimedOut,
    #[error("too many approvals already pending on this route")]
    TooManyPending,
    #[error("gate not found or already decided")]
    NotFound,
    #[error(
        "approval refused: it must come from the operator, not from a process running under a gated agent"
    )]
    NotOperator,
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Cross-platform operator presence verification boundary.
///
/// Abstracts macOS Touch ID / Windows Hello / Linux Polkit locally, TTY
/// confirmation over SSH/headless, inline WebAuthn Passkey on remote Hubs (M4),
/// and fail-closed refusal in CI.
pub trait UserPresence: Send + Sync {
    fn verify_presence(&self, summary: &str) -> Result<(), GateError>;
}

/// Default local operator presence verifier.
///
/// Fails closed in CI and non-interactive pipes; requires interactive TTY confirmation
/// displaying the 4-slot `ActionCard` (`[y]` approve, `[n]` deny, `[d]` raw JSON + digest).
#[derive(Debug, Default)]
pub struct LocalUserPresence;

impl UserPresence for LocalUserPresence {
    fn verify_presence(&self, summary: &str) -> Result<(), GateError> {
        let card = ActionCard::decode_storage(summary);
        self.verify_action_card(&card, None)
    }
}

impl LocalUserPresence {
    /// Interactive `latch`-native gate confirmation supporting `[y]` approve, `[n]` deny,
    /// and `[d]` progressive disclosure of raw JSON + canonical `request_digest`.
    pub fn verify_action_card(
        &self,
        card: &ActionCard,
        request_digest: Option<&[u8; 32]>,
    ) -> Result<(), GateError> {
        if std::env::var_os("CI").is_some() || std::env::var_os("GITHUB_ACTIONS").is_some() {
            return Err(GateError::CiNonInteractive);
        }
        if !std::io::stdin().is_terminal() {
            return Err(GateError::CiNonInteractive);
        }

        let color = stderr_supports_color();
        let mut stderr = std::io::stderr();
        write!(stderr, "{}", card.render_gate_prompt(color))?;
        stderr.flush()?;

        loop {
            write!(stderr, "  > ")?;
            stderr.flush()?;
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line)? == 0 {
                return Err(GateError::Declined);
            }
            match line.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => return Ok(()),
                "d" | "details" => {
                    if let Some(digest) = request_digest {
                        write!(stderr, "{}", card.render_details(digest, color))?;
                    } else if let Some(raw) = &card.raw_detail {
                        writeln!(stderr, "  {raw}")?;
                    } else {
                        writeln!(stderr, "  No additional details recorded")?;
                    }
                    stderr.flush()?;
                }
                _ => return Err(GateError::Declined),
            }
        }
    }
}

/// Live pending gates allowed per route; further gated calls fail until some are decided or expire.
pub const MAX_PENDING_GATES_PER_ROUTE: i64 = 8;

/// Coordinates pending single-use digest-bound gates and live wakeups.
#[derive(Clone)]
pub struct GateBroker {
    db_path: PathBuf,
    notify: Arc<Notify>,
    requesters: Arc<Mutex<Requesters>>,
    /// Gates approved through [`GateBroker::decide`], which its callers reach only after checking
    /// who decides. A durable task consumes only these: an approval written to the store by
    /// anything else (a stopped daemon's CLI fallback, an older daemon) was never checked here.
    checked: Arc<Mutex<BTreeSet<[u8; 16]>>>,
}

/// Processes that asked the daemon for gated access. A gated agent runs beneath them.
#[derive(Default)]
struct Requesters {
    /// `latch run` processes that minted a lease; the agent is their child.
    lease_runners: BTreeSet<u32>,
    /// Processes that called a tool on `data.sock` (`latch mcp serve`); the agent started them.
    tool_callers: BTreeSet<u32>,
    /// The daemon; its children are the upstream servers it runs for agents.
    server: Option<u32>,
    /// Agents whose MCP task waits on a gate. A task outlives its caller and the daemon.
    task_agents: BTreeSet<u32>,
}

/// Programs that only relay a `latch` command line to the binary: shells, npm and npx, and the
/// npm package's `latch.js` shim. The agent is the first process above them.
const LAUNCHERS: &[&str] = &["sh", "bash", "zsh", "dash", "fish", "npm", "npx"];

impl GateBroker {
    #[must_use]
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            notify: Arc::new(Notify::new()),
            requesters: Arc::default(),
            checked: Arc::default(),
        }
    }

    /// Whether a task may wait on its gate for `(lease_id, request_digest)` again: the gate must
    /// exist for this very request, and be pending or approved through this broker. A task never
    /// takes a gate opened for another request, nor an approval no one here checked.
    pub(crate) fn may_resume(
        &self,
        lease_id: [u8; 16],
        request_digest: [u8; 32],
    ) -> Result<bool, GateError> {
        let row = Store::open(&self.db_path)?.get_gate_by_lease_digest(lease_id, request_digest)?;
        Ok(row.is_some_and(|gate| {
            gate.status == GateStatus::Pending as i64
                || (gate.status == GateStatus::Approved as i64 && self.was_checked(gate.id))
        }))
    }

    fn lock_checked(&self) -> std::sync::MutexGuard<'_, BTreeSet<[u8; 16]>> {
        // `decide` keeps it while it stores a decision.
        crate::store::busy::lock(&self.checked)
    }

    fn was_checked(&self, gate_id: [u8; 16]) -> bool {
        self.lock_checked().contains(&gate_id)
    }

    /// Records the process that minted a lease, so its agent cannot approve its own gates.
    pub fn note_lease_runner(&self, pid: u32) {
        self.lock_requesters().lease_runners.insert(pid);
    }

    /// Records the process that called a tool, so the agent that started it cannot approve.
    pub fn note_tool_caller(&self, pid: u32) {
        self.lock_requesters().tool_callers.insert(pid);
    }

    /// The agent that started a tool caller: the first process above its launchers.
    pub(crate) fn agent_of(caller: u32) -> Option<u32> {
        parent_pid(caller).and_then(launch_host)
    }

    /// Records the agent of a durable task, so it cannot approve the task's gate later.
    pub(crate) fn note_task_agent(&self, pid: u32) {
        self.lock_requesters().task_agents.insert(pid);
    }

    /// Records the daemon, so the upstream servers it starts cannot approve.
    pub fn note_server(&self, pid: u32) {
        self.lock_requesters().server = Some(pid);
    }

    /// Accepts an approval only from a peer that is identified and does not run beneath a
    /// gated agent. The agent shares the operator's OS user, so its environment proves nothing.
    pub fn ensure_operator(&self, decider: Option<u32>) -> Result<(), GateError> {
        let roots = self.gated_roots();
        match decider.and_then(|pid| descends_from(pid, &roots)) {
            Some(false) => Ok(()),
            _ => Err(GateError::NotOperator),
        }
    }

    /// Processes beneath which a gated agent may run, forgetting requesters that have exited.
    fn gated_roots(&self) -> BTreeSet<u32> {
        let mut requesters = self.lock_requesters();
        requesters
            .lease_runners
            .retain(|&pid| parent_pid(pid).is_some());
        requesters
            .task_agents
            .retain(|&pid| parent_pid(pid).is_some());
        let mut roots = requesters.lease_runners.clone();
        roots.extend(&requesters.task_agents);
        roots.extend(requesters.server);
        requesters
            .tool_callers
            .retain(|&pid| match parent_pid(pid) {
                Some(parent) => {
                    // An orphaned caller's parent is init; that marks no agent.
                    roots.extend(launch_host(parent));
                    true
                }
                None => false,
            });
        roots
    }

    fn lock_requesters(&self) -> std::sync::MutexGuard<'_, Requesters> {
        self.requesters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// MCP mints one lease per call. Abandon its prompt when a batch or
    /// script drops this future. HTTP retries share gates and must not do this.
    pub(crate) async fn wait_for_mcp_approval(
        &self,
        lease: [u8; 16],
        route: &str,
        digest: [u8; 32],
        summary: &str,
    ) -> Result<ApprovalProof, GateError> {
        struct Pending<'a>(&'a std::path::Path, [u8; 16], [u8; 32]);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if let Err(error) = Store::open(self.0)
                    .and_then(|s| s.expire_mcp_gate(self.1, self.2, now_unix_ms()))
                {
                    tracing::warn!(%error, "could not expire abandoned MCP gate");
                }
            }
        }
        let _pending = Pending(&self.db_path, lease, digest);
        self.wait_for_approval(lease, route, digest, summary, GATE_WAIT)
            .await
    }

    /// Registers a pending gate, or finds the one for `(lease_id, request_digest)`.
    pub(crate) fn open_gate(
        &self,
        lease_id: [u8; 16],
        route: &str,
        request_digest: [u8; 32],
        display_summary: &str,
    ) -> Result<(), GateError> {
        let now_ms = now_unix_ms();
        Store::open(&self.db_path)?
            .create_or_get_gate(
                lease_id,
                route,
                request_digest,
                display_summary,
                now_ms + DEFAULT_GATE_TTL_MS,
                now_ms,
                MAX_PENDING_GATES_PER_ROUTE,
            )?
            .ok_or(GateError::TooManyPending)?;
        Ok(())
    }

    /// Registers a pending gate (or reuses an existing one for `(lease_id, request_digest)`),
    /// then waits until approved/denied or timed out, atomically consuming `status = 1 -> 3`.
    pub async fn wait_for_approval(
        &self,
        lease_id: [u8; 16],
        route: &str,
        request_digest: [u8; 32],
        display_summary: &str,
        wait_timeout: Duration,
    ) -> Result<ApprovalProof, GateError> {
        let request = (lease_id, route, request_digest, display_summary);
        self.wait_on_gate(request, wait_timeout, false).await
    }

    /// As [`Self::wait_for_approval`], consuming only an approval made through
    /// [`Self::decide`]. Any other approval of the gate refuses the wait.
    pub(crate) async fn wait_for_checked_approval(
        &self,
        lease_id: [u8; 16],
        route: &str,
        request_digest: [u8; 32],
        display_summary: &str,
        wait_timeout: Duration,
    ) -> Result<ApprovalProof, GateError> {
        let request = (lease_id, route, request_digest, display_summary);
        self.wait_on_gate(request, wait_timeout, true).await
    }

    async fn wait_on_gate(
        &self,
        (lease_id, route, request_digest, display_summary): ([u8; 16], &str, [u8; 32], &str),
        wait_timeout: Duration,
        checked_only: bool,
    ) -> Result<ApprovalProof, GateError> {
        self.open_gate(lease_id, route, request_digest, display_summary)?;
        let _parked = crate::pipe::mcp::eval::WaitGuard::enter(true);
        let deadline = tokio::time::Instant::now() + wait_timeout;
        // An agent that asked for progress hears that its call waits, and which gate it is.
        let mut tell = tokio::time::Instant::now();
        // Once the wait is over, a waiting note still queued is never written.
        let status = crate::pipe::mcp::progress::Topic::new();
        loop {
            {
                let store = Store::open(&self.db_path)?;
                let now = now_unix_ms();
                if tokio::time::Instant::now() >= tell {
                    tell += WAITING_STATUS;
                    // Only while it still waits: not once decided, nor past its expiry.
                    if let Some(gate) = store
                        .get_gate_by_lease_digest(lease_id, request_digest)?
                        .filter(|g| g.status == GateStatus::Pending as i64 && g.expires_at_ms > now)
                    {
                        status.waiting(&self.db_path, gate.id);
                    }
                }
                // A gate is approved once and keeps its decider: an approval seen here as
                // recorded by `decide` is the one consumed. Until then it is not taken.
                let take = if checked_only {
                    let row = store.get_gate_by_lease_digest(lease_id, request_digest)?;
                    match row.filter(|g| g.status == GateStatus::Approved as i64) {
                        Some(gate) if self.was_checked(gate.id) => true,
                        Some(_) => return Err(GateError::NotOperator),
                        None => false,
                    }
                } else {
                    true
                };
                if take
                    && let Some(gate_id) =
                        store.consume_approved_gate(lease_id, request_digest, now)?
                {
                    self.lock_checked().remove(&gate_id);
                    return Ok(ApprovalProof {
                        gate_id: LeaseId(gate_id),
                        lease_id: LeaseId(lease_id),
                        request_digest,
                    });
                }
                if let Some(row) = store.get_gate_by_lease_digest(lease_id, request_digest)? {
                    if row.status == GateStatus::Denied as i64 {
                        return Err(GateError::Declined);
                    }
                    if row.status == GateStatus::Consumed as i64 {
                        // Already consumed by another caller (replay protection).
                        return Err(GateError::Declined);
                    }
                    if row.expires_at_ms <= now {
                        return Err(GateError::TimedOut);
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(GateError::TimedOut);
            }
            let step = remaining.min(Duration::from_millis(250));
            let _ = tokio::time::timeout(step, self.notify.notified()).await;
        }
    }

    /// Records an operator decision (`approve` / `deny`) and wakes any waiting request.
    pub fn decide(
        &self,
        gate_id: [u8; 16],
        approved: bool,
        decided_by: [u8; 16],
    ) -> Result<bool, GateError> {
        let store = Store::open(&self.db_path)?;
        // Held across the store's decision: a waiter that reads the approved row then asks
        // whether it was checked waits for this record. Recorded only if this decision made it.
        let mut checked = self.lock_checked();
        let changed = store.decide_gate(gate_id, approved, decided_by, now_unix_ms())?;
        if approved && changed {
            checked.insert(gate_id);
        }
        drop(checked);
        if changed {
            self.notify.notify_waiters();
        }
        Ok(changed)
    }

    /// Records a person's answer to browser request `request_id`. As for any gate, an approval is
    /// taken only from the operator, and from an enrolled one only with their signature.
    pub(crate) fn answer_browser(
        &self,
        peer: Option<u32>,
        request_id: &str,
        approve: bool,
        remember: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let store = Store::open(&self.db_path)?;
        store.ensure_browser_tables()?;
        let now = now_unix_ms();
        let mut by = By::Person;
        if approve {
            self.ensure_operator(peer)?;
            let gate = store
                .pending_browser_gate(request_id, now)?
                .ok_or(BrowserPolicyError::AlreadySettled)?;
            let challenge = card::challenge(&gate, remember, &[], 0);
            let id = uuid::Uuid::parse_str(request_id)?;
            if crate::store::presence::check_browser(&self.db_path, id, &challenge)? {
                by = By::Verified;
            }
        }
        policy::answer_by(&store, request_id, approve, remember, by, now)?;
        Ok(())
    }

    /// Wakes waiters after an external SQLite approval (e.g., direct CLI approve).
    pub fn notify_update(&self) {
        self.notify.notify_waiters();
    }
}

/// The first process at or above `pid` that is not a launcher; `None` at init.
fn launch_host(mut pid: u32) -> Option<u32> {
    for _ in 0..64 {
        if pid <= 1 {
            return None;
        }
        match command_line(pid) {
            Some(cmd) if is_launcher(&cmd) => pid = parent_pid(pid)?,
            _ => return Some(pid),
        }
    }
    None
}

/// Whether a command line only relays a `latch` command (see [`LAUNCHERS`]).
fn is_launcher(cmd: &str) -> bool {
    let mut words = cmd
        .split_whitespace()
        .map(|w| w.rsplit('/').next().unwrap_or(w).trim_start_matches('-'));
    let first = words.next().unwrap_or_default();
    // `node /path/to/npx-cli.js ...` or `node /usr/local/bin/latch ...` (the npm shim).
    let prog = if first.starts_with("node") {
        words.next().unwrap_or_default()
    } else {
        first
    };
    let prog = prog.strip_suffix(".js").unwrap_or(prog);
    let prog = prog.strip_suffix("-cli").unwrap_or(prog);
    cmd.contains(brand::APP_NAME) && (prog == brand::APP_NAME || LAUNCHERS.contains(&prog))
}

/// Parses a UUID string (hyphenated or 32-char hex) into a 16-byte gate ID.
pub fn parse_gate_id(raw: &str) -> Result<[u8; 16], GateError> {
    uuid::Uuid::parse_str(raw.trim())
        .map(|u| *u.as_bytes())
        .map_err(|_| GateError::NotFound)
}

/// Formats a 16-byte gate ID as a standard hyphenated UUID string.
#[must_use]
pub fn format_gate_id(id: [u8; 16]) -> String {
    uuid::Uuid::from_bytes(id).to_string()
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    use super::*;

    /// A shell standing in for a gated agent, with two child processes it started.
    struct Agent {
        shell: std::process::Child,
        children: [u32; 2],
    }

    impl Agent {
        fn spawn() -> Self {
            let mut shell = Command::new("/bin/sh")
                .args(["-c", "sleep 30 & echo $!; sleep 30 & echo $!; wait"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut lines = BufReader::new(shell.stdout.take().unwrap()).lines();
            let mut next = || lines.next().unwrap().unwrap().trim().parse().unwrap();
            let children = [next(), next()];
            Self { shell, children }
        }

        fn shell(&self) -> u32 {
            self.shell.id()
        }
    }

    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.shell.kill();
            let _ = self.shell.wait();
            for pid in self.children {
                let _ = Command::new("kill").arg(pid.to_string()).status();
            }
        }
    }

    fn broker() -> GateBroker {
        GateBroker::new(PathBuf::from("/nonexistent/state.db"))
    }

    #[test]
    fn approval_needs_an_identified_operator() {
        let gates = broker();
        assert!(gates.ensure_operator(Some(std::process::id())).is_ok());
        assert!(matches!(
            gates.ensure_operator(None),
            Err(GateError::NotOperator)
        ));
    }

    #[test]
    fn process_under_a_lease_runner_cannot_approve() {
        let agent = Agent::spawn();
        let gates = broker();
        gates.note_lease_runner(agent.shell());

        for pid in [agent.shell(), agent.children[0]] {
            assert!(matches!(
                gates.ensure_operator(Some(pid)),
                Err(GateError::NotOperator)
            ));
        }
        assert!(gates.ensure_operator(Some(std::process::id())).is_ok());
    }

    #[test]
    fn agent_that_started_a_tool_caller_cannot_approve() {
        // The agent starts `latch mcp serve`; its other commands are that server's siblings.
        let agent = Agent::spawn();
        let gates = broker();
        gates.note_tool_caller(agent.children[0]);

        for pid in [agent.shell(), agent.children[1]] {
            assert!(matches!(
                gates.ensure_operator(Some(pid)),
                Err(GateError::NotOperator)
            ));
        }
        assert!(gates.ensure_operator(Some(std::process::id())).is_ok());
    }

    #[test]
    fn upstream_servers_started_by_the_daemon_cannot_approve() {
        let daemon = Agent::spawn();
        let gates = broker();
        gates.note_server(daemon.shell());
        assert!(matches!(
            gates.ensure_operator(Some(daemon.children[0])),
            Err(GateError::NotOperator)
        ));
        assert!(gates.ensure_operator(Some(std::process::id())).is_ok());
    }

    #[test]
    fn launchers_are_the_shells_and_package_runners_that_relay_latch() {
        for relay in [
            "/bin/zsh -c -l source snap.sh && eval 'latch mcp call gmail.send' && pwd -P",
            "bash -c latch mcp serve",
            "node /usr/local/bin/latch mcp serve",
            "node /opt/lib/node_modules/@scope/latch/bin/latch.js mcp serve",
            "npm exec @scope/latch mcp serve",
            "node /opt/lib/node_modules/npm/bin/npx-cli.js -y @scope/latch mcp serve",
            "/bin/sh /tmp/x/latch mcp call mock.ping",
        ] {
            assert!(is_launcher(relay), "{relay}");
        }
        for host in [
            "-zsh",
            "/bin/zsh -c cargo test",
            "claude",
            "node /opt/agent/cli.js --resume",
            "/usr/bin/python3 server.py",
            "tmux new -s latch",
        ] {
            assert!(!is_launcher(host), "{host}");
        }
    }
}
