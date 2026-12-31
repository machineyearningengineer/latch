//! Local daemon holding split `0600` Unix sockets (`ctl.sock` / `data.sock`) and authenticated HTTP/2 proxy.

mod data;
pub mod inbox;
pub mod ipc;
pub mod service;
pub(crate) mod session;
pub mod session_client;
mod session_writer;
pub mod update;

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use latch_kernel::{RouteKey, brand};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

pub use service::{render_hub_systemd_unit, render_launch_agent_plist, render_systemd_user_unit};

use crate::browser::provider::ProviderKey;
use crate::browser::sockets;
use crate::config::StatePaths;
use crate::custody::crypto::load_or_create_master_key;
use crate::daemon::ipc::{CtlRequest, CtlResponse, DataRequest};
use crate::gate::parse_gate_id;
use crate::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use crate::pipe::mcp::McpRouter;
use crate::run::build_http_policy;
use crate::store::Store;

/// Runs the local daemon until shutdown is requested via `ctl.sock` or `SIGINT`/`SIGTERM`.
pub async fn run_daemon(paths: StatePaths) -> Result<(), String> {
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    hold_daemon_lock(&paths.root)?;
    // Keep ownership even if a replacement disappears after draining. Reopen
    // the listeners with the loaded image, without trusting a different file.
    while let Some(next) = serve(&paths).await? {
        if let Err(err) = next.exec() {
            eprintln!("{err}. Resuming the running Latch build.");
        }
    }
    Ok(())
}

async fn serve(paths: &StatePaths) -> Result<Option<update::Replacement>, String> {
    // A handover that failed left refreshes closed; this serving opens them again.
    crate::custody::refresh::reopen_refreshes();
    let master_key = load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
        .map_err(|e| e.to_string())?;
    // Kept open while the daemon serves: closing a store's last connection syncs it to disk with
    // every other opener locked out, and a slow disk can outlast how long they wait.
    let store = Store::open_at_daemon_start(&paths.db_file).map_err(|e| e.to_string())?;
    store
        .verify_or_seed_master_key(&master_key)
        .map_err(|e| e.to_string())?;
    let http_state = HttpProxyState::new(paths.clone(), master_key.clone())?;
    http_state.gates.note_server(std::process::id());
    let provider = ProviderKey::from_master(&master_key);
    let provider_key = provider.public();
    let router = McpRouter::new_with_gates(paths.clone(), master_key, http_state.gates.clone())
        .map_err(|e| e.to_string())?;
    router.resume_tasks().map_err(|e| e.to_string())?;

    let ctl_listener = bind_private_socket(&paths.ctl_sock)?;
    let data_listener = bind_private_socket(&paths.data_sock)?;
    let browser_socks = sockets::Sockets::bind(paths);
    let owned_sockets = [
        (&paths.ctl_sock, socket_identity(&paths.ctl_sock)),
        (&paths.data_sock, socket_identity(&paths.data_sock)),
        (&paths.lease_sock, socket_identity(&paths.lease_sock)),
        (&paths.provider_sock, socket_identity(&paths.provider_sock)),
    ];

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Bind optional authenticated loopback HTTP/2 proxy (`127.0.0.1:4731`, overridable via LATCH_HTTP_PORT).
    let http_port = resolve_http_port();
    let (http_addr_str, http_task) = if http_port > 0 {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), http_port);
        match bind_http_proxy(addr, Arc::clone(&http_state), shutdown_rx.clone()).await {
            Ok((bound, handle)) => (Some(bound.to_string()), Some(handle)),
            Err(_) => {
                // Fall back to ephemeral loopback port if 4731 is occupied by another instance.
                let ephem = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
                let (bound, handle) =
                    bind_http_proxy(ephem, Arc::clone(&http_state), shutdown_rx.clone()).await?;
                (Some(bound.to_string()), Some(handle))
            }
        }
    } else {
        let ephem = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let (bound, handle) =
            bind_http_proxy(ephem, Arc::clone(&http_state), shutdown_rx.clone()).await?;
        (Some(bound.to_string()), Some(handle))
    };

    // Held for each reply due, so a daemon being replaced writes them all first.
    let replies: Arc<tokio::sync::RwLock<()>> = Arc::default();
    let (stop, held) = (shutdown_rx.clone(), Arc::clone(&replies));
    let seam_task = tokio::spawn(browser_socks.serve(
        provider,
        paths.db_file.clone(),
        http_state.gates.clone(),
        stop,
        held,
    ));
    let inbox = inbox::Inbox::new(&http_state, provider_key, shutdown_rx.clone());
    let inbox_task = tokio::spawn(Arc::clone(&inbox).serve(Arc::clone(&replies)));
    if let Err(e) = inbox.reload().await {
        eprintln!("warning: {e}");
    }
    let ctl_replies = Arc::clone(&replies);
    let data_replies = Arc::clone(&replies);
    let ctl_router = Arc::clone(&router);
    let ctl_http = Arc::clone(&http_state);
    let ctl_http_addr = http_addr_str.clone();
    let ctl_shutdown = shutdown_tx.clone();
    let mut ctl_rx = shutdown_rx.clone();
    let ctl_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = ctl_rx.changed() => {
                    if *ctl_rx.borrow() {
                        break;
                    }
                }
                accepted = ctl_listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let r = Arc::clone(&ctl_router);
                        let hs = Arc::clone(&ctl_http);
                        let ib = Arc::clone(&inbox);
                        let ha = ctl_http_addr.clone();
                        let tx = ctl_shutdown.clone();
                        let mut stop = ctl_rx.clone();
                        let replying = ctl_replies.clone().try_read_owned();
                        tokio::spawn(async move {
                            let _replying = replying;
                            handle_ctl_conn(stream, r, hs, ib, ha, tx, &mut stop).await;
                        });
                    }
                }
            }
        }
    });

    let data_router = Arc::clone(&router);
    let data_http = Arc::clone(&http_state);
    let data_db = paths.db_file.clone();
    let data_http_addr = http_addr_str;
    let mut data_rx = shutdown_rx.clone();
    let data_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = data_rx.changed() => {
                    if *data_rx.borrow() {
                        break;
                    }
                }
                accepted = data_listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        let r = Arc::clone(&data_router);
                        let hs = Arc::clone(&data_http);
                        let db = data_db.clone();
                        let ha = data_http_addr.clone();
                        let mut stop = data_rx.clone();
                        let replies = Arc::clone(&data_replies);
                        tokio::spawn(async move {
                            let replying = Arc::clone(&replies).try_read_owned();
                            let Some(opening) = hs.admit(&mut stop).await else {
                                refuse_conn(stream, &ipc::restarting()).await;
                                return;
                            };
                            let lock = Arc::clone(&hs.activity);
                            let activity = session::Activity { lock, opening, replies, stop };
                            handle_data_conn(stream, r, hs, db, ha, activity, replying.ok()).await;
                        });
                    }
                }
            }
        }
    });

    let mut replacement = None;
    tokio::select! {
        next = update::when_idle(http_state, &router) => {
            replacement = Some(next);
            let _ = shutdown_tx.send(true);
        }
        _ = tokio::signal::ctrl_c() => {
            let _ = shutdown_tx.send(true);
        }
        _ = wait_sigterm() => {
            let _ = shutdown_tx.send(true);
        }
        _ = wait_hangup() => {
            let _ = shutdown_tx.send(true);
        }
        _ = async {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {}
    }

    let _ = ctl_task.await;
    let _ = data_task.await;
    let _ = seam_task.await;
    let _ = inbox_task.await;
    if let Some(ht) = http_task {
        let _ = ht.await;
    }
    // The daemon is exiting: it sends no further token refresh and stores every one it sent.
    use crate::custody::refresh::{REFRESH_DRAIN, close_refreshes};
    if !close_refreshes(REFRESH_DRAIN).await {
        eprintln!("warning: a token refresh was still running when the daemon stopped");
    }
    router.shutdown().await;
    if replacement.is_some() {
        // The sockets stay, refusing connections: clients take that as a daemon on its way back.
        let _ = tokio::time::timeout(Duration::from_secs(2), replies.write()).await;
    } else {
        for (path, ours) in owned_sockets {
            remove_owned_socket(path, ours);
        }
    }
    Ok(replacement)
}

pub(crate) const DAEMON_LOCK: &str = "daemon.lock";

// A concurrently forked child may briefly hold a duplicate descriptor until
// exec. Release ownership explicitly when the daemon finishes its cleanup.
#[derive(Debug)]
pub(crate) struct DaemonLock(File);
impl Drop for DaemonLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Takes the exclusive `daemon.lock` for the daemon's lifetime; a second daemon fails here
/// instead of rebinding the first one's sockets.
pub(crate) fn acquire_daemon_lock(root: &Path) -> Result<DaemonLock, String> {
    let mut lock = acquire_migration_lock(root)?;
    lock.0
        .set_len(0)
        .and_then(|()| write!(lock.0, "{}", std::process::id()))
        .map_err(|e| e.to_string())?;
    Ok(lock)
}

/// Takes `daemon.lock` until the process exits. `run_daemon` returns while its runtime still
/// runs the tasks it spawned, and one of them may yet write to the state directory: a stop, or
/// a new daemon, waits until none can.
fn hold_daemon_lock(root: &Path) -> Result<(), String> {
    // Leaked: dropping it would release it.
    Box::leak(Box::new(acquire_daemon_lock(root)?));
    Ok(())
}

/// Standalone upgrades use the same lock without stamping a daemon PID.
/// This leaves a never-managed Hub eligible for future standalone upgrades.
pub(crate) fn acquire_migration_lock(root: &Path) -> Result<DaemonLock, String> {
    let path = root.join(DAEMON_LOCK);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("failed opening {}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            let pid = running_daemon_pid(root).unwrap_or_default();
            return Err(format!("latch daemon already running (pid {pid})"));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(format!("failed locking {}: {e}", path.display()));
        }
    }
    Ok(DaemonLock(file))
}

/// Returns the pid recorded by the daemon that holds `daemon.lock`, if one is running.
#[must_use]
pub fn running_daemon_pid(root: &Path) -> Option<String> {
    let mut file = File::open(root.join(DAEMON_LOCK)).ok()?;
    match file.try_lock() {
        Ok(()) => {
            // Release the probe even when a concurrent fork inherited its descriptor.
            let _ = file.unlock();
            None
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let mut pid = String::new();
            file.read_to_string(&mut pid).ok()?;
            Some(pid.trim().to_owned())
        }
        Err(std::fs::TryLockError::Error(_)) => None,
    }
}

/// Waits for the daemon to release its lock, as long as a service manager lets it stop, so
/// whatever runs after a stop never races the stopping daemon's tasks. True once it has, also if
/// another daemon holds the lock by then: launchd starts one at once.
pub async fn wait_daemon_exit(root: &Path) -> bool {
    let end = tokio::time::Instant::now() + service::STOP_TIMEOUT;
    let mut stopping = None;
    while tokio::time::Instant::now() < end {
        // One that is just starting has yet to write its PID.
        let pid = match running_daemon_pid(root) {
            None => return true,
            Some(pid) => Some(pid).filter(|pid| !pid.is_empty()),
        };
        if stopping.is_some() && pid.is_some() && pid != stopping {
            return true;
        }
        stopping = stopping.or(pid);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    running_daemon_pid(root).is_none()
}

/// Device and inode of a bound socket path, so an exiting daemon can tell whether it still owns it.
fn socket_identity(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Unlinks `path` only while it is still the socket this daemon bound (`ours`), never another daemon's.
fn remove_owned_socket(path: &Path, ours: Option<(u64, u64)>) {
    if ours.is_some() && socket_identity(path) == ours {
        let _ = std::fs::remove_file(path);
    }
}

fn resolve_http_port() -> u16 {
    let key = format!("{}_HTTP_PORT", brand::APP_NAME.to_ascii_uppercase());
    std::env::var(&key)
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(brand::LOOPBACK_PORT)
}

async fn handle_ctl_conn(
    stream: UnixStream,
    router: Arc<McpRouter>,
    http_state: Arc<HttpProxyState>,
    inbox: Arc<inbox::Inbox>,
    http_addr: Option<String>,
    shutdown_tx: watch::Sender<bool>,
    stop: &mut watch::Receiver<bool>,
) {
    let peer = peer_pid(&stream);
    let mut reader = BufReader::new(stream);
    let Some(line) = first_line(&mut reader, FIRST_LINE_WAIT).await else {
        return;
    };
    let request = serde_json::from_str::<CtlRequest>(line.trim());
    // A revoke or a decision never waits behind an updater that is waiting for the very call it
    // would end. Both are stored, so they hold in the next daemon too.
    let at_once = matches!(
        request,
        Ok(CtlRequest::Revoke { .. }
            | CtlRequest::DecideGate { .. }
            | CtlRequest::AnswerBrowser { .. })
    ) && !*stop.borrow();
    let _active = if at_once {
        None
    } else {
        let Some(active) = http_state.admit(stop).await else {
            let _ = write_json_line(reader.into_inner(), &ipc::ctl_restarting()).await;
            return;
        };
        Some(active)
    };

    let resp = match request {
        Ok(CtlRequest::Ping) => CtlResponse::Pong {
            pid: std::process::id(),
            active_keepalive: router.active_keepalive_count().await,
            version: Some(crate::compat::current_version().to_owned()),
            ipc_protocol: Some(crate::compat::IPC_PROTOCOL_VERSION),
        },
        Ok(CtlRequest::Reload) => {
            let routes = router.reload_config().await;
            let routes = routes.map_err(|e| ("reload_failed", e.to_string()));
            match routes.and(inbox.reload().await.map_err(|e| (inbox::ERROR_CODE, e))) {
                Ok(()) => CtlResponse::Ok {
                    message: "configuration reloaded".to_owned(),
                },
                Err((code, message)) => CtlResponse::Error {
                    code: code.to_owned(),
                    message,
                },
            }
        }
        Ok(CtlRequest::Inbox { request }) => match inbox.ctl(peer, request) {
            Ok(message) => CtlResponse::Ok { message },
            Err(message) => CtlResponse::Error {
                code: inbox::ERROR_CODE.to_owned(),
                message,
            },
        },
        Ok(CtlRequest::Revoke { target }) => {
            if let Ok(lease_uuid) = uuid::Uuid::parse_str(target.trim()) {
                match http_state.revoke_lease(*lease_uuid.as_bytes()) {
                    Ok(cut) => CtlResponse::Ok {
                        message: if cut {
                            format!("revoked lease '{target}'")
                        } else {
                            format!("lease '{target}' not active")
                        },
                    },
                    Err(e) => revoke_failed(&e),
                }
            } else {
                let cut_leases = http_state.revoke_leases_for_route(&target);
                let changed = router.revoke_route(&target).await;
                match (cut_leases, changed) {
                    (Ok(cut_leases), Ok(changed)) => CtlResponse::Ok {
                        message: if cut_leases > 0 || changed {
                            format!("revoked '{target}' ({cut_leases} active lease(s) cut)")
                        } else {
                            format!("no active lease or session for '{target}'")
                        },
                    },
                    (Err(e), _) => revoke_failed(&e),
                    (_, Err(e)) => revoke_failed(&e),
                }
            }
        }
        Ok(CtlRequest::MintLease {
            routes,
            hub_alias,
            budget_micros,
            ttl_ms,
            needs,
            gate_paths,
            blocked_tools,
            allow_unpriced,
            repo_scope,
            repo_budget_micros,
        }) => {
            if let Some(pid) = peer {
                http_state.gates.note_lease_runner(pid);
            }
            let parsed_routes: Result<Vec<RouteKey>, String> = routes
                .iter()
                .map(|r| RouteKey::parse(r).map_err(|e| format!("invalid route '{r}': {e}")))
                .collect();
            match parsed_routes.and_then(|rks| {
                let need_set: BTreeSet<String> = needs.into_iter().collect();
                let policy = build_http_policy(
                    &rks,
                    &gate_paths,
                    &blocked_tools,
                    &need_set,
                    budget_micros,
                    allow_unpriced,
                )?;
                let minted = http_state.mint_lease(MintLeaseRequest {
                    routes: rks,
                    hub_alias,
                    ephemeral_hub_session: None,
                    policy,
                    budget_micros,
                    ttl_ms,
                    needs: need_set,
                    repo_scope_id: repo_scope.map(String::into_bytes),
                    repo_budget_micros,
                    gate_wait_timeout: None,
                })?;
                Ok((minted, http_addr.unwrap_or_default()))
            }) {
                Ok((minted, addr)) => CtlResponse::LeaseMinted {
                    lease_id: uuid::Uuid::from_bytes(minted.lease_id).to_string(),
                    token: minted.token,
                    http_addr: addr,
                },
                Err(e) => CtlResponse::Error {
                    code: "mint_failed".to_owned(),
                    message: e,
                },
            }
        }
        Ok(CtlRequest::CheckOperator) => match http_state.gates.ensure_operator(peer) {
            Ok(()) => CtlResponse::Ok {
                message: String::new(),
            },
            Err(e) => CtlResponse::Error {
                code: "not_operator".into(),
                message: e.to_string(),
            },
        },
        Ok(CtlRequest::DecideGate { gate_id, approve }) => match parse_gate_id(&gate_id) {
            Ok(id) => match (if approve {
                http_state.gates.ensure_operator(peer)
            } else {
                Ok(())
            })
            .and_then(|()| http_state.gates.decide(id, approve, http_state.owner_id))
            {
                Ok(true) => CtlResponse::answered(&gate_id, approve),
                Ok(false) => CtlResponse::Error {
                    code: "gate_not_pending".to_owned(),
                    message: format!("gate '{gate_id}' is not pending or has expired"),
                },
                Err(e) => CtlResponse::gate_error(&e),
            },
            Err(e) => CtlResponse::Error {
                code: "invalid_gate_id".to_owned(),
                message: e.to_string(),
            },
        },
        Ok(CtlRequest::AnswerBrowser {
            request_id,
            approve,
            remember,
        }) => match http_state
            .gates
            .answer_browser(peer, &request_id, approve, remember)
        {
            Ok(()) => CtlResponse::answered(&request_id, approve),
            Err(e) => CtlResponse::gate_error(&e),
        },
        Ok(CtlRequest::Shutdown) => {
            let _ = shutdown_tx.send(true);
            CtlResponse::Ok {
                message: "shutting down".to_owned(),
            }
        }
        Err(e) => CtlResponse::Error {
            code: "bad_request".to_owned(),
            message: format!(
                "daemon {} could not decode control request ({e}); if CLI and daemon versions differ, run: {} up --restart",
                crate::compat::current_version(),
                brand::APP_NAME
            ),
        },
    };

    let _ = write_json_line(reader.into_inner(), &resp).await;
}

fn revoke_failed(e: &dyn std::fmt::Display) -> CtlResponse {
    CtlResponse::Error {
        code: "revoke_failed".to_owned(),
        message: e.to_string(),
    }
}

pub(crate) fn peer_pid(stream: &UnixStream) -> Option<u32> {
    let pid = stream.peer_cred().ok()?.pid()?;
    u32::try_from(pid).ok()
}

async fn handle_data_conn(
    stream: UnixStream,
    router: Arc<McpRouter>,
    http_state: Arc<HttpProxyState>,
    db_path: PathBuf,
    http_addr: Option<String>,
    activity: session::Activity,
    replying: Option<tokio::sync::OwnedRwLockReadGuard<()>>,
) {
    let peer = peer_pid(&stream);
    let mut reader = BufReader::new(stream);
    let Some(line) = first_line(&mut reader, FIRST_LINE_WAIT).await else {
        return;
    };

    let request = serde_json::from_str::<DataRequest>(line.trim());
    let ctx = Arc::new(data::DataCtx {
        router,
        http_state,
        db_path,
        http_addr,
        peer,
    });
    if let Ok(DataRequest::OpenSession(opening)) = request {
        let router = Arc::clone(&ctx.router);
        // From here each of the session's requests holds its own.
        drop(replying);
        session::serve(reader, opening, router, activity, move |req, grant| {
            let ctx = Arc::clone(&ctx);
            async move { data::answer(Ok(req), &ctx, Some(&grant)).await }
        })
        .await;
        return;
    }
    let answer = data::answer(request, &ctx, None);
    let (resp, stream) = if ipc::asked_for_beats(&line) {
        session::beating(reader.into_inner(), answer).await
    } else {
        (answer.await, Some(reader.into_inner()))
    };
    if let Some(stream) = stream {
        let _ = write_json_line(stream, &resp).await;
    }
    drop((activity, replying));
}

/// The request on a new connection. One that sends none is closed, so it cannot keep the daemon
/// from being replaced.
async fn first_line(reader: &mut BufReader<UnixStream>, wait: Duration) -> Option<String> {
    let mut line = String::new();
    let read = tokio::time::timeout(wait, reader.read_line(&mut line)).await;
    matches!(read, Ok(Ok(n)) if n > 0).then_some(line)
}

const FIRST_LINE_WAIT: Duration = Duration::from_secs(30);

/// Tells a client that connected as the daemon stopped that its request did not run.
async fn refuse_conn<T: Serialize>(stream: UnixStream, refusal: &T) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    // Read first: closing with the request unread would reset the connection.
    let _ = tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line)).await;
    let _ = write_json_line(reader.into_inner(), refusal).await;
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

async fn write_json_line<T: Serialize>(mut stream: UnixStream, msg: &T) -> std::io::Result<()> {
    let mut out = serde_json::to_string(msg).unwrap_or_default();
    out.push('\n');
    stream.write_all(out.as_bytes()).await?;
    stream.flush().await
}

#[cfg(unix)]
async fn wait_sigterm() {
    if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        let _ = sig.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

/// Waits for the terminal of `latch up --foreground` to close. The stdio servers do not hear of
/// it: each is in a process group of its own.
#[cfg(unix)]
async fn wait_hangup() {
    use std::io::IsTerminal;
    use tokio::signal::unix::{SignalKind, signal};
    if std::io::stderr().is_terminal()
        && let Ok(mut sig) = signal(SignalKind::hangup())
    {
        let _ = sig.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn wait_sigterm() {
    std::future::pending::<()>().await;
}

#[cfg(not(unix))]
async fn wait_hangup() {
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("latch-daemon-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn second_daemon_refuses_while_first_holds_lock() {
        let root = temp_dir("lock");
        let first = acquire_daemon_lock(&root).expect("first daemon takes the lock");
        let err = acquire_daemon_lock(&root).expect_err("second daemon must refuse");
        assert_eq!(
            err,
            format!("latch daemon already running (pid {})", std::process::id())
        );
        assert!(running_daemon_pid(&root).is_some());
        drop(first);
        assert!(running_daemon_pid(&root).is_none());
        acquire_daemon_lock(&root).expect("lock is free after the first daemon exits");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A daemon that is storing a refreshed login takes up to `REFRESH_DRAIN` to stop.
    #[tokio::test(start_paused = true)]
    async fn a_daemon_that_is_storing_a_login_is_waited_for() {
        let root = temp_dir("drain");
        let lock = acquire_daemon_lock(&root).expect("the daemon takes the lock");
        tokio::spawn(async move {
            tokio::time::sleep(crate::custody::refresh::REFRESH_DRAIN).await;
            drop(lock);
        });
        assert!(wait_daemon_exit(&root).await);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// launchd starts another one as soon as the daemon has stopped, and may be quicker than a look
    /// at the lock.
    #[tokio::test(start_paused = true)]
    async fn a_daemon_that_was_replaced_is_not_waited_for() {
        let root = temp_dir("next");
        let _lock = acquire_daemon_lock(&root).expect("the daemon takes the lock");
        let pid_file = root.join(DAEMON_LOCK);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            // The next one has the lock, and has yet to write its PID.
            std::fs::write(&pid_file, "").unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            std::fs::write(&pid_file, "1").unwrap();
        });
        let start = tokio::time::Instant::now();
        assert!(wait_daemon_exit(&root).await);
        assert!(start.elapsed().as_secs() < 8, "{:?}", start.elapsed());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `run_daemon` returns before the tasks it spawned are gone, so its lock outlives the call.
    #[test]
    fn a_daemons_lock_is_held_until_its_process_exits() {
        let root = temp_dir("held-lock");
        hold_daemon_lock(&root).expect("the daemon takes the lock");
        assert!(running_daemon_pid(&root).is_some());
        acquire_daemon_lock(&root).expect_err("the process still runs");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn exiting_daemon_keeps_a_socket_it_no_longer_owns() {
        let root = temp_dir("sock");
        let path = root.join("ctl.sock");
        let old = bind_private_socket(&path).unwrap();
        let old_id = socket_identity(&path);
        let successor = bind_private_socket(&path).unwrap();
        let successor_id = socket_identity(&path);
        assert_ne!(old_id, successor_id);

        remove_owned_socket(&path, old_id);
        assert!(
            path.exists(),
            "a daemon must not unlink another daemon's socket"
        );

        remove_owned_socket(&path, successor_id);
        assert!(!path.exists());
        drop((old, successor));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A connection that sends no request is closed, so it cannot keep an update waiting.
    #[tokio::test]
    async fn a_silent_connection_is_closed() {
        let (_client, server) = UnixStream::pair().unwrap();
        let mut reader = BufReader::new(server);
        assert_eq!(
            first_line(&mut reader, Duration::from_millis(50)).await,
            None
        );
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(b"{}\n").await.unwrap();
        let mut reader = BufReader::new(server);
        let line = first_line(&mut reader, Duration::from_secs(5)).await;
        assert_eq!(line.as_deref(), Some("{}\n"));
    }
}
