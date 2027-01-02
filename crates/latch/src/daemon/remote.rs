//! Connections of agents on other machines, which `latch home serve` passes on.
//!
//! Each says so first. From then on every approval here needs an enrolled key, and the connection
//! may ask only what MCP needs. `latch home off` ends them all.

use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use latch_kernel::brand::APP_NAME;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

use super::ipc::{
    CtlRequest, CtlResponse, DAEMON_RESTARTING_CODE, DataRequest, DataResponse, IpcError,
    daemon_pid, daemon_process_lives, send_ctl,
};
use crate::config::StatePaths;
use crate::custody::oauth::now_unix_ms;
use crate::store::home::{self, Changing};

/// Longest a connection waits for a daemon that is switching builds.
const DAEMON_BACK: Duration = Duration::from_secs(5);
/// Longest a running daemon takes to answer before it counts as stuck.
pub(crate) const ANSWER: Duration = Duration::from_secs(20);
/// Longest home holds up what needs nothing of it.
const QUICK: Duration = Duration::from_secs(3);
const MAX_ANSWER: u64 = 64 * 1024;

/// Counts how often home was withdrawn from the other machines.
static WITHDRAWN: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::Sender::new(0));

/// Ends its connection once home is withdrawn, while it is kept.
pub(super) struct Remote(tokio::task::JoinHandle<()>);

impl Drop for Remote {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Lets in the connection of an agent on another machine. None if home is elsewhere: it was told.
pub(super) async fn admit(reader: &mut BufReader<UnixStream>, db: &Path) -> Option<Remote> {
    let root = db.parent()?.to_owned();
    let shared = tokio::task::spawn_blocking(move || {
        let changing = Changing::take(&root)?;
        changing.share()?;
        // Under the lock: what withdraws it from here on ends this connection.
        Ok(WITHDRAWN.subscribe())
    });
    let shared: Result<_, String> = shared.await.ok()?;
    let (answer, withdrawn) = match shared {
        Ok(withdrawn) => (pong(), Some(withdrawn)),
        Err(message) => (error(message), None),
    };
    let socket = {
        use std::os::fd::AsFd as _;
        let socket = reader.get_ref().as_fd().try_clone_to_owned().ok()?;
        std::os::unix::net::UnixStream::from(socket)
    };
    let mut line = serde_json::to_vec(&answer).ok()?;
    line.push(b'\n');
    reader.get_mut().write_all(&line).await.ok()?;
    let mut withdrawn = withdrawn?;
    Some(Remote(tokio::spawn(async move {
        if withdrawn.changed().await.is_ok() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    })))
}

pub(super) fn pong() -> DataResponse {
    DataResponse::Pong {
        schema: Some(crate::store::schema::SCHEMA_VERSION),
        pid: std::process::id(),
        version: Some(crate::compat::current_version().to_owned()),
        ipc_protocol: Some(crate::compat::IPC_PROTOCOL_VERSION),
        home: true,
    }
}

fn error(message: String) -> DataResponse {
    DataResponse::Error {
        code: home::CODE.to_owned(),
        message,
    }
}

/// `latch home off`, and what it says.
pub(super) fn withdraw(db: &Path) -> Result<String, String> {
    let root = db.parent().ok_or("the state has no directory")?;
    let changing = Changing::take(root)?;
    let said = home::off(&changing, db, now_unix_ms())?;
    WITHDRAWN.send_modify(|times| *times += 1);
    Ok(said)
}

/// Why `request` is not answered here, if it is not. `session` says whether the session it came
/// on, if any, is for this machine's own routes.
pub(super) fn refused(
    db: &Path,
    request: &DataRequest,
    session: Option<bool>,
    remote: bool,
) -> Option<DataResponse> {
    if remote && !remote_may(request) {
        return Some(DataResponse::Error {
            code: "denied".to_owned(),
            message: "not for other machines".to_owned(),
        });
    }
    let why = refuse_agent(db, request, session.is_some())?;
    // The router answers these for this machine's own routes alone.
    let asks_own = matches!(
        request,
        DataRequest::CallTool { .. }
            | DataRequest::StartTask { .. }
            | DataRequest::GetTask { .. }
            | DataRequest::CancelTask { .. }
    );
    if !remote && session.unwrap_or(asks_own) {
        return None;
    }
    // What to do on this machine is no help on that one.
    let why = match db.parent().and_then(home::where_else) {
        Some(moved) if remote => format!("{moved}. Restart this agent"),
        _ => why,
    };
    Some(error(why))
}

/// Why the daemon of `db` does not answer `request`. Listing tools runs none, and is how a move
/// checks what arrived.
pub(super) fn refuse_agent(db: &Path, request: &DataRequest, in_session: bool) -> Option<String> {
    let passive = match request {
        DataRequest::ListRoutes | DataRequest::ListTools { .. } => !in_session,
        DataRequest::Ping | DataRequest::Logs { .. } | DataRequest::Top => true,
        _ => false,
    };
    if passive {
        return None;
    }
    home::refuse(db.parent()?)
}

/// What another machine may ask of the daemon: what MCP needs. Not its logs, which have what the
/// servers wrote, nor what it does for others.
pub(super) fn remote_may(request: &DataRequest) -> bool {
    match request {
        DataRequest::Ping
        | DataRequest::OpenSession(_)
        | DataRequest::ListRoutes
        | DataRequest::ListTools { .. }
        | DataRequest::SearchTools { .. }
        | DataRequest::CallTool { .. }
        | DataRequest::StartTask { .. }
        | DataRequest::GetTask { .. }
        | DataRequest::CancelTask { .. }
        | DataRequest::EvalLuau { .. }
        | DataRequest::ListEvents { .. }
        | DataRequest::PollEvents { .. }
        | DataRequest::StreamEvents { .. } => true,
        DataRequest::Logs { .. } | DataRequest::Top | DataRequest::Remote => false,
    }
}

/// A connection to the daemon of `sock`, as an agent on another machine. An error says what to do
/// about it there.
pub(crate) async fn dial(sock: &Path) -> Result<UnixStream, String> {
    let gone = || format!("its daemon is not running. Run there: {APP_NAME} up");
    let end = tokio::time::Instant::now() + DAEMON_BACK;
    loop {
        match tokio::time::timeout(ANSWER, greet(sock)).await {
            Err(_) => return Err(stuck(sock)),
            Ok(Ok(Some(stream))) => return Ok(stream),
            Ok(Err(why)) => return Err(why),
            Ok(Ok(None)) => {}
        }
        // A daemon keeps its process while it switches builds.
        if !daemon_process_lives(sock) || tokio::time::Instant::now() >= end {
            return Err(gone());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// None if no daemon answers now.
async fn greet(sock: &Path) -> Result<Option<UnixStream>, String> {
    let Ok(mut stream) = UnixStream::connect(sock).await else {
        return Ok(None);
    };
    let mut ask = serde_json::to_vec(&DataRequest::Remote).map_err(|e| e.to_string())?;
    ask.push(b'\n');
    if stream.write_all(&ask).await.is_err() {
        return Ok(None);
    }
    // It says nothing more until it is asked, so no byte of what follows is read here.
    let mut line = Vec::new();
    let mut answer = BufReader::new((&mut stream).take(MAX_ANSWER));
    if !matches!(answer.read_until(b'\n', &mut line).await, Ok(n) if n > 0) {
        return Ok(None);
    }
    match serde_json::from_slice(&line) {
        Ok(DataResponse::Pong { home: true, .. }) => Ok(Some(stream)),
        Ok(DataResponse::Error { code, .. }) if code == DAEMON_RESTARTING_CODE => Ok(None),
        Ok(DataResponse::Error { code, message }) if code == home::CODE => Err(message),
        _ => Err(older()),
    }
}

/// Asks home, which `paths` leads to, for the names of its routes, and keeps them: a route here of
/// the same name is not used. An error is why home can't be used. `quick` is for when the names it
/// said before will do.
pub(crate) async fn learn(paths: &StatePaths, quick: bool) -> Result<(), String> {
    let asked = super::ipc::send_data(&paths.data_sock, &DataRequest::ListRoutes);
    let limit = if quick { QUICK } else { Duration::MAX };
    let said = tokio::time::timeout(limit, asked).await.map_err(|_| {
        let home = home::where_else(&paths.root).unwrap_or_default();
        format!("{home}: no answer in {} seconds", limit.as_secs())
    })?;
    let routes = match said.map_err(|e| e.to_string())? {
        DataResponse::Routes { routes } => routes,
        DataResponse::Error { message, .. } => return Err(message),
        _ => return Err("unexpected daemon response".to_owned()),
    };
    let named = routes.into_iter().map(|r| r.route);
    let names = named.filter(|name| latch_kernel::RouteKey::parse(name).is_ok());
    let names = Some(names.collect());
    if home::names(&paths.root) != names
        && let (Some(at), Some(names)) = (home::load(&paths.root)?, names)
    {
        Changing::take(&paths.root)?.save_names(at.machine_id(), &names)?;
    }
    Ok(())
}

/// What the daemon here says to a request for this machine's own routes. Only an older build, which
/// knows none, answers that home is elsewhere, and to restart the agent does not help then.
pub(crate) fn for_own(said: DataResponse) -> DataResponse {
    match said {
        DataResponse::Error { code, .. } if code == home::CODE => error(format!(
            "the daemon on this machine is an older build, and does not run its own routes while home is elsewhere. Run: {} up --restart",
            latch_kernel::brand::APP_NAME
        )),
        said => said,
    }
}

/// Why the daemon here can't serve. One from before this could be approved by an agent.
pub(crate) async fn ready(paths: &StatePaths) -> Result<(), String> {
    let asked = super::ipc::send_data(&paths.data_sock, &DataRequest::Ping);
    match tokio::time::timeout(ANSWER, asked).await {
        Err(_) => Err(stuck(&paths.data_sock)),
        Ok(Ok(DataResponse::Pong { home: true, .. })) => Ok(()),
        Ok(Ok(_)) => Err(older()),
        Ok(Err(_)) => Err(format!(
            "its daemon is not running. Run there: {APP_NAME} up"
        )),
    }
}

fn older() -> String {
    format!("its daemon is an older build. Run there: {APP_NAME} up --restart")
}

/// `latch up --restart` would wait for it too.
fn stuck(sock: &Path) -> String {
    let Some(pid) = daemon_pid(sock) else {
        return format!("its daemon does not answer. Run there: {APP_NAME} up --restart");
    };
    format!(
        "its daemon (PID {pid}) does not answer. Stop it on its machine with `kill -9 {pid}`, then run there: {APP_NAME} up"
    )
}

/// Asks the daemon here, and does not wait for one that is stuck.
pub(crate) async fn ask(
    paths: &StatePaths,
    request: &CtlRequest,
) -> Result<Result<CtlResponse, IpcError>, String> {
    let asked = tokio::time::timeout(ANSWER, send_ctl(&paths.ctl_sock, request)).await;
    Ok(match asked.map_err(|_| stuck(&paths.data_sock))? {
        // No approval was asked for.
        Ok(CtlResponse::Error { code, .. }) if code == "not_operator" => Ok(CtlResponse::Error {
            code,
            message: "only a person can do this, and this runs beneath an agent".to_owned(),
        }),
        reply => reply,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_for_mcp_is_not_for_other_machines() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let logs = DataRequest::Logs {
            route: "x".into(),
            limit: 1,
        };
        for request in [logs, DataRequest::Top, DataRequest::Remote] {
            assert!(refused(&db, &request, None, true).is_some());
            assert!(refused(&db, &request, Some(true), true).is_some());
            assert!(refused(&db, &request, None, false).is_none());
        }
        let list = DataRequest::ListTools {
            route: "x".into(),
            refresh: false,
        };
        assert!(refused(&db, &list, Some(false), true).is_none());

        // Home is elsewhere, perhaps: only the move's own check is answered.
        std::fs::write(dir.path().join("home.json"), "?").unwrap();
        assert!(refused(&db, &list, Some(false), false).is_some());
        assert!(refused(&db, &list, None, false).is_none());
        // A session for this machine's own routes is the router's to answer, if it is from here.
        assert!(refused(&db, &list, Some(true), false).is_none());
        assert!(refused(&db, &list, Some(true), true).is_some());
    }
}
