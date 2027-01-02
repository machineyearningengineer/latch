//! This machine's side of the connection to home.
//!
//! What speaks to a daemon here speaks to a socket; this one leads to home's. Every connection
//! to it is carried over one `ssh`, started when first needed and again after it dropped. If home
//! can't be reached, a connection is answered with an error that names it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::ssh::{self, By, Role};
use crate::config::{Own, StatePaths, UserConfig};
use crate::daemon::ipc::DataResponse;
use crate::daemon::remote::learn;
use crate::store::home::{self, CODE, Home};

/// Most bytes of one connection in a frame.
pub(super) const CHUNK: usize = 32 * 1024;
/// Frames waiting for one connection or for `ssh`.
pub(super) const QUEUE: usize = 64;
/// Longest a connection takes to be open at home's daemon. Nothing was asked of it before.
const OPEN: Duration = Duration::from_secs(30);
/// Longest one connection that nobody reads holds up the others.
const UNREAD: Duration = Duration::from_secs(30);
/// How long a failure to reach home answers later calls too.
const STILL_DOWN: Duration = Duration::from_secs(3);

/// One step of one connection.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Frame {
    Data(Vec<u8>),
    /// The connection ended.
    Closed,
    /// Home could not take the connection, for this reason.
    Refused(String),
    /// A new connection.
    Open,
    /// Home's daemon has it.
    Opened,
}

/// Writes `frame` of connection `id`: a kind, the ID and a length, then the bytes.
pub(super) async fn write_frame(
    out: &mut (impl AsyncWrite + Unpin),
    id: u32,
    frame: &Frame,
) -> std::io::Result<()> {
    let (kind, body): (u8, &[u8]) = match frame {
        Frame::Data(bytes) => (0, bytes),
        Frame::Closed => (1, &[]),
        Frame::Refused(why) => (2, why.as_bytes()),
        Frame::Open => (3, &[]),
        Frame::Opened => (4, &[]),
    };
    let body = body.get(..body.len().min(CHUNK)).unwrap_or_default();
    let mut bytes = Vec::with_capacity(9 + body.len());
    bytes.push(kind);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes());
    bytes.extend_from_slice(body);
    out.write_all(&bytes).await?;
    out.flush().await
}

/// The next frame. None at the end, or if it is not one.
pub(super) async fn read_frame(input: &mut (impl AsyncRead + Unpin)) -> Option<(u32, Frame)> {
    let kind = input.read_u8().await.ok()?;
    let id = input.read_u32().await.ok()?;
    let len = usize::try_from(input.read_u32().await.ok()?).ok()?;
    if len > CHUNK {
        return None;
    }
    let mut body = vec![0; len];
    input.read_exact(&mut body).await.ok()?;
    let frame = match kind {
        0 => Frame::Data(body),
        1 => Frame::Closed,
        2 => Frame::Refused(String::from_utf8_lossy(&body).into_owned()),
        3 => Frame::Open,
        4 => Frame::Opened,
        _ => return None,
    };
    Some((id, frame))
}

/// The open connections, by ID.
pub(super) type Open = Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>;

pub(super) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Passes `frame` on to its connection, and ends one that is not read.
pub(super) async fn deliver(open: &Open, id: u32, frame: Frame) {
    let conn = lock(open).get(&id).cloned();
    if let Some(conn) = conn
        && tokio::time::timeout(UNREAD, conn.send(frame))
            .await
            .is_err()
    {
        lock(open).remove(&id);
    }
}

/// Carries one connection until either side ends it.
pub(super) async fn carry(
    stream: UnixStream,
    id: u32,
    out: &mpsc::Sender<(u32, Frame)>,
    mut incoming: mpsc::Receiver<Frame>,
) {
    let (mut read, mut write) = stream.into_split();
    let sending = async {
        let mut buf = vec![0; CHUNK];
        loop {
            match read.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    let bytes = buf.get(..n).unwrap_or_default().to_vec();
                    if out.send((id, Frame::Data(bytes))).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    };
    let receiving = async {
        while let Some(Frame::Data(bytes)) = incoming.recv().await {
            if write.write_all(&bytes).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = sending => {}
        () = receiving => {}
    }
    let _ = out.send((id, Frame::Closed)).await;
}

/// A running `ssh` to home.
struct Live {
    out: mpsc::Sender<(u32, Frame)>,
    open: Open,
    next: u32,
}

struct Shared {
    root: PathBuf,
    /// Home when this started.
    home: Home,
    /// The running `ssh`, or when and why there last was none. Nothing was tried without a time.
    live: AsyncMutex<Result<Live, (Option<Instant>, String)>>,
}

/// The socket that leads to home, while this is kept.
pub(crate) struct Link {
    sock: PathBuf,
    accepting: tokio::task::JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.accepting.abort();
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// Where agents here are answered.
pub(crate) struct Reached {
    /// This machine's, or what leads to the home it was told of.
    pub(crate) paths: StatePaths,
    /// This machine's, if home is another one.
    pub(crate) here: Option<StatePaths>,
    pub(crate) own: Own,
    /// Why home can't be used. Only said if there are routes here that can.
    pub(crate) down: Option<String>,
    _link: Option<Link>,
}

impl Reached {
    /// This machine is home.
    pub(crate) fn here(paths: StatePaths) -> Self {
        Self {
            paths,
            here: None,
            own: Own::default(),
            down: None,
            _link: None,
        }
    }

    /// What a person should know of routes that are missing.
    pub(crate) fn notes(&self) -> Vec<String> {
        let taken = self.own.taken.iter().map(|route| home::taken(route));
        let down = self.down.iter().map(|why| {
            let names = home::names(&self.paths.root).unwrap_or_default();
            let names = Vec::from_iter(names).join(", ");
            format!("{why}. These are at home and missing: {names}")
        });
        taken.chain(down).collect()
    }

    /// Where `route` is used.
    pub(crate) fn at(&self, route: &str) -> Result<&StatePaths, String> {
        match (&self.here, &self.down) {
            (Some(here), _) if self.own.routes.contains(route) => Ok(here),
            (_, Some(why)) => Err(why.clone()),
            _ => Ok(&self.paths),
        }
    }
}

/// Finds where agents here are answered. Connects to home at once, so what stands in the way is
/// said now. That holds up this machine's own routes for a moment only: `route`, or any.
pub(crate) async fn reach(here: StatePaths, route: Option<&str>) -> Result<Reached, String> {
    let Some(home) = home::load(&here.root)? else {
        return Ok(Reached::here(here));
    };
    let (paths, link) = listen(&here, home)?;
    let own = || {
        let config = UserConfig::load(&here.config_file).map_err(|e| e.to_string())?;
        let own = config.own(&here.root, &here.db_file);
        own.map_err(|e| e.to_string())
    };
    let before = own().unwrap_or_default().routes;
    let quick = route.map_or(!before.is_empty(), |route| before.contains(route));
    let down = learn(&paths, quick).await.err();
    let own =
        own().inspect_err(|why| eprintln!("latch: this machine's own routes can't be used: {why}"));
    let own = own.unwrap_or_default();
    if own.routes.is_empty()
        && let Some(why) = down
    {
        return Err(why);
    }
    Ok(Reached {
        paths,
        here: Some(here),
        own,
        down,
        _link: Some(link),
    })
}

/// A socket that leads to `home`, and the paths with it.
fn listen(paths: &StatePaths, home: Home) -> Result<(StatePaths, Link), String> {
    let dir = paths.root.join(home::LINKS);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    sweep(&dir);
    let sock = dir.join(format!("{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)
        .map_err(|e| format!("cannot listen on {}: {e}", sock.display()))?;
    let shared = Arc::new(Shared {
        root: paths.root.clone(),
        home,
        live: AsyncMutex::new(Err((None, String::new()))),
    });
    let accepting = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(one(stream, Arc::clone(&shared)));
        }
    });
    let link = Link {
        sock: sock.clone(),
        accepting,
    };
    let paths = StatePaths {
        data_sock: sock,
        ..paths.clone()
    };
    Ok((paths, link))
}

/// Removes sockets whose process is gone.
fn sweep(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let pid = path.file_stem().and_then(|s| s.to_str()?.parse().ok());
        if pid.is_some_and(|pid| !crate::process::lives(pid)) {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn one(stream: UnixStream, shared: Arc<Shared>) {
    let opened = tokio::time::timeout(OPEN, connection(&shared)).await;
    let opened = opened.unwrap_or_else(|_| {
        let seconds = OPEN.as_secs();
        Err(format!(
            "home {}: no answer in {seconds} seconds",
            shared.home.name()
        ))
    });
    let why = match opened {
        Ok(Connection {
            id,
            out,
            open,
            incoming,
        }) => {
            carry(stream, id, &out, incoming).await;
            drop(open);
            return;
        }
        Err(why) => why,
    };
    // The request is read first, so that whoever wrote it reads the answer.
    let mut stream = BufReader::new(stream);
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.fill_buf()).await;
    let error = DataResponse::Error {
        code: CODE.to_owned(),
        message: why,
    };
    if let Ok(mut line) = serde_json::to_vec(&error) {
        line.push(b'\n');
        let _ = stream.write_all(&line).await;
    }
}

struct Connection {
    id: u32,
    out: mpsc::Sender<(u32, Frame)>,
    open: Entry,
    incoming: mpsc::Receiver<Frame>,
}

/// A connection's place among the open ones, which it loses when this is dropped.
struct Entry(Open, u32);

impl Drop for Entry {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

/// A new connection to home's daemon, over the running `ssh` or a new one.
async fn connection(shared: &Shared) -> Result<Connection, String> {
    if home::load(&shared.root)?.as_ref() != Some(&shared.home) {
        return Err("home was changed since this agent started. Restart it".to_owned());
    }
    let (id, out, open, mut incoming) = {
        let mut live = shared.live.lock().await;
        let usable = match &*live {
            Ok(live) => !live.out.is_closed(),
            Err((Some(at), why)) if at.elapsed() < STILL_DOWN => return Err(why.clone()),
            Err(_) => false,
        };
        if !usable {
            *live = connect(&shared.root, &shared.home)
                .await
                .map_err(|why| (Some(Instant::now()), why));
        }
        let live = match &mut *live {
            Ok(live) => live,
            Err((_, why)) => return Err(why.clone()),
        };
        let (tx, rx) = mpsc::channel(QUEUE);
        live.next += 1;
        lock(&live.open).insert(live.next, tx);
        let open = Entry(Arc::clone(&live.open), live.next);
        (live.next, live.out.clone(), open, rx)
    };
    let lost = || format!("home {}: the connection was lost", shared.home.name());
    out.send((id, Frame::Open)).await.map_err(|_| lost())?;
    match incoming.recv().await {
        Some(Frame::Opened) => Ok(Connection {
            id,
            out,
            open,
            incoming,
        }),
        Some(Frame::Refused(why)) => Err(format!(
            "home {}: {}",
            shared.home.name(),
            crate::action_card::escape_controls(&why)
        )),
        _ => Err(lost()),
    }
}

async fn connect(root: &Path, home: &Home) -> Result<Live, String> {
    match home {
        Home::At { ssh, machine_id } => start(ssh, machine_id).await,
        Home::Moved { .. } => Err(home::elsewhere(root).unwrap_or_default()),
    }
}

/// Starts `ssh` to home. It must be the machine it was: another one holds other logins.
async fn start(ssh: &str, machine_id: &str) -> Result<Live, String> {
    let remote = ssh::connect(ssh, Role::Serve, By::Agent)
        .await
        .map_err(|why| format!("home is down: {why}"))?;
    if let Some(why) = &remote.hello.refused {
        let why = crate::action_card::escape_controls(why);
        return Err(format!("home {ssh}: {why}"));
    }
    if remote.hello.machine_id != machine_id {
        return Err(format!(
            "{ssh} is not the machine it was. If that is right: {} home {ssh}",
            latch_kernel::brand::APP_NAME
        ));
    }
    let ssh::Remote {
        mut input,
        mut output,
        mut child,
        ..
    } = remote;
    let (out, mut frames) = mpsc::channel::<(u32, Frame)>(QUEUE);
    let open = Open::default();
    let to = Arc::clone(&open);
    tokio::spawn(async move {
        let writing = async {
            while let Some((id, frame)) = frames.recv().await {
                if write_frame(&mut input, id, &frame).await.is_err() {
                    break;
                }
            }
        };
        let reading = async {
            while let Some((id, frame)) = read_frame(&mut output).await {
                deliver(&to, id, frame).await;
            }
        };
        tokio::select! {
            () = writing => {}
            () = reading => {}
        }
        // Closed first, so that no new connection joins ones that are about to end.
        frames.close();
        lock(&to).clear();
        let _ = child.start_kill();
        let _ = child.wait().await;
    });
    Ok(Live { out, open, next: 0 })
}
