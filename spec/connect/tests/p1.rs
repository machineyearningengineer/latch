//! Replays the P1 revoke model (`spec/p1/p1.qnt`) against latch's own proxy.
//!
//! Each trace starts a fresh laptop proxy (`HttpProxyState`) with one lease
//! on two routes: `stream`, an API-key route to an upstream this driver feeds
//! one chunk at a time, and `s3`, an OIDC route whose token provider (a mock
//! STS) answers only when the trace says so, in front of a mock S3. Each model
//! action is one call below; after each, the fields of `s.latch` are compared
//! with what the client, the upstream, the mocks and latch's own state show.
//!
//! The stream client speaks HTTP/1.1 over a raw socket, so the driver sees
//! what latch has written to the connection (`fwd`) apart from what the
//! client has read of it (`got`).
//!
//! The relay host's half of the model (C5) has no implementation in latch
//! yet (lane D1); its actions are accepted and change nothing here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

#[path = "../../../crates/latch/src/oidc/mock_s3.rs"]
mod mock_s3;
#[path = "../../../crates/latch/src/oidc/mock_sts.rs"]
mod mock_sts;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latch::add::{AddApiKeySpec, add_api_key_route};
use latch::config::StatePaths;
use latch::custody::crypto::MasterKey;
use latch::oidc::{Issuer, IssuerKey, KeyBackend};
use latch::pipe::http_proxy::{HttpProxyState, MintLeaseRequest, bind_http_proxy};
use latch::run::build_http_policy;
use latch_kernel::{RouteKey, brand};
use quint_connect::{Driver, Result, State, Step, quint_run, switch};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

/// How long the driver waits for an effect it expects (a chunk, a provider
/// call, a response). Never reached when latch behaves; a hang fails the
/// trace instead of passing it.
const WAIT: Duration = Duration::from_secs(10);

/// How long the driver watches the client's connection, if it is still
/// open, for a write latch must not make after the revoke.
const GRACE: Duration = Duration::from_millis(300);

/// `s.latch` in the model.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Latch {
    revoked: bool,
    stream: BTreeMap<i64, String>,
    fwd: BTreeMap<i64, i64>,
    got: BTreeMap<i64, i64>,
    closed: BTreeMap<i64, bool>,
    wrote_after_revoke: bool,
    stream_hits: i64,
    exchange: String,
    sts_calls: i64,
    cloud_hits: i64,
}

/// What the upstream does next on one stream, and where it answers with
/// what became of the write.
type Order = (Feed, oneshot::Sender<Sent>);

/// What became of one of the upstream's writes to latch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Latch had not closed the connection, as far as the upstream could
    /// see just before writing, and the socket accepted the frame: the bytes
    /// were on their way to latch. It does not show that latch read them.
    Written,
    /// The socket refused the write.
    Failed,
    /// Latch had closed the connection by the time the upstream checked,
    /// just before writing: the upstream read its end, or a reset. When
    /// latch closed it is not observed.
    Closed,
    /// The upstream's side of the stream had already stopped, after an
    /// earlier write failed.
    Gone,
}

/// What the upstream does next on one stream.
enum Feed {
    Chunk(&'static str),
    End,
}

/// What latch wrote on a stream's connection, in order.
#[derive(Debug, PartialEq, Eq)]
enum Frame {
    Data,
    End,
}

/// One response stream over a raw socket. Bytes read from the socket are
/// what latch wrote; frames are taken off `arrived` only when the trace
/// reads them. Before each step that makes something happen, the driver
/// takes in whatever has already arrived (`drain`), so a frame or a close
/// is never credited to a later step.
struct ClientStream {
    status: String,
    fwd: i64,
    got: i64,
    sock: Option<TcpStream>,
    buf: Vec<u8>,
    arrived: VecDeque<Frame>,
    /// When the driver saw the connection end: EOF, or a reset.
    eof_at: Option<tokio::time::Instant>,
    eof: bool,
    /// Every byte latch has written after the response head, complete
    /// frames or not.
    wire: usize,
    /// `wire` when the lease was revoked.
    wire_at_revoke: Option<usize>,
    /// Latch wrote the end of the response.
    ended: bool,
}

impl ClientStream {
    fn idle() -> Self {
        Self {
            status: "idle".to_owned(),
            fwd: 0,
            got: 0,
            sock: None,
            buf: Vec::new(),
            arrived: VecDeque::new(),
            eof_at: None,
            eof: false,
            wire: 0,
            wire_at_revoke: None,
            ended: false,
        }
    }

    /// Reads from the socket until `done` holds, the connection ends or
    /// `wait` passes; returns whether `done` holds.
    async fn pump(&mut self, wait: Duration, done: impl Fn(&Self) -> bool) -> bool {
        self.pump_until(tokio::time::Instant::now() + wait, done)
            .await
    }

    /// As `pump`, with a deadline shared by several streams.
    async fn pump_until(
        &mut self,
        deadline: tokio::time::Instant,
        done: impl Fn(&Self) -> bool,
    ) -> bool {
        while !done(self) && !self.eof {
            let Some(sock) = self.sock.as_mut() else {
                return false;
            };
            let mut chunk = [0u8; 4096];
            match tokio::time::timeout_at(deadline, sock.read(&mut chunk)).await {
                Err(_) => return false,
                Ok(read) => self.take(read.map(|n| chunk[..n].to_vec())),
            }
        }
        done(self)
    }

    /// Takes in, without waiting, whatever latch has already written. It
    /// asks the socket itself, not tokio's record of its readiness, which
    /// can lag.
    fn drain(&mut self) {
        use std::io::Read;
        while !self.eof {
            let Some(sock) = self.sock.as_ref() else {
                return;
            };
            let mut chunk = [0u8; 4096];
            let raw = socket2::SockRef::from(sock);
            match (&*raw).read(&mut chunk) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
                read => self.take(read.map(|n| chunk[..n].to_vec())),
            }
        }
    }

    /// One read's result: bytes, the end of the connection, or an error that
    /// ends it. Any other error fails the trace.
    fn take(&mut self, read: std::io::Result<Vec<u8>>) {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
        match read {
            Ok(bytes) if bytes.is_empty() => self.close(),
            Ok(bytes) => {
                self.wire += bytes.len();
                self.buf.extend_from_slice(&bytes);
                self.parse();
            }
            Err(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted | BrokenPipe) => {
                self.close();
            }
            Err(e) => panic!("reading latch's response: {e}"),
        }
    }

    fn close(&mut self) {
        self.eof = true;
        self.eof_at = Some(tokio::time::Instant::now());
    }

    /// Moves every complete chunked-encoding frame from `buf` to `arrived`.
    /// The upstream sends only `data` chunks before the revoke, so any other
    /// payload, a second end, or a byte after the end fails the trace.
    fn parse(&mut self) {
        loop {
            if self.buf.is_empty() {
                return;
            }
            assert!(!self.ended, "latch wrote nothing after the response's end");
            let Some(line) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                return;
            };
            let size = std::str::from_utf8(&self.buf[..line])
                .ok()
                .and_then(|h| usize::from_str_radix(h, 16).ok())
                .expect("a chunk size line");
            if self.buf.len() < line + 2 + size + 2 {
                return;
            }
            let payload = &self.buf[line + 2..line + 2 + size];
            assert_eq!(
                &self.buf[line + 2 + size..line + 4 + size],
                b"\r\n",
                "a chunk ends with CRLF"
            );
            if size == 0 {
                self.arrived.push_back(Frame::End);
                self.ended = true;
            } else {
                assert_eq!(
                    payload, b"data",
                    "latch wrote the upstream's chunk unchanged"
                );
                self.arrived.push_back(Frame::Data);
                self.fwd += 1;
            }
            self.buf.drain(..line + 4 + size);
        }
    }
}

/// One trace's latch, mocks and observations.
struct World {
    _dir: tempfile::TempDir,
    proxy: SocketAddr,
    state: Arc<HttpProxyState>,
    lease_id: [u8; 16],
    token: String,
    shutdown: watch::Sender<bool>,
    /// The upstream's side of each stream that reached it, by stream number.
    feeds: Feeds,
    sts: mock_sts::MockSts,
    sts_gate: std_mpsc::Sender<()>,
    s3: mock_s3::MockS3,
    streams: BTreeMap<i64, ClientStream>,
    exchange: String,
    pending: Option<tokio::task::JoinHandle<(u16, String)>>,
    hits: Arc<AtomicUsize>,
}

/// Each trace gets its own runtime, so the mocks and the proxy of one trace
/// stop with it.
#[derive(Default)]
struct P1Driver {
    rt: Option<tokio::runtime::Runtime>,
    world: Option<World>,
}

impl State<P1Driver> for Latch {
    fn from_driver(driver: &P1Driver) -> Result<Self> {
        let w = driver.world.as_ref().expect("init ran");
        Ok(Self {
            revoked: w.revoked(),
            stream: w
                .streams
                .iter()
                .map(|(r, s)| (*r, s.status.clone()))
                .collect(),
            fwd: w.streams.iter().map(|(r, s)| (*r, s.fwd)).collect(),
            got: w.streams.iter().map(|(r, s)| (*r, s.got)).collect(),
            // The connection ended without the response's end.
            closed: w
                .streams
                .iter()
                .map(|(r, s)| (*r, s.eof && !s.ended))
                .collect(),
            wrote_after_revoke: w
                .streams
                .values()
                .any(|s| s.wire_at_revoke.is_some_and(|at| s.wire > at)),
            stream_hits: i64::try_from(w.hits.load(Ordering::SeqCst)).unwrap(),
            exchange: w.exchange.clone(),
            sts_calls: i64::try_from(w.sts.calls()).unwrap(),
            cloud_hits: i64::try_from(w.s3.seen().len()).unwrap(),
        })
    }
}

impl Driver for P1Driver {
    type State = Latch;

    fn config() -> quint_connect::Config {
        quint_connect::Config {
            state: &["s", "latch"],
            ..Default::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result {
        switch!(step {
            init => self.init(),
            open(r) => self.open(r),
            chunk(r) => self.feed(r, Feed::Chunk("data")),
            finish(r) => self.feed(r, Feed::End),
            lateChunk(r) => self.late(r, Feed::Chunk("late")),
            lateFinish(r) => self.late(r, Feed::End),
            read(r) => self.read(r),
            ask => self.ask(),
            answer => self.answer(),
            revoke => self.revoke(),
            // C5, model only (see the file comment).
            heartbeat => {},
            relayHeartbeat => {},
            relayRevoke => {},
            relaySync => {},
            relayAdmit => {},
            tick => {},
            dropRevoke => {},
            disconnect => {},
            connect => {},
        })
    }
}

impl P1Driver {
    fn world(&mut self) -> &mut World {
        self.world.as_mut().expect("init ran")
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("init ran")
    }

    fn init(&mut self) {
        if let Some(old) = self.world.take() {
            let _ = old.shutdown.send(true);
        }
        if let Some(old) = self.rt.take() {
            old.shutdown_timeout(Duration::from_secs(2));
        }
        // The mock STS blocks one worker while it holds an answer back.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        self.world = Some(rt.block_on(World::start()));
        self.rt = Some(rt);
    }

    /// A request on stream `r`: open once the response head arrives,
    /// refused if latch turns it away as revoked.
    fn open(&mut self, r: i64) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let request = format!(
            "GET /l/{}/up/local/stream/s{r} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            w.token
        );
        let proxy = w.proxy;
        let (status, body, sock, rest) = rt.block_on(async {
            let mut sock = TcpStream::connect(proxy).await.unwrap();
            sock.write_all(request.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let head_end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                let mut chunk = [0u8; 4096];
                let n = tokio::time::timeout(WAIT, sock.read(&mut chunk))
                    .await
                    .expect("the proxy answers")
                    .unwrap();
                assert!(n > 0, "the proxy closed before a response head");
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
            let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            assert!(
                status != 200 || head.contains("transfer-encoding: chunked"),
                "latch streams the response chunked"
            );
            let mut rest = buf.split_off(head_end);
            if status != 200 {
                let _ = tokio::time::timeout(WAIT, sock.read_to_end(&mut rest)).await;
            }
            (
                status,
                String::from_utf8_lossy(&rest).into_owned(),
                sock,
                rest,
            )
        });
        let stream = w.streams.get_mut(&r).unwrap();
        if status == 200 {
            stream.status = "open".to_owned();
            stream.sock = Some(sock);
            stream.wire = rest.len();
            stream.buf = rest;
            stream.parse();
            stream.drain();
            assert!(
                !stream.ended && stream.fwd == 0 && !stream.eof,
                "latch wrote no frame on stream {r}, and kept it open, before the upstream sent anything"
            );
        } else {
            stream.status = outcome(status, &body);
        }
    }

    /// The upstream sends `feed` on stream `r`, before the revoke. Latch must
    /// write it to the client's connection within `WAIT`.
    fn feed(&mut self, r: i64, feed: Feed) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let end = matches!(feed, Feed::End);
        let stream = w.streams.get_mut(&r).expect("stream opened");
        stream.drain();
        let (fwd, wire) = (stream.fwd, stream.wire);
        assert!(
            !stream.ended && !stream.eof,
            "latch had neither ended nor closed stream {r} before the upstream's frame"
        );
        let sent = rt.block_on(w.send(r, feed));
        assert_eq!(
            sent,
            Sent::Written,
            "the upstream wrote to latch on stream {r}"
        );
        let stream = w.streams.get_mut(&r).expect("stream opened");
        assert_eq!(
            stream.wire, wire,
            "latch wrote nothing on stream {r} before the upstream's frame"
        );
        let arrived = rt.block_on(stream.pump(WAIT, |c| if end { c.ended } else { c.fwd > fwd }));
        assert!(arrived, "latch wrote the upstream's frame on stream {r}");
        // That frame alone: one more `data` chunk and no end, or the end
        // and no chunk (`parse` checks payloads and that nothing follows an
        // end).
        let want = if end { fwd } else { fwd + 1 };
        assert!(
            stream.fwd == want && stream.ended == end && stream.buf.is_empty(),
            "latch wrote exactly the upstream's frame on stream {r}"
        );
    }

    /// The upstream tries to send `feed` after the revoke, and the driver
    /// waits for the attempt to end (see `Sent`) and logs it, with the
    /// stream, for `replay-check.mjs`. Latch must write nothing more to the
    /// client; if the client's connection is still open, the driver watches
    /// it for `GRACE`. The revoke has already required latch to close it
    /// (see `revoke`), so a byte latch writes late is caught there or here.
    fn late(&mut self, r: i64, feed: Feed) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let stream = w.streams.get_mut(&r).expect("stream opened");
        stream.drain();
        let wire = stream.wire;
        let sent = rt.block_on(w.send(r, feed));
        eprintln!("p1-late: r={r} {}", format!("{sent:?}").to_lowercase());
        let stream = w.streams.get_mut(&r).expect("stream opened");
        rt.block_on(stream.pump(GRACE, |_| false));
        assert_eq!(
            stream.wire, wire,
            "latch wrote nothing on stream {r} after the upstream's late send"
        );
    }

    /// The client reads the next frame: a chunk, the clean end, or the cut
    /// (the connection closed without the end). Waiting longer than `WAIT`
    /// leaves the stream open, which the model never expects of a read.
    fn read(&mut self, r: i64) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let stream = w.streams.get_mut(&r).expect("stream opened");
        rt.block_on(stream.pump(WAIT, |c| !c.arrived.is_empty()));
        match stream.arrived.pop_front() {
            Some(Frame::Data) => stream.got += 1,
            Some(Frame::End) => stream.status = "done".to_owned(),
            None if stream.eof => stream.status = "cut".to_owned(),
            None => {}
        }
    }

    /// A request on the OIDC route. It ends at once (cached credentials, or a
    /// refusal) or stops at the provider, which holds its answer.
    fn ask(&mut self) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let calls = w.sts.calls();
        let url = format!(
            "http://{}/l/{}/up/local/s3/reports/q1.csv",
            w.proxy, w.token
        );
        let task = rt.spawn(async move {
            match reqwest::Client::new().get(url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    (status, resp.text().await.unwrap_or_default())
                }
                Err(e) => (0, e.to_string()),
            }
        });
        let deadline = Instant::now() + WAIT;
        loop {
            if w.sts.calls() > calls {
                w.exchange = "waiting".to_owned();
                w.pending = Some(task);
                return;
            }
            if task.is_finished() {
                let (status, body) = rt.block_on(task).unwrap();
                w.exchange = outcome(status, &body);
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the exchange neither ended nor reached the provider"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The provider answers the held exchange.
    fn answer(&mut self) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        w.sts_gate.send(()).unwrap();
        let task = w.pending.take().expect("an exchange is waiting");
        let (status, body) = rt.block_on(async {
            tokio::time::timeout(WAIT, task)
                .await
                .expect("the request ends after the answer")
                .unwrap()
        });
        w.exchange = outcome(status, &body);
    }

    /// Revokes the lease, then reads every connection until latch closes
    /// it. Every connection, ended streams' included, must close within
    /// `WAIT` of the call to `revoke_lease`, or the trace fails. Any byte
    /// that arrives after the revoke, even part of a frame, counts as
    /// written after it.
    fn revoke(&mut self) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        for (r, stream) in &mut w.streams {
            if stream.sock.is_some() {
                stream.drain();
                // Before the revoke latch closes a connection only after
                // the response's end (the client asked for `close`).
                assert!(
                    !stream.eof || stream.ended,
                    "latch kept stream {r} open until its end before the revoke"
                );
                stream.wire_at_revoke = Some(stream.wire);
            }
        }
        let start = tokio::time::Instant::now();
        w.state.revoke_lease(w.lease_id);
        for (r, stream) in &mut w.streams {
            if stream.sock.is_some() {
                rt.block_on(stream.pump_until(start + WAIT, |_| false));
                // Judged by when the driver saw the close, which is no
                // earlier than when it happened.
                assert!(
                    stream.eof_at.is_some_and(|at| at <= start + WAIT),
                    "latch closed stream {r}'s connection within WAIT of the revoke"
                );
            }
        }
    }
}

/// `ok`, `refused` for latch's refusal of a revoked lease, or the status and
/// body of anything else, which the model never expects. Latch refuses with
/// 401 for a token it has dropped, 403 for a lease it finds revoked, and 502
/// when an exchange in flight finds the lease revoked.
fn outcome(status: u16, body: &str) -> String {
    match status {
        200 => "ok".to_owned(),
        401 | 403 | 502 if body.contains("revoked") => "refused".to_owned(),
        _ => format!("unexpected {status}: {body}"),
    }
}

impl World {
    /// Hands `feed` to the upstream's side of stream `r` and returns what
    /// became of its write to latch.
    async fn send(&self, r: i64, feed: Feed) -> Sent {
        let sender = self
            .feeds
            .lock()
            .unwrap()
            .get(&r)
            .cloned()
            .expect("stream reached upstream");
        let (ack, sent) = oneshot::channel();
        if sender.send((feed, ack)).is_err() {
            return Sent::Gone;
        }
        tokio::time::timeout(WAIT, sent)
            .await
            .expect("the upstream answers within WAIT")
            .unwrap_or(Sent::Gone)
    }

    /// Whether the lease is gone from the proxy and revoked in the store.
    fn revoked(&self) -> bool {
        let id = uuid::Uuid::from_bytes(self.lease_id).to_string();
        let live = self
            .state
            .active_lease_summaries()
            .iter()
            .any(|l| l.id == id);
        let stored = latch::store::Store::open(&self.state.paths.db_file)
            .unwrap()
            .get_lease(self.lease_id)
            .unwrap()
            .is_some_and(|l| l.revoked_at_ms.is_some());
        !live && stored
    }
}

impl World {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("s");
        std::fs::create_dir_all(&root).unwrap();
        let paths = StatePaths::from_root(root.clone(), Some(dir.path().join("k")));
        let master = MasterKey::generate().unwrap();

        // The token provider holds each answer until the trace releases it.
        let (sts_gate, gate) = std_mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let sts = mock_sts::MockSts::start("/", move |_, n| {
            // `block_in_place` hands this worker's other tasks to the rest,
            // so holding the answer stalls nothing else. A trace can end with
            // an answer held: the gate then closes and the provider fails the
            // call, which nothing observes any more.
            match tokio::task::block_in_place(|| gate.lock().unwrap().recv_timeout(WAIT * 3)) {
                Ok(()) => (200, mock_sts::aws_reply(n)),
                Err(_) => (503, String::new()),
            }
        })
        .await;
        let objects = [("/bucket/reports/q1.csv".to_owned(), b"q1,42\n".to_vec())].into();
        let s3 = mock_s3::MockS3::start("eu-west-2", objects, Arc::new(mock_sts::aws_keys)).await;
        let (upstream, feeds, hits) = upstream().await;

        // The laptop's own issuer, as `latch oidc init` and the live JWKS
        // would leave it.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let key = IssuerKey::create(KeyBackend::Software, &master).unwrap();
        let mut issuer =
            Issuer::new("https://issuer.example.com/latch", "laptop-1", key, now).unwrap();
        issuer.publish(&dir.path().join("site"), now).unwrap();
        let jwks = issuer.jwks(now).unwrap();
        issuer.activate(&master, &jwks, now).unwrap();
        Issuer::lock(&root).unwrap().save(&issuer).unwrap();

        std::fs::write(
            root.join(brand::CONFIG_FILE),
            format!(
                "[routes.s3]\nkind = \"http\"\nurl = \"{}bucket\"\n\n\
                 [oidc_exchange.s3]\nprovider = \"aws\"\naudience = \"sts.amazonaws.com\"\n\
                 grant = \"s3-reports\"\nrole_arn = \"arn:aws:iam::123456789012:role/r\"\n\
                 region = \"eu-west-2\"\ntoken_endpoint = \"{}\"\n",
                s3.url, sts.url
            ),
        )
        .unwrap();
        add_api_key_route(
            &paths,
            &master,
            &AddApiKeySpec {
                route_key: "stream".to_owned(),
                url: Some(format!("http://{upstream}")),
                preset: None,
                header_name: Some("Authorization".to_owned()),
                header_prefix: Some("Bearer ".to_owned()),
            },
            Zeroizing::new("sk-p1-upstream".to_owned()),
        )
        .unwrap();

        let state = HttpProxyState::new(paths, master).unwrap();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (proxy, _task) = bind_http_proxy(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&state),
            shutdown_rx,
        )
        .await
        .unwrap();
        let routes = vec![
            RouteKey::parse("stream").unwrap(),
            RouteKey::parse("s3").unwrap(),
        ];
        let policy = build_http_policy(&routes, &[], &[], &BTreeSet::new(), None, true).unwrap();
        let minted = state
            .mint_lease(MintLeaseRequest {
                routes,
                hub_alias: None,
                ephemeral_hub_session: None,
                policy,
                budget_micros: None,
                ttl_ms: 600_000,
                needs: BTreeSet::new(),
                repo_scope_id: None,
                repo_budget_micros: None,
                gate_wait_timeout: Some(Duration::from_millis(800)),
            })
            .unwrap();

        Self {
            _dir: dir,
            proxy,
            state,
            lease_id: minted.lease_id,
            token: minted.token,
            shutdown,
            feeds,
            sts,
            sts_gate,
            s3,
            streams: [1, 2]
                .into_iter()
                .map(|r| (r, ClientStream::idle()))
                .collect(),
            exchange: "idle".to_owned(),
            pending: None,
            hits,
        }
    }
}

type Feeds = Arc<Mutex<HashMap<i64, mpsc::UnboundedSender<Order>>>>;

/// An upstream that answers `GET /s<r>` with a chunked response and then
/// sends what the driver feeds it for stream `r`. It counts every request
/// that reaches it.
async fn upstream() -> (SocketAddr, Feeds, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let feeds: Feeds = Arc::default();
    let hits = Arc::new(AtomicUsize::new(0));
    let registry = Arc::clone(&feeds);
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let registry = Arc::clone(&registry);
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(m) = sock.read(&mut buf[n..]).await else {
                        return;
                    };
                    if m == 0 {
                        return;
                    }
                    n += m;
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or_default();
                let Some(r) = path.strip_prefix("/s").and_then(|r| r.parse::<i64>().ok()) else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                // Registered before the head goes out, so the driver can feed
                // the stream as soon as the client has the head.
                let (tx, mut rx) = mpsc::unbounded_channel();
                registry.lock().unwrap().insert(r, tx);
                let header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if sock.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                while let Some((feed, ack)) = rx.recv().await {
                    let frame = match feed {
                        Feed::Chunk(data) => format!("{:x}\r\n{data}\r\n", data.len()),
                        Feed::End => "0\r\n\r\n".to_owned(),
                    };
                    // Whether latch has closed its side: the request is all
                    // latch sends, so anything readable now is its end.
                    let mut probe = [0u8; 1];
                    // Asked of the socket itself: tokio's readiness can lag.
                    let probed = {
                        use std::io::Read;
                        (&*socket2::SockRef::from(&sock)).read(&mut probe)
                    };
                    let sent = match probed {
                        Ok(0) => Sent::Closed,
                        Ok(_) => panic!("latch sent bytes after the request"),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if sock.write_all(frame.as_bytes()).await.is_ok()
                                && sock.flush().await.is_ok()
                            {
                                Sent::Written
                            } else {
                                Sent::Failed
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::BrokenPipe
                            ) =>
                        {
                            Sent::Closed
                        }
                        Err(e) => panic!("the upstream's probe of latch's connection: {e}"),
                    };
                    let _ = ack.send(sent);
                    if sent != Sent::Written {
                        return;
                    }
                }
            });
        }
    });
    (addr, feeds, hits)
}

#[quint_run(spec = "../p1/p1.qnt", max_samples = 100, max_steps = 30)]
#[ignore = "needs quint on PATH; run by .github/workflows/p1.yml"]
fn p1_random_traces() -> impl Driver {
    P1Driver::default()
}

/// The same, from a seed whose traces reach every race `replay-check.mjs
/// --cover` asks for, so CI's coverage does not depend on the draw.
#[quint_run(spec = "../p1/p1.qnt", max_samples = 100, max_steps = 30, seed = "0x6")]
#[ignore = "needs quint on PATH; run by .github/workflows/p1.yml"]
fn p1_pinned_traces() -> impl Driver {
    P1Driver::default()
}
