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
#[path = "p1/wire.rs"]
mod wire;

use std::collections::{BTreeMap, BTreeSet};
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
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

use wire::{ClientStream, Feed, Feeds, Frame, Sent, chunk_payload, upstream};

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

/// What the driver compares after each step: `s.latch`, and whether latch
/// holds cached credentials (`s.cached`), read through
/// `HttpProxyState::oidc_cached`. The rest of `s` is the relay half's.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Observed {
    latch: Latch,
    cached: bool,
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
    /// Streams whose upstream side has stopped, after a send that ended
    /// other than `Written`.
    stopped: BTreeSet<i64>,
    /// Answers the provider has released.
    sts_answers: Arc<AtomicUsize>,
}

/// Each trace gets its own runtime, so the mocks and the proxy of one trace
/// stop with it.
#[derive(Default)]
struct P1Driver {
    rt: Option<tokio::runtime::Runtime>,
    world: Option<World>,
}

impl Drop for P1Driver {
    /// The last trace's teardown check, before its runtime and world drop.
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(w) = self.world.as_mut()
        {
            w.quiet();
        }
    }
}

impl State<P1Driver> for Observed {
    fn from_driver(driver: &P1Driver) -> Result<Self> {
        let w = driver.world.as_ref().expect("init ran");
        Ok(Self {
            latch: Latch::observe(w),
            cached: w.state.oidc_cached() > 0,
        })
    }
}

impl Latch {
    fn observe(w: &World) -> Self {
        Self {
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
        }
    }
}

impl Driver for P1Driver {
    type State = Observed;

    fn config() -> quint_connect::Config {
        quint_connect::Config {
            state: &["s"],
            ..Default::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result {
        let result = self.dispatch(step);
        // Before Quint Connect compares the state, nothing may have changed
        // that no step asked for.
        if let Some(w) = self.world.as_mut() {
            w.quiet();
        }
        result
    }
}

impl P1Driver {
    fn dispatch(&mut self, step: &Step) -> Result {
        switch!(step {
            init => self.init(),
            open(r) => self.open(r),
            chunk(r) => self.chunk(r),
            finish(r) => self.feed(r, Feed::End),
            lateChunk(r) => self.late(r, Feed::Chunk("late".to_owned())),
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
        if let Some(mut old) = self.world.take() {
            // The last step's check again, before anything is shut down, so
            // whatever arrived after that step is caught too.
            old.quiet();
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
                stream.buf.is_empty() && !stream.ended && stream.fwd == 0 && !stream.eof,
                "latch wrote nothing on stream {r}, and kept it open, before the upstream sent anything"
            );
        } else {
            stream.status = outcome(status, &body);
        }
    }

    /// The upstream sends stream `r`'s next chunk, before the revoke.
    fn chunk(&mut self, r: i64) {
        let n = self.world().streams[&r].fwd + 1;
        self.feed(r, Feed::Chunk(chunk_payload(r, n)));
    }

    /// The upstream sends `feed` on stream `r`, before the revoke. Latch must
    /// write it to the client's connection within `WAIT`.
    fn feed(&mut self, r: i64, feed: Feed) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let end = matches!(feed, Feed::End);
        let stream = w.streams.get_mut(&r).expect("stream opened");
        let (fwd, wire) = (stream.fwd, stream.wire);
        stream.drain();
        assert!(
            stream.wire == wire && stream.buf.is_empty() && !stream.ended && !stream.eof,
            "latch wrote nothing more on stream {r}, and kept it open, before the upstream's frame"
        );
        let deadline = tokio::time::Instant::now() + WAIT;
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
        let arrived =
            rt.block_on(stream.pump_until(deadline, |c| if end { c.ended } else { c.fwd > fwd }));
        // Judged by when the driver saw the frame, which is no earlier than
        // when it arrived.
        assert!(
            arrived && tokio::time::Instant::now() <= deadline,
            "latch wrote the upstream's frame on stream {r} within WAIT"
        );
        // That frame alone: one more `data` chunk and no end, or the end
        // and no chunk (`parse` checks payloads and that nothing follows an
        // end).
        let want = if end { fwd } else { fwd + 1 };
        assert!(
            stream.fwd == want && stream.ended == end && stream.buf.is_empty(),
            "latch wrote exactly the upstream's frame on stream {r}"
        );
        if end {
            // The client asked for `close`: after the end latch closes the
            // connection, and anything before that is checked by `parse`.
            rt.block_on(stream.pump_until(deadline, |_| false));
            assert!(
                stream.eof_at.is_some_and(|at| at <= deadline),
                "latch closed stream {r}'s connection within WAIT of its end"
            );
        }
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
        let wire = stream.wire;
        stream.drain();
        assert_eq!(
            stream.wire, wire,
            "latch wrote nothing on stream {r} between steps"
        );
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

    /// The provider answers the held exchange. The driver makes two separate
    /// observations: the request had not finished just before it opens the
    /// gate, and, once the request has ended, the gate's count is one higher.
    /// Neither shows when latch received the answer.
    fn answer(&mut self) {
        let rt = self.rt().handle().clone();
        let w = self.world();
        let task = w.pending.take().expect("an exchange is waiting");
        assert!(
            !task.is_finished(),
            "the exchange still waits on the provider"
        );
        let answers = w.sts_answers.load(Ordering::SeqCst);
        w.sts_gate.send(()).unwrap();
        let (status, body) = rt.block_on(async {
            tokio::time::timeout(WAIT, task)
                .await
                .expect("the request ends after the answer")
                .unwrap()
        });
        // Counted when the gate releases the answer, before the mock writes
        // its response.
        assert_eq!(
            w.sts_answers.load(Ordering::SeqCst),
            answers + 1,
            "the provider's gate released the held exchange"
        );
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
                let wire = stream.wire;
                stream.drain();
                // Nothing arrives between steps, and before the revoke latch
                // closes a connection only after the response's end (`feed`
                // waits for that close).
                assert!(
                    stream.wire == wire && stream.buf.is_empty() && (!stream.eof || stream.ended),
                    "latch wrote nothing more on stream {r}, and kept it open until its end, before the revoke"
                );
                stream.wire_at_revoke = Some(stream.wire);
            }
        }
        let answers = w.sts_answers.load(Ordering::SeqCst);
        let start = tokio::time::Instant::now();
        rt.block_on(w.state.revoke_lease(w.lease_id)).unwrap();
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
        // An exchange waiting on the provider is abandoned at the revoke,
        // and its request answered at once, while the provider still holds
        // its answer (#78).
        if let Some(task) = w.pending.take() {
            let (status, body) = rt.block_on(async {
                tokio::time::timeout_at(start + WAIT, task)
                    .await
                    .expect("latch answered the waiting exchange within WAIT of the revoke")
                    .unwrap()
            });
            assert_eq!(
                w.sts_answers.load(Ordering::SeqCst),
                answers,
                "the provider still holds its answer"
            );
            // Latch found the lease revoked mid-exchange: 403, never 401.
            assert_eq!(
                (status, body.contains("lease revoked")),
                (403, true),
                "the waiting exchange is refused as a revoked lease: {body}"
            );
            w.exchange = outcome(status, &body);
        }
    }
}

/// `ok`, `refused` for latch's refusal of a revoked lease, or the status and
/// body of anything else, which the model never expects. Latch refuses with
/// 401 for a token it has dropped and 403 for a lease it finds revoked,
/// an exchange in flight included (#74).
fn outcome(status: u16, body: &str) -> String {
    match status {
        200 => "ok".to_owned(),
        401 | 403 if body.contains("revoked") => "refused".to_owned(),
        _ => format!("unexpected {status}: {body}"),
    }
}

impl World {
    /// Hands `feed` to the upstream's side of stream `r` and returns what
    /// became of its write to latch.
    async fn send(&mut self, r: i64, feed: Feed) -> Sent {
        let sender = self
            .feeds
            .lock()
            .unwrap()
            .get(&r)
            .cloned()
            .expect("stream reached upstream");
        if self.stopped.contains(&r) {
            assert!(sender.is_closed(), "stream {r}'s upstream side stopped");
            return Sent::Gone;
        }
        let (ack, sent) = oneshot::channel();
        sender
            .send((feed, ack))
            .unwrap_or_else(|_| panic!("stream {r}'s upstream side is running"));
        let sent = tokio::time::timeout(WAIT, sent)
            .await
            .expect("the upstream answers within WAIT")
            .unwrap_or_else(|_| panic!("stream {r}'s upstream side answered"))
            .unwrap_or_else(|e| panic!("stream {r}'s upstream: {e}"));
        if sent != Sent::Written {
            self.stopped.insert(r);
        }
        sent
    }

    /// Checks, without waiting, that nothing happened that no step asked
    /// for: no byte on a live connection, no partial frame, no close before
    /// the end except by the revoke, and no held exchange that ended.
    fn quiet(&mut self) {
        for (r, stream) in &mut self.streams {
            if stream.sock.is_none() {
                continue;
            }
            let wire = stream.wire;
            stream.drain();
            assert!(
                stream.wire == wire && stream.buf.is_empty(),
                "latch wrote nothing on stream {r} that no step asked for"
            );
            assert!(
                !stream.eof || stream.ended || stream.wire_at_revoke.is_some(),
                "latch closed stream {r} only after its end or at the revoke"
            );
        }
        if let Some(task) = &self.pending {
            assert!(
                !task.is_finished(),
                "the held exchange still waits on the provider"
            );
        }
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
        let sts_answers = Arc::new(AtomicUsize::new(0));
        let answers = Arc::clone(&sts_answers);
        let sts = mock_sts::MockSts::start("/", move |_, n| {
            // `block_in_place` hands this worker's other tasks to the rest,
            // so holding the answer stalls nothing else. A trace can end with
            // an answer held: the gate then closes and the provider fails the
            // call, which nothing observes any more.
            match tokio::task::block_in_place(|| gate.lock().unwrap().recv_timeout(WAIT * 3)) {
                Ok(()) => {
                    answers.fetch_add(1, Ordering::SeqCst);
                    (200, mock_sts::aws_reply(n))
                }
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
                tool_routes: BTreeSet::new(),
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
                .map(|r| (r, ClientStream::idle(r)))
                .collect(),
            exchange: "idle".to_owned(),
            pending: None,
            hits,
            stopped: BTreeSet::new(),
            sts_answers,
        }
    }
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
