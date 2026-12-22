//! Replays the P1 revoke model (`spec/p1/p1.qnt`) against latch's own proxy.
//!
//! Each trace starts a fresh laptop proxy (`HttpProxyState`) with one lease
//! on two routes: `stream`, an API-key route to an upstream this driver feeds
//! one chunk at a time, and `s3`, an OIDC route whose token provider (a mock
//! STS) answers only when the trace says so, in front of a mock S3. Each model
//! action is one call below; after each, the fields of `s.latch` are compared
//! with what the client, the upstream and the mocks observed.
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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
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
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

/// How long the driver waits for an effect it expects (a chunk, a provider
/// call, a response). Never reached when latch behaves; a hang fails the
/// trace instead of passing it.
const WAIT: Duration = Duration::from_secs(10);

/// `s.latch` in the model.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Latch {
    revoked: bool,
    stream: BTreeMap<i64, String>,
    got: BTreeMap<i64, i64>,
    stream_hits: i64,
    exchange: String,
    sts_calls: i64,
    cloud_hits: i64,
}

/// What the upstream does next on one stream.
enum Feed {
    Chunk(&'static str),
    End,
}

/// One response stream as the client sees it.
struct ClientStream {
    status: String,
    got: i64,
    body: Option<reqwest::Response>,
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
    feeds: Arc<Mutex<HashMap<i64, mpsc::UnboundedSender<Feed>>>>,
    sts: mock_sts::MockSts,
    sts_gate: std_mpsc::Sender<()>,
    s3: mock_s3::MockS3,
    streams: BTreeMap<i64, ClientStream>,
    exchange: String,
    pending: Option<tokio::task::JoinHandle<u16>>,
    revoked: bool,
}

struct P1Driver {
    rt: tokio::runtime::Runtime,
    world: Option<World>,
}

impl Default for P1Driver {
    fn default() -> Self {
        Self {
            // The mock STS blocks one worker while it holds an answer back.
            rt: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap(),
            world: None,
        }
    }
}

impl State<P1Driver> for Latch {
    fn from_driver(driver: &P1Driver) -> Result<Self> {
        let w = driver.world.as_ref().expect("init ran");
        Ok(Self {
            revoked: w.revoked,
            stream: w
                .streams
                .iter()
                .map(|(r, s)| (*r, s.status.clone()))
                .collect(),
            got: w.streams.iter().map(|(r, s)| (*r, s.got)).collect(),
            stream_hits: i64::try_from(w.feeds.lock().unwrap().len()).unwrap(),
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
            lateChunk(r) => self.feed(r, Feed::Chunk("late")),
            ask => self.ask(),
            answer => self.answer(),
            revoke => self.revoke(),
            // C5, model only (see the file comment).
            heartbeat => (),
            relayHeartbeat => (),
            relayRevoke => (),
            relaySync => (),
            relayAdmit => (),
            tick => (),
            dropRevoke => (),
            disconnect => (),
            connect => (),
        })
    }
}

impl P1Driver {
    fn world(&mut self) -> &mut World {
        self.world.as_mut().expect("init ran")
    }

    fn init(&mut self) {
        if let Some(old) = self.world.take() {
            let _ = old.shutdown.send(true);
        }
        let world = self.rt.block_on(World::start());
        self.world = Some(world);
    }

    /// A request on stream `r`: open if the upstream answered, refused if
    /// latch turned it away.
    fn open(&mut self, r: i64) {
        let rt = self.rt.handle().clone();
        let w = self.world();
        let url = format!("http://{}/l/{}/up/local/stream/s{r}", w.proxy, w.token);
        let resp = rt.block_on(async {
            tokio::time::timeout(WAIT, reqwest::Client::new().get(url).send())
                .await
                .expect("the proxy answers")
                .expect("the request completes")
        });
        let stream = if resp.status().is_success() {
            ClientStream {
                status: "open".to_owned(),
                got: 0,
                body: Some(resp),
            }
        } else {
            ClientStream {
                status: "refused".to_owned(),
                got: 0,
                body: None,
            }
        };
        w.streams.insert(r, stream);
    }

    /// The upstream sends `feed` on stream `r`; the client reads what
    /// arrives: a chunk, the clean end, or an error (the cut).
    fn feed(&mut self, r: i64, feed: Feed) {
        let rt = self.rt.handle().clone();
        let w = self.world();
        let sender = w
            .feeds
            .lock()
            .unwrap()
            .get(&r)
            .cloned()
            .expect("stream reached upstream");
        // The upstream may already be gone after a cut; the client decides.
        let _ = sender.send(feed);
        let stream = w.streams.get_mut(&r).expect("stream opened");
        let body = stream.body.as_mut().expect("stream open");
        let next = rt.block_on(async {
            tokio::time::timeout(WAIT, body.chunk())
                .await
                .expect("the client sees a chunk, the end or the cut")
        });
        match next {
            Ok(Some(_)) => stream.got += 1,
            Ok(None) => {
                stream.status = "done".to_owned();
                stream.body = None;
            }
            Err(_) => {
                stream.status = "cut".to_owned();
                stream.body = None;
            }
        }
    }

    /// A request on the OIDC route. It ends at once (cached credentials, or a
    /// refusal) or stops at the provider, which holds its answer.
    fn ask(&mut self) {
        let rt = self.rt.handle().clone();
        let w = self.world();
        let calls = w.sts.calls();
        let url = format!(
            "http://{}/l/{}/up/local/s3/reports/q1.csv",
            w.proxy, w.token
        );
        let task = rt.spawn(async move {
            reqwest::Client::new()
                .get(url)
                .send()
                .await
                .map(|r| r.status().as_u16())
                .unwrap_or(0)
        });
        let deadline = Instant::now() + WAIT;
        loop {
            if w.sts.calls() > calls {
                w.exchange = "waiting".to_owned();
                w.pending = Some(task);
                return;
            }
            if task.is_finished() {
                let status = rt.block_on(task).unwrap();
                w.exchange = outcome(status);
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
        let rt = self.rt.handle().clone();
        let w = self.world();
        w.sts_gate.send(()).unwrap();
        let task = w.pending.take().expect("an exchange is waiting");
        let status = rt.block_on(async {
            tokio::time::timeout(WAIT, task)
                .await
                .expect("the request ends after the answer")
                .unwrap()
        });
        w.exchange = outcome(status);
    }

    fn revoke(&mut self) {
        let w = self.world();
        assert!(w.state.revoke_lease(w.lease_id), "the lease was live");
        w.revoked = true;
    }
}

fn outcome(status: u16) -> String {
    if status == 200 { "ok" } else { "refused" }.to_owned()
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
            // so holding the answer stalls nothing else.
            tokio::task::block_in_place(|| gate.lock().unwrap().recv_timeout(WAIT * 3))
                .expect("released");
            (200, mock_sts::aws_reply(n))
        })
        .await;
        let objects = [("/bucket/reports/q1.csv".to_owned(), b"q1,42\n".to_vec())].into();
        let s3 = mock_s3::MockS3::start("eu-west-2", objects, Arc::new(mock_sts::aws_keys)).await;
        let (upstream, feeds) = upstream().await;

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
                .map(|r| {
                    (
                        r,
                        ClientStream {
                            status: "idle".to_owned(),
                            got: 0,
                            body: None,
                        },
                    )
                })
                .collect(),
            exchange: "idle".to_owned(),
            pending: None,
            revoked: false,
        }
    }
}

type Feeds = Arc<Mutex<HashMap<i64, mpsc::UnboundedSender<Feed>>>>;

/// An upstream that answers `GET /s<r>` with a chunked response and then
/// sends what the driver feeds it for stream `r`.
async fn upstream() -> (SocketAddr, Feeds) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let feeds: Feeds = Arc::default();
    let registry = Arc::clone(&feeds);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let registry = Arc::clone(&registry);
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
                let (tx, mut rx) = mpsc::unbounded_channel();
                let header = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if sock.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                registry.lock().unwrap().insert(r, tx);
                while let Some(feed) = rx.recv().await {
                    let frame = match feed {
                        Feed::Chunk(data) => format!("{:x}\r\n{data}\r\n", data.len()),
                        Feed::End => "0\r\n\r\n".to_owned(),
                    };
                    if sock.write_all(frame.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });
    (addr, feeds)
}

#[quint_run(spec = "../p1/p1.qnt", max_samples = 100, max_steps = 30)]
#[ignore = "needs quint on PATH; run by .github/workflows/p1.yml"]
fn p1_random_traces() -> impl Driver {
    P1Driver::default()
}
