//! Replays the P2 custody model (`spec/p2/p2.qnt`) against latch's two ways
//! of moving an OAuth token: `latch hub push` (laptop to Hub) and
//! `latch send --move-oauth` (laptop to laptop).
//!
//! Each trace starts two real sides with their own databases and keys, a
//! provider that rotates refresh tokens, and a relay between the two sides.
//! The provider decides a refresh as it arrives and answers when the trace
//! stores it. The relay holds each offer and each answer until the trace
//! delivers, delays or loses it. After each step the fields of `s.latch` are
//! compared with the tokens both databases hold, usable and fenced, and with
//! what the provider issued.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

#[path = "p2/side.rs"]
mod side;
#[path = "p2/wire.rs"]
mod wire;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use latch::config::StatePaths;
use latch::custody::oauth::now_unix_ms;
use latch::custody::refresh::RefreshCoordinator;
use latch::hub::custody_sync::push_routes_to_hub;
use latch::hub::server::start_hub_server;
use latch::local_clone::LocalExportOptions;
use latch::peer_transfer::{receive_peer_transfer, start_peer_transfer_server};
use latch::pipe::tunnel::pair_with_hub;
use quint_connect::{Driver, Result, State, Step, quint_run, switch};
use serde::Deserialize;
use side::{Side, laptop, log_in, side};
use tokio::task::JoinHandle;
use uuid::Uuid;
use wire::{Conn, Gate, Provider, Relay, Source, WAIT};

const ROUTE: &str = "linear";
const CODE: &str = "482-910";

/// `s.latch` in the model.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Latch {
    holds: BTreeMap<String, i64>,
    fenced: BTreeMap<String, i64>,
    newest: i64,
    refused: bool,
}

/// How the two sides move the token.
enum Mover {
    Hub { relay: Relay },
    Peer { paths: BTreeMap<String, StatePaths> },
}

type Reports = JoinHandle<std::result::Result<Vec<String>, String>>;

/// The command under way.
struct Moving {
    from: String,
    transfer: Uuid,
    /// What the source will report.
    source: Reports,
    /// The connection with the offer, and after it the one that calls it off.
    conn: Conn,
    /// Laptop to laptop, what the destination will report.
    receiver: Option<Reports>,
}

/// An offer whose source is gone.
struct Late {
    to: String,
    transfer: Uuid,
    conn: Conn,
    receiver: Option<Reports>,
}

struct World {
    _dir: tempfile::TempDir,
    provider: Provider,
    sides: BTreeMap<String, Side>,
    mover: Mover,
    moving: Option<Moving>,
    /// Every transfer in the order it began: the model's IDs count them.
    begun: Vec<Uuid>,
    late: Vec<Late>,
    /// Delivered late, and still open.
    done: Vec<Conn>,
}

fn other(host: &str) -> &'static str {
    if host == "a" { "b" } else { "a" }
}

async fn soon<T>(what: &str, task: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, task).await.expect(what)
}

impl World {
    async fn start(via_hub: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let provider = Provider::start().await;
        let (from, key) = laptop(dir.path().join("a"));
        log_in(&from, &key, provider.addr);
        let a = side(&from, &key);
        let (b, mover) = if via_hub {
            hub(dir.path().join("hub"), &from).await
        } else {
            let (to, key) = laptop(dir.path().join("b"));
            let b = side(&to, &key);
            let paths = BTreeMap::from([("a".to_owned(), from), ("b".to_owned(), to)]);
            (b, Mover::Peer { paths })
        };
        Self {
            _dir: dir,
            provider,
            sides: BTreeMap::from([("a".to_owned(), a), ("b".to_owned(), b)]),
            mover,
            moving: None,
            begun: Vec::new(),
            late: Vec::new(),
            done: Vec::new(),
        }
    }

    fn via_hub(&self) -> bool {
        matches!(self.mover, Mover::Hub { .. })
    }

    /// One action of the model.
    async fn act(&mut self, action: &str) {
        match action.split_once(' ') {
            Some(("ask", host)) => self.ask(host).await,
            Some(("store", host)) => self.store(host).await,
            Some(("send", host)) => self.send(host).await,
            Some(("arrive", id)) => self.arrive(id.parse().unwrap()).await,
            None if action == "deliver" => self.deliver().await,
            None if action == "reply" || action == "calledOff" => self.answered().await,
            None if action == "cut" => self.fail(Gate::Cut).await,
            None if action == "delay" => self.fail(Gate::Late).await,
            None if action == "loseReply" => self.fail(Gate::Cut).await,
            None if action == "callOff" => self.call_off().await,
            None if action == "giveUp" => self.give_up().await,
            _ => panic!("unknown action {action}"),
        }
    }

    /// A person moves the token, and the relay holds the offer.
    async fn send(&mut self, from: &str) {
        let start = self.start_move(from).await;
        self.offered(from, start).await;
    }

    /// Runs the commands. For a laptop, the other one connects too.
    async fn start_move(&mut self, from: &str) -> (Reports, Option<Reports>, Option<Relay>) {
        let key = self.sides[from].key.clone();
        match &self.mover {
            Mover::Hub { .. } => {
                let paths = self.sides[from].paths();
                let source = tokio::spawn(async move {
                    let pushed =
                        push_routes_to_hub(&paths, &key, "team", &[], false, false, false).await;
                    pushed.map(|report| report.oauth_handed_off)
                });
                (source, None, None)
            }
            Mover::Peer { paths } => {
                let handle = start_peer_transfer_server(
                    paths[from].clone(),
                    key,
                    "127.0.0.1:0".parse().unwrap(),
                    WAIT * 3,
                    LocalExportOptions {
                        route_filter: Vec::new(),
                        move_oauth: true,
                    },
                    Some(CODE),
                )
                .await
                .unwrap();
                let relay = Relay::start(handle.addr, Source::Server).await;
                let target = format!("{CODE}@{}", relay.addr);
                let to = other(from);
                let (paths, key) = (paths[to].clone(), self.sides[to].key.clone());
                let receiver = tokio::spawn(async move {
                    let report = receive_peer_transfer(&target, &paths, &key, false).await;
                    report.map(|r| r.oauth_restored)
                });
                let source =
                    tokio::spawn(
                        async move { handle.result_rx.await.unwrap().map(|r| r.oauth_moved) },
                    );
                (source, Some(receiver), Some(relay))
            }
        }
    }

    async fn offered(
        &mut self,
        from: &str,
        (source, receiver, relay): (Reports, Option<Reports>, Option<Relay>),
    ) {
        let mut conn = match (&mut self.mover, relay) {
            (_, Some(mut relay)) => relay.next().await,
            (Mover::Hub { relay }, _) => {
                // First the push asks whether the Hub would take it, and whether it knows transfers.
                relay.next().await.set(Gate::Open);
                relay.next().await.set(Gate::Open);
                relay.next().await
            }
            _ => unreachable!(),
        };
        if self.via_hub() {
            conn.set(Gate::Greet);
        }
        conn.held().await;
        let transfer = self.sides[from].fenced().1.expect("fenced as it is sent");
        if !self.begun.contains(&transfer) {
            self.begun.push(transfer);
        }
        self.moving = Some(Moving {
            from: from.to_owned(),
            transfer,
            source,
            conn,
            receiver,
        });
    }

    /// The destination gets the offer. Its answer stays in the relay.
    async fn deliver(&mut self) {
        let moving = self.moving.as_mut().expect("send ran");
        moving.conn.set(Gate::Request);
        let to = other(&moving.from);
        received(moving.receiver.take()).await;
        self.sides[to].decided(moving.transfer).await;
        assert!(!moving.source.is_finished(), "the source waits for a reply");
    }

    /// The source gets the answer, and reports as moved what the other side took.
    async fn answered(&mut self) {
        let moving = self.moving.take().expect("send ran");
        // A token that came back meanwhile is not this move's to report.
        let came_back = self.sides[&moving.from].fenced().1 != Some(moving.transfer);
        moving.conn.set(Gate::Open);
        let report = soon("the source reports", moving.source).await.unwrap();
        if came_back {
            return;
        }
        let held = self.sides[&moving.from].holds();
        match report {
            Ok(moved) if held == 0 => assert_eq!(moved, [ROUTE]),
            Ok(moved) => assert!(moved.is_empty(), "reported as moved: {moved:?}"),
            Err(e) => {
                assert_eq!(e.contains("did move"), held == 0, "{e}");
                assert_eq!(e.contains("was not moved"), held != 0, "{e}");
            }
        }
    }

    /// The connection breaks. A push goes on to call the transfer off.
    async fn fail(&mut self, gate: Gate) {
        let mut moving = self.moving.take().expect("send ran");
        moving.conn.set(gate);
        if gate == Gate::Late {
            let next = match &mut self.mover {
                Mover::Hub { relay } => Some(relay.next().await),
                Mover::Peer { .. } => None,
            };
            let receiver = moving.receiver.take();
            let conn = match next {
                Some(next) => std::mem::replace(&mut moving.conn, next),
                None => {
                    self.reports_held(moving.source).await;
                    self.late.push(Late {
                        to: other(&moving.from).to_owned(),
                        transfer: moving.transfer,
                        conn: moving.conn,
                        receiver,
                    });
                    return;
                }
            };
            self.late.push(Late {
                to: other(&moving.from).to_owned(),
                transfer: moving.transfer,
                conn,
                receiver,
            });
            self.moving = Some(moving);
            return;
        }
        if let Mover::Hub { relay } = &mut self.mover {
            moving.conn = relay.next().await;
            self.moving = Some(moving);
            return;
        }
        if let Some(receiver) = moving.receiver.take() {
            let received = soon("the receiver reports", receiver).await.unwrap();
            assert!(received.is_err(), "received: {received:?}");
        }
        self.reports_held(moving.source).await;
    }

    /// The source ends without an answer: an error that names the command to run.
    async fn reports_held(&self, source: Reports) {
        let error = soon("the source reports", source).await.unwrap();
        let error = error.expect_err("nothing confirmed the move");
        let command = if self.via_hub() {
            "`latch push team linear`"
        } else {
            "`latch send --move-oauth --route linear`"
        };
        assert!(error.contains(command), "{error}");
    }

    async fn call_off(&mut self) {
        let moving = self.moving.as_ref().expect("the push failed");
        moving.conn.set(Gate::Request);
        self.sides[other(&moving.from)]
            .decided(moving.transfer)
            .await;
    }

    async fn give_up(&mut self) {
        let moving = self.moving.take().expect("the push failed");
        moving.conn.set(Gate::Cut);
        self.reports_held(moving.source).await;
    }

    /// The process that moves the token is killed. The offer goes no further.
    async fn kill(&mut self) {
        let moving = self.moving.take().expect("send ran");
        moving.source.abort();
        let _ = moving.source.await;
        moving.conn.set(Gate::Cut);
    }

    async fn arrive(&mut self, id: usize) {
        let transfer = self.begun[id - 1];
        let at = self.late.iter().position(|l| l.transfer == transfer);
        let late = self.late.remove(at.expect("delay ran"));
        late.conn.set(Gate::Request);
        received(late.receiver).await;
        self.sides[&late.to].decided(transfer).await;
        if self.via_hub() {
            // What it does to a transfer already decided would show by now.
            tokio::time::sleep(LATE).await;
        }
        self.done.push(late.conn);
    }

    async fn ask(&mut self, host: &str) {
        let side = self.sides.get_mut(host).unwrap();
        let call = side.ask();
        side.under_way = Some((self.provider.asked().await, call));
    }

    async fn store(&mut self, host: &str) {
        let side = self.sides.get_mut(host).unwrap();
        let (held, call) = side.under_way.take().expect("ask ran");
        held.send(()).unwrap();
        soon("the refresh ends", call).await.unwrap();
    }
}

/// How long a Hub gets to handle a late push that must change nothing.
const LATE: Duration = Duration::from_millis(100);

/// The receiving laptop reports the login as its own, also when it had it before.
async fn received(receiver: Option<Reports>) {
    if let Some(receiver) = receiver {
        let report = soon("the receiver reports", receiver).await.unwrap();
        assert_eq!(report.unwrap(), [ROUTE]);
    }
}

/// A Hub with the laptop paired as its owner, through a relay.
async fn hub(root: PathBuf, from: &StatePaths) -> (Side, Mover) {
    std::fs::create_dir_all(&root).unwrap();
    let config = root.join("hub.toml");
    std::fs::write(
        &config,
        "[hub]\nbind = \"127.0.0.1:0\"\n\n[[members]]\nsubject = \"alice\"\nrole = \"owner\"\nroutes = [\"*\"]\n",
    )
    .unwrap();
    let key = root.join("master.key");
    let bind = "127.0.0.1:0".parse().unwrap();
    let hub = start_hub_server(root, config, Some(bind), Some(&key))
        .await
        .unwrap();
    let (_, code) = hub
        .state
        .pairings
        .lock()
        .unwrap()
        .create_slot(
            "alice".to_owned(),
            "owner".to_owned(),
            &hub.state.hub_pk(),
            now_unix_ms(),
            Some("111-222"),
        )
        .unwrap();
    let mut relay = Relay::start(hub.addr, Source::Client).await;
    let target = format!("{code}@{}", relay.addr);
    let open = async {
        // Pairing may take several connections; let each through.
        let mut conns = Vec::new();
        loop {
            let conn = relay.next().await;
            conn.set(Gate::Open);
            conns.push(conn);
        }
    };
    tokio::select! {
        paired = pair_with_hub(&target, from, Some("team"), Some(&hub.cert_pem)) => {
            paired.unwrap();
        }
        () = open => unreachable!(),
    }
    let state = hub.state.clone();
    let side = Side {
        paths: None,
        db: state.db_path.clone(),
        owner: state.hub_owner_id,
        key: state.master_key.clone(),
        refresh: state.refresh.clone(),
        under_way: None,
    };
    (side, Mover::Hub { relay })
}

#[derive(Default)]
struct P2Driver {
    world: Option<World>,
    rt: Option<tokio::runtime::Runtime>,
}

impl State<P2Driver> for Latch {
    fn from_driver(driver: &P2Driver) -> Result<Self> {
        let w = driver.world.as_ref().expect("init ran");
        let issued = w.provider.issued.lock().unwrap().clone();
        let each = |f: fn(&Side) -> i64| {
            let sides = w.sides.iter();
            sides.map(|(h, s)| (h.clone(), f(s))).collect()
        };
        Ok(Self {
            holds: each(Side::holds),
            fenced: each(|s| s.fenced().0),
            newest: issued.newest,
            refused: issued.refused,
        })
    }
}

impl Driver for P2Driver {
    type State = Latch;

    fn config() -> quint_connect::Config {
        quint_connect::Config {
            state: &["s", "latch"],
            ..Default::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result {
        switch!(step {
            init(hub: bool) => self.init(hub),
            send(h: String) => self.act(&format!("send {h}")),
            deliver => self.act("deliver"),
            reply => self.act("reply"),
            cut => self.act("cut"),
            delay => self.act("delay"),
            loseReply => self.act("loseReply"),
            callOff => self.act("callOff"),
            calledOff => self.act("calledOff"),
            giveUp => self.act("giveUp"),
            arrive(id: i64) => self.act(&format!("arrive {id}")),
            ask(h: String) => self.act(&format!("ask {h}")),
            store(h: String) => self.act(&format!("store {h}")),
        })
    }
}

impl P2Driver {
    fn init(&mut self, via_hub: bool) {
        // The last trace's world, then its runtime and every task on it.
        self.world = None;
        self.rt = None;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        self.world = Some(rt.block_on(World::start(via_hub)));
        self.rt = Some(rt);
    }

    fn act(&mut self, action: &str) {
        let world = self.world.as_mut().expect("init ran");
        let rt = self.rt.as_ref().expect("init ran");
        rt.block_on(world.act(action));
    }
}

/// From a seed whose traces reach every path `replay-check.mjs --cover` requires.
#[quint_run(spec = "../p2/p2.qnt", max_samples = 200, max_steps = 20, seed = "0x1")]
#[ignore = "needs quint on PATH; run by .github/workflows/p2.yml"]
fn p2_pinned_traces() -> impl Driver {
    P2Driver::default()
}

#[quint_run(spec = "../p2/p2.qnt", max_samples = 200, max_steps = 20)]
#[ignore = "needs quint on PATH; run by .github/workflows/p2.yml"]
fn p2_random_traces() -> impl Driver {
    P2Driver::default()
}

/// The model's scenarios of the same names, replayed step by step: each line
/// is the actions, then after them the token `a` may refresh and the one it
/// has fenced, the same for `b`, and the newest one.
fn scenario(via_hub: bool, steps: &[(&str, [i64; 5])]) {
    let mut driver = P2Driver::default();
    driver.init(via_hub);
    for (actions, tokens) in steps {
        for action in actions.split(", ") {
            driver.act(action);
        }
        let l = Latch::from_driver(&driver).unwrap();
        let latch = [
            l.holds["a"],
            l.fenced["a"],
            l.holds["b"],
            l.fenced["b"],
            l.newest,
        ];
        assert_eq!(&latch, tokens, "{actions}");
        assert!(!l.refused, "{actions}: a retired token was sent");
    }
}

macro_rules! scenarios {
    ($($(#[$doc:meta])* $name:ident($via_hub:literal): $steps:expr;)+) => {$(
        $(#[$doc])*
        #[test]
        fn $name() {
            scenario($via_hub, &$steps);
        }
    )+};
}

scenarios! {
    /// `moveTest` and `moveTakenTest`: the token is fenced while it moves.
    /// The other side may refresh it before the source knows.
    p2_hub_move(true): [
        ("send a", [0, 1, 0, 0, 1]),
        ("deliver, ask b, store b", [0, 1, 2, 0, 2]),
        ("reply", [0, 0, 2, 0, 2]),
    ];
    p2_peer_move(false): [
        ("send a", [0, 1, 0, 0, 1]),
        ("deliver, ask b, store b", [0, 1, 2, 0, 2]),
        ("reply", [0, 0, 2, 0, 2]),
    ];

    /// `cutTest`: a lost offer is called off, and the token works here again.
    p2_hub_cut(true): [
        ("send a, cut", [0, 1, 0, 0, 1]),
        ("callOff, calledOff", [1, 0, 0, 0, 1]),
        ("ask a, store a", [2, 0, 0, 0, 2]),
        ("send a, deliver, reply", [0, 0, 2, 0, 2]),
    ];
    /// Two laptops have no way to call it off. The repeated move settles it.
    p2_peer_cut(false): [
        ("send a, cut", [0, 1, 0, 0, 1]),
        ("send a, deliver, reply", [0, 0, 1, 0, 1]),
    ];

    /// `lostReplyTest`: the Hub says it had taken the token.
    p2_hub_lost_reply(true): [
        ("send a, deliver, loseReply", [0, 1, 1, 0, 1]),
        ("callOff, calledOff", [0, 0, 1, 0, 1]),
    ];

    /// `repeatTest`: nobody answers, and the other side refreshes. Repeating
    /// the move takes nothing from it.
    p2_hub_repeat(true): [
        ("send a, deliver, loseReply, giveUp", [0, 1, 1, 0, 1]),
        ("ask b, store b", [0, 1, 2, 0, 2]),
        ("send a, deliver, reply", [0, 0, 2, 0, 2]),
        ("ask b, store b", [0, 0, 3, 0, 3]),
    ];
    p2_peer_repeat(false): [
        ("send a, deliver, loseReply", [0, 1, 1, 0, 1]),
        ("ask b, store b", [0, 1, 2, 0, 2]),
        ("send a, deliver, reply", [0, 0, 2, 0, 2]),
        ("ask b, store b", [0, 0, 3, 0, 3]),
    ];

    /// `repeatDuringRefreshTest`: the same, during the other side's refresh.
    p2_hub_repeat_during_refresh(true): [
        ("send a, deliver, loseReply, giveUp, ask b", [0, 1, 1, 0, 2]),
        ("send a, deliver, store b, reply", [0, 0, 2, 0, 2]),
    ];
    p2_peer_repeat_during_refresh(false): [
        ("send a, deliver, loseReply, ask b", [0, 1, 1, 0, 2]),
        ("send a, deliver, store b, reply", [0, 0, 2, 0, 2]),
    ];

    /// `lateTest`: a push that arrives after it was called off does nothing.
    p2_hub_late(true): [
        ("send a, delay, callOff, calledOff", [1, 0, 0, 0, 1]),
        ("ask a, store a, arrive 1", [2, 0, 0, 0, 2]),
    ];
    /// It arrives while the source has no answer, and is taken once.
    p2_hub_late_taken(true): [
        ("send a, delay, giveUp", [0, 1, 0, 0, 1]),
        ("arrive 1, ask b, store b", [0, 1, 2, 0, 2]),
        ("send a, deliver, reply", [0, 0, 2, 0, 2]),
    ];
    /// `lateTakenTest`
    p2_peer_late_taken(false): [
        ("send a, delay", [0, 1, 0, 0, 1]),
        ("arrive 1, ask b, store b", [0, 1, 2, 0, 2]),
        ("send a, deliver, reply", [0, 0, 2, 0, 2]),
    ];

    /// `cameBackTest`: the token is sent back before the source knew that it
    /// had been taken.
    p2_peer_came_back(false): [
        ("send a, deliver, loseReply", [0, 1, 1, 0, 1]),
        ("ask b, store b, send b", [0, 1, 0, 2, 2]),
        ("deliver, reply", [2, 0, 0, 0, 2]),
        ("ask a, store a", [3, 0, 0, 0, 3]),
    ];
    /// `cameBackDuringMoveTest`: the same while the source sends it again.
    p2_peer_came_back_during_move(false): [
        ("send a, deliver, loseReply", [0, 1, 1, 0, 1]),
        ("send b, delay, send a, deliver", [0, 1, 0, 1, 1]),
        ("arrive 2, reply, ask a, store a", [2, 0, 0, 1, 2]),
        ("send b, deliver, reply", [2, 0, 0, 0, 2]),
    ];
}

/// Long enough for a step that must not happen to show itself.
const STILL: Duration = Duration::from_millis(500);

/// A request that needs a refresh during the move waits for it. The provider
/// never sees one while the token is fenced.
async fn refresh_waits(via_hub: bool) {
    let mut w = World::start(via_hub).await;
    w.act("send a").await;
    let call = w.sides["a"].ask();
    tokio::time::sleep(STILL).await;
    assert!(!call.is_finished() && w.provider.idle(), "it waits");
    w.act("deliver").await;
    tokio::time::sleep(STILL).await;
    assert!(!call.is_finished() && w.provider.idle(), "it still waits");
    w.act("reply").await;
    soon("the request ends", call).await.unwrap();
    assert!(w.provider.idle(), "nothing is left to refresh here");
    assert_eq!((w.sides["a"].holds(), w.sides["b"].holds()), (0, 1));
    w.act("ask b").await;
    w.act("store b").await;
    assert_eq!(w.sides["b"].holds(), 2, "the moved token works");
}

/// A request that waited for a move the Hub refused gets the token, refreshed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_hub_refresh_goes_on_after_a_refused_move() {
    let mut w = World::start(true).await;
    w.act("send a").await;
    let call = w.sides["a"].ask();
    for action in ["cut", "callOff", "calledOff"] {
        w.act(action).await;
    }
    w.provider.asked().await.send(()).unwrap();
    soon("the request ends", call).await.unwrap();
    assert_eq!(w.sides["a"].holds(), 2);
}

/// `moveWaitsTest`: a move that begins during a refresh waits for it, and
/// sends the new token.
async fn move_waits(via_hub: bool) {
    let mut w = World::start(via_hub).await;
    w.act("ask a").await;
    let start = w.start_move("a").await;
    tokio::time::sleep(STILL).await;
    assert_eq!(w.sides["a"].fenced().0, 0, "it waits");
    w.act("store a").await;
    w.offered("a", start).await;
    w.act("deliver").await;
    w.act("reply").await;
    assert_eq!((w.sides["a"].holds(), w.sides["b"].holds()), (0, 2));
    assert!(!w.provider.issued.lock().unwrap().refused);
}

/// The process that moves the token is killed, before and after the other
/// side has it. A new one finds the fence, and the repeated move settles it.
/// Until then a request is told which command to run.
async fn killed(via_hub: bool, delivered: bool) {
    let mut w = World::start(via_hub).await;
    w.act("send a").await;
    if delivered {
        w.act("deliver").await;
    }
    w.kill().await;
    assert_eq!((w.sides["a"].holds(), w.sides["a"].fenced().0), (0, 1));
    let a = &w.sides["a"];
    let fresh = RefreshCoordinator::new(a.paths().lock_dir).unwrap();
    let id = a.account().unwrap();
    let refused = fresh
        .get_or_refresh_bearer(&a.db, &a.key, id, ROUTE, true, false)
        .await;
    let refused = refused.expect_err("the token is held").to_string();
    assert!(refused.contains("Settle it with `latch "), "{refused}");
    assert!(w.provider.idle());
    for action in ["send a", "deliver", "reply", "ask b", "store b"] {
        w.act(action).await;
    }
    assert_eq!(w.begun.len(), 1, "the same transfer");
    assert_eq!((w.sides["a"].fenced().0, w.sides["b"].holds()), (0, 2));
}

macro_rules! cases {
    ($($name:ident: $test:ident($($arg:literal),+);)+) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            $test($($arg),+).await;
        }
    )+};
}

cases! {
    p2_hub_refresh_waits_for_the_move: refresh_waits(true);
    p2_peer_refresh_waits_for_the_move: refresh_waits(false);
    p2_hub_move_waits_for_the_refresh: move_waits(true);
    p2_peer_move_waits_for_the_refresh: move_waits(false);
    p2_hub_killed_before_delivery: killed(true, false);
    p2_hub_killed_after_delivery: killed(true, true);
    p2_peer_killed_before_delivery: killed(false, false);
    p2_peer_killed_after_delivery: killed(false, true);
}
