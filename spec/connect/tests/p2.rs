//! Replays the P2 custody model (`spec/p2/p2.qnt`) against latch's two ways
//! of moving an OAuth token: `latch hub push` (laptop to Hub) and
//! `latch send --move-oauth` (laptop to laptop).
//!
//! Each trace starts two real sides with their own databases and keys, a
//! provider that rotates refresh tokens, and a relay between the two sides.
//! The provider decides a refresh as it arrives and answers when the trace
//! stores it. The relay holds the request or the confirmation until the trace
//! delivers or loses it. After each step the fields of `s.latch` are compared
//! with the tokens both databases hold and with what the provider issued.
//!
//! The model's `twoAuthorities` and `possessionLost` are known bugs in latch,
//! so a trace that reaches them records what latch does, not what it should
//! (`spec/p2/README.md`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code
)]

#[path = "p2/wire.rs"]
mod wire;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use latch::config::{StatePaths, UserConfig};
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::now_unix_ms;
use latch::custody::refresh::RefreshCoordinator;
use latch::hub::custody_sync::push_routes_to_hub;
use latch::hub::server::start_hub_server;
use latch::local_clone::{LocalExportOptions, receive_peer_transfer, start_peer_transfer_server};
use latch::pipe::tunnel::pair_with_hub;
use latch::store::{Store, UpsertAccount};
use quint_connect::{Driver, Result, State, Step, quint_run, switch};
use serde::Deserialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use wire::{Confirms, Gate, Held, Provider, Relay, WAIT};

const ROUTE: &str = "linear";
const CODE: &str = "482-910";

/// `s.latch` in the model.
#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Latch {
    holds: BTreeMap<String, i64>,
    newest: i64,
    refused: bool,
}

/// One machine's custody: its database, key and refreshes.
struct Side {
    db: PathBuf,
    owner: [u8; 16],
    key: MasterKey,
    refresh: RefreshCoordinator,
    /// A refresh the provider has decided, and latch's call waiting for it.
    under_way: Option<(Held, JoinHandle<()>)>,
}

impl Side {
    fn account(&self) -> Option<[u8; 16]> {
        let store = Store::open(&self.db).unwrap();
        let account = store.get_account(self.owner, ROUTE).unwrap();
        account.map(|a| a.id)
    }

    /// The number of the refresh token stored, or 0 for none.
    fn holds(&self) -> i64 {
        let Some(id) = self.account() else { return 0 };
        let store = Store::open(&self.db).unwrap();
        let Some(row) = store.get_secret(id).unwrap() else {
            return 0;
        };
        let plain = self.key.unseal(&id, &row.ciphertext).unwrap();
        let tokens: OAuthTokenSet = serde_json::from_slice(plain.as_slice()).unwrap();
        let refresh = tokens.refresh_token.unwrap();
        let n = refresh.strip_prefix("rt-").unwrap().parse().unwrap();
        assert_eq!(tokens.access_token, format!("at-{n}"), "one token set");
        n
    }

    /// How often the stored secret was written, or None.
    fn generation(&self) -> Option<i64> {
        let store = Store::open(&self.db).unwrap();
        store
            .get_secret(self.account()?)
            .unwrap()
            .map(|s| s.generation)
    }

    /// Starts a refresh as a request to the upstream does after a 401.
    fn ask(&self) -> JoinHandle<()> {
        let (refresh, db, key) = (self.refresh.clone(), self.db.clone(), self.key.clone());
        let id = self.account().unwrap();
        tokio::spawn(async move {
            // What it returns, a token or that a login is needed, is not
            // modelled; what it stores is.
            let _ = refresh
                .get_or_refresh_bearer(&db, &key, id, ROUTE, true, true)
                .await;
        })
    }
}

/// How the two sides move the token.
enum Mover {
    Hub { relay: Relay },
    Peer { to: StatePaths },
}

type Reports = JoinHandle<std::result::Result<Vec<String>, String>>;

/// A transfer under way: what the source will report, and the relay's gate
/// once the source has read its token.
struct Moving {
    source: Reports,
    gate: Option<watch::Sender<Gate>>,
    /// Laptop to laptop, the relay and what the destination will report.
    receiver: Option<(Relay, Reports)>,
}

struct World {
    _dir: tempfile::TempDir,
    provider: Provider,
    from: StatePaths,
    sides: BTreeMap<String, Side>,
    mover: Mover,
    moving: Option<Moving>,
}

fn laptop(root: PathBuf) -> (StatePaths, MasterKey) {
    let key_file = root.join("master.key");
    let paths = StatePaths::from_root(root.clone(), Some(key_file.clone()));
    paths.ensure_dirs().unwrap();
    let key = load_or_create_master_key(&root, Some(&key_file)).unwrap();
    (paths, key)
}

fn side(paths: &StatePaths, key: &MasterKey) -> Side {
    let store = Store::open(&paths.db_file).unwrap();
    Side {
        db: paths.db_file.clone(),
        owner: store.ensure_local_owner(now_unix_ms()).unwrap(),
        key: key.clone(),
        refresh: RefreshCoordinator::new(paths.lock_dir.clone()).unwrap(),
        under_way: None,
    }
}

/// Stores the family's first token for one OAuth route, as a login does.
fn log_in(paths: &StatePaths, key: &MasterKey, provider: SocketAddr) {
    let config =
        format!("[routes.{ROUTE}]\nkind = \"oauth2\"\nurl = \"https://mcp.example/mcp\"\n");
    let config: UserConfig = toml_config(&config);
    config.save(&paths.config_file).unwrap();
    let mut store = Store::open(&paths.db_file).unwrap();
    let now = now_unix_ms();
    let endpoint = format!("http://{provider}/token");
    let account = store
        .upsert_account(&UpsertAccount {
            owner_id: store.ensure_local_owner(now).unwrap(),
            route_key: ROUTE,
            kind: "oauth2",
            destination_origin: "https://mcp.example",
            issuer: None,
            token_origin: None,
            config_json: "{}",
            now_ms: now,
        })
        .unwrap();
    let tokens = OAuthTokenSet {
        access_token: "at-1".to_owned(),
        refresh_token: Some("rt-1".to_owned()),
        token_type: "Bearer".to_owned(),
        expires_at_ms: Some(now + 3_600_000),
        scope: None,
        client_id: "cid".to_owned(),
        client_secret: None,
        token_endpoint: endpoint,
        token_endpoint_auth_method: "none".to_owned(),
        issuer: "https://idp.example".to_owned(),
    };
    let sealed = key
        .seal(&account.id, &serde_json::to_vec(&tokens).unwrap())
        .unwrap();
    store
        .put_or_cas_secret(account.id, None, &sealed, now)
        .unwrap()
        .stored()
        .unwrap();
}

fn toml_config(text: &str) -> UserConfig {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(&file, text).unwrap();
    UserConfig::load(&file).unwrap()
}

impl World {
    async fn start(via_hub: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let provider = Provider::start().await;
        let (from, key) = laptop(dir.path().join("a"));
        log_in(&from, &key, provider.addr);
        let (dst, mover) = if via_hub {
            hub(dir.path().join("hub"), &from).await
        } else {
            let (to, key) = laptop(dir.path().join("b"));
            (side(&to, &key), Mover::Peer { to })
        };
        let sides = BTreeMap::from([
            ("src".to_owned(), side(&from, &key)),
            ("dst".to_owned(), dst),
        ]);
        Self {
            _dir: dir,
            provider,
            from,
            sides,
            mover,
            moving: None,
        }
    }

    /// One action of the model.
    async fn act(&mut self, action: &str) {
        match action.split_once(' ') {
            Some(("ask", host)) => self.ask(host).await,
            Some(("store", host)) => self.store(host).await,
            None if action == "read" => self.read().await,
            None if action == "activate" => self.activate().await,
            None if action == "ack" => {
                let moved = self.finish(Gate::Open).await.unwrap();
                assert_eq!(moved, [ROUTE], "the source reports the move");
            }
            None if action == "lose" => self.lost().await,
            None if action == "drop" => self.lost().await,
            _ => panic!("unknown action {action}"),
        }
    }

    /// The source reads its token and starts to send it.
    async fn read(&mut self) {
        self.begin().await;
        self.offered().await;
    }

    /// A person starts a move. For a laptop, the other one connects too.
    async fn begin(&mut self) {
        let (from, key) = (self.from.clone(), self.sides["src"].key.clone());
        self.moving = Some(match &self.mover {
            Mover::Hub { .. } => Moving {
                source: tokio::spawn(async move {
                    push_routes_to_hub(&from, &key, "team", &[], false, false)
                        .await
                        .map(|report| report.oauth_handed_off)
                }),
                gate: None,
                receiver: None,
            },
            Mover::Peer { to } => {
                let handle = start_peer_transfer_server(
                    from,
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
                let relay = Relay::start(handle.addr, Confirms::ClientThirdLine, Gate::Shut).await;
                let target = format!("{CODE}@{}", relay.addr);
                let (to, key) = (to.clone(), self.sides["dst"].key.clone());
                let receiver = tokio::spawn(async move {
                    let report = receive_peer_transfer(&target, &to, &key, false).await;
                    report.map(|r| r.oauth_restored)
                });
                Moving {
                    source: tokio::spawn(async move {
                        handle.result_rx.await.unwrap().map(|r| r.oauth_moved)
                    }),
                    gate: None,
                    receiver: Some((relay, receiver)),
                }
            }
        });
    }

    fn relay(&mut self) -> (&mut Relay, &mut Option<watch::Sender<Gate>>) {
        let moving = self.moving.as_mut().expect("a move began");
        let relay = match (&mut self.mover, &mut moving.receiver) {
            (_, Some((relay, _))) | (Mover::Hub { relay }, _) => relay,
            _ => unreachable!(),
        };
        (relay, &mut moving.gate)
    }

    async fn offered(&mut self) {
        let (relay, gate) = self.relay();
        *gate = Some(relay.offered().await);
    }

    /// The destination stores the token. The confirmation stays in the relay.
    async fn activate(&mut self) {
        let moving = self.moving.as_mut().expect("read ran");
        let dst = &self.sides["dst"];
        let before = dst.generation();
        let gate = moving.gate.as_ref().unwrap();
        gate.send(Gate::Request).unwrap();
        if let Some((_, receiver)) = &mut moving.receiver {
            let restored = tokio::time::timeout(WAIT, receiver).await;
            assert_eq!(restored.unwrap().unwrap().unwrap(), [ROUTE]);
        } else {
            let stored = async {
                while dst.generation() == before {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(WAIT, stored)
                .await
                .expect("the Hub stores the token");
        }
        assert_ne!(dst.generation(), before);
        assert!(!moving.source.is_finished(), "the source waits for a reply");
    }

    async fn finish(&mut self, gate: Gate) -> std::result::Result<Vec<String>, String> {
        let moving = self.moving.take().expect("read ran");
        moving.gate.unwrap().send(gate).unwrap();
        tokio::time::timeout(WAIT, moving.source)
            .await
            .expect("the source reports")
            .unwrap()
    }

    async fn lost(&mut self) {
        let reported = self.finish(Gate::Cut).await;
        assert!(reported.is_err(), "reported as moved: {reported:?}");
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
        tokio::time::timeout(WAIT, call).await.unwrap().unwrap();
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
    let mut relay = Relay::start(hub.addr, Confirms::ServerAfterHandshake, Gate::Shut).await;
    let target = format!("{code}@{}", relay.addr);
    let open = async {
        // Pairing may take several connections; let each through.
        let mut gates = Vec::new();
        loop {
            let gate = relay.offered().await;
            gate.send(Gate::Open).unwrap();
            gates.push(gate);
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
        db: state.db_path.clone(),
        owner: state.hub_owner_id,
        key: state.master_key.clone(),
        refresh: state.refresh.clone(),
        under_way: None,
    };
    (side, Mover::Hub { relay })
}

/// `VIA_HUB`: `latch hub push`, otherwise `latch send`.
#[derive(Default)]
struct P2Driver<const VIA_HUB: bool> {
    world: Option<World>,
    rt: Option<tokio::runtime::Runtime>,
}

impl<const VIA_HUB: bool> State<P2Driver<VIA_HUB>> for Latch {
    fn from_driver(driver: &P2Driver<VIA_HUB>) -> Result<Self> {
        let w = driver.world.as_ref().expect("init ran");
        let issued = w.provider.issued.lock().unwrap().clone();
        Ok(Self {
            holds: w
                .sides
                .iter()
                .map(|(h, s)| (h.clone(), s.holds()))
                .collect(),
            newest: issued.newest,
            refused: issued.refused,
        })
    }
}

impl<const VIA_HUB: bool> Driver for P2Driver<VIA_HUB> {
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
            read => self.run(async |w| w.act("read").await),
            activate => self.run(async |w| w.act("activate").await),
            ack => self.run(async |w| w.act("ack").await),
            lose => self.run(async |w| w.act("lose").await),
            drop => self.run(async |w| w.act("drop").await),
            ask(h: String) => self.run(async |w| w.act(&format!("ask {h}")).await),
            store(h: String) => self.run(async |w| w.act(&format!("store {h}")).await),
        })
    }
}

impl<const VIA_HUB: bool> P2Driver<VIA_HUB> {
    fn init(&mut self) {
        // The last trace's world, then its runtime and every task on it.
        self.world = None;
        self.rt = None;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        self.world = Some(rt.block_on(World::start(VIA_HUB)));
        self.rt = Some(rt);
    }

    fn run(&mut self, step: impl AsyncFnOnce(&mut World)) {
        let world = self.world.as_mut().expect("init ran");
        self.rt.as_ref().expect("init ran").block_on(step(world));
    }
}

/// The hub push and the laptop transfer, each from a seed whose traces reach
/// every path `replay-check.mjs --cover` requires, and at random.
macro_rules! replays {
    ($($pinned:ident, $random:ident: $via_hub:literal;)+) => {$(
        #[quint_run(spec = "../p2/p2.qnt", max_samples = 100, max_steps = 16, seed = "0x1")]
        #[ignore = "needs quint on PATH; run by .github/workflows/p2.yml"]
        fn $pinned() -> impl Driver {
            P2Driver::<$via_hub>::default()
        }

        #[quint_run(spec = "../p2/p2.qnt", max_samples = 100, max_steps = 16)]
        #[ignore = "needs quint on PATH; run by .github/workflows/p2.yml"]
        fn $random() -> impl Driver {
            P2Driver::<$via_hub>::default()
        }
    )+};
}

replays! {
    p2_hub_pinned_traces, p2_hub_random_traces: true;
    p2_peer_pinned_traces, p2_peer_random_traces: false;
}

/// The model's scenarios of the same names, replayed step by step: each line
/// is the actions, then the tokens the source and the destination hold and
/// the newest one after them.
fn scenario<const VIA_HUB: bool>(steps: &[(&str, (i64, i64, i64))]) {
    let mut driver = P2Driver::<VIA_HUB>::default();
    driver.init();
    for (actions, (src, dst, newest)) in steps {
        for action in actions.split(", ") {
            driver.run(async |w| w.act(action).await);
        }
        let latch = Latch::from_driver(&driver).unwrap();
        let holds = BTreeMap::from([("src".to_owned(), *src), ("dst".to_owned(), *dst)]);
        assert_eq!((&latch.holds, latch.newest), (&holds, *newest), "{actions}");
    }
}

macro_rules! scenarios {
    ($($(#[$doc:meta])* $hub:ident, $peer:ident: $steps:expr;)+) => {$(
        $(#[$doc])*
        #[test]
        fn $hub() {
            scenario::<true>(&$steps);
        }

        $(#[$doc])*
        #[test]
        fn $peer() {
            scenario::<false>(&$steps);
        }
    )+};
}

scenarios! {
    /// `moveTest`: one side holds the token after the move, and refreshes it.
    p2_hub_move, p2_peer_move: [
        ("read, activate", (1, 1, 1)),
        ("ack", (0, 1, 1)),
        ("ask dst, store dst", (0, 2, 2)),
    ];
    /// `refreshBeforeAckTest`
    p2_hub_refresh_before_ack, p2_peer_refresh_before_ack: [
        ("read, activate, ask dst, store dst", (1, 2, 2)),
        ("ack", (0, 2, 2)),
    ];
    /// `dropTest`
    p2_hub_drop, p2_peer_drop: [("read, drop", (1, 0, 1))];

    /// KNOWN BUG, `lostReplyTest`: the reply is lost, and both sides hold the
    /// token and may refresh it.
    p2_hub_known_bug_lost_reply, p2_peer_known_bug_lost_reply: [
        ("read, activate, lose", (1, 1, 1)),
        ("ask dst, store dst", (1, 2, 2)),
        ("ask src, store src", (1, 2, 2)),
    ];
    /// KNOWN BUG, `repeatDuringRefreshTest`: the same as the next one, while
    /// the destination refreshes. Its new token is dropped.
    p2_hub_known_bug_repeat_during_refresh, p2_peer_known_bug_repeat_during_refresh: [
        ("read, activate, lose, ask dst", (1, 1, 2)),
        ("read, activate, store dst", (1, 1, 2)),
    ];
    /// KNOWN BUG, `repeatTest`: repeating a move whose reply was lost puts
    /// the retired token over the destination's newer one.
    p2_hub_known_bug_repeat, p2_peer_known_bug_repeat: [
        ("read, activate, lose, ask dst, store dst", (1, 2, 2)),
        ("read, activate", (1, 1, 2)),
        ("ack", (0, 1, 2)),
    ];
}

/// Long enough for a step that must not happen to show itself.
const STILL: Duration = Duration::from_millis(500);

/// `refreshWaitsTest` and `refreshWaitsForReplyTest`: a request that needs a
/// refresh during the move waits for it. The provider never sees one, and the
/// request then finds no token here.
async fn refresh_waits(via_hub: bool) {
    let mut w = World::start(via_hub).await;
    w.act("read").await;
    let call = w.sides["src"].ask();
    tokio::time::sleep(STILL).await;
    assert!(!call.is_finished() && w.provider.idle(), "it waits");
    w.act("activate").await;
    tokio::time::sleep(STILL).await;
    assert!(!call.is_finished() && w.provider.idle(), "it still waits");
    w.act("ack").await;
    tokio::time::timeout(WAIT, call).await.unwrap().unwrap();
    assert!(w.provider.idle(), "nothing is left to refresh here");
    assert_eq!((w.sides["src"].holds(), w.sides["dst"].holds()), (0, 1));
    w.act("ask dst").await;
    w.act("store dst").await;
    assert_eq!(w.sides["dst"].holds(), 2, "the moved token works");
}

/// `moveWaitsTest` and `moveAfterRefreshTest`: a move that begins during a
/// refresh waits for it, and sends the new token.
async fn move_waits(via_hub: bool) {
    let mut w = World::start(via_hub).await;
    w.act("ask src").await;
    w.begin().await;
    tokio::time::sleep(STILL).await;
    assert!(w.relay().0.nothing_offered(), "it waits");
    w.act("store src").await;
    w.offered().await;
    w.act("activate").await;
    w.act("ack").await;
    assert_eq!((w.sides["src"].holds(), w.sides["dst"].holds()), (0, 2));
    assert!(!w.provider.issued.lock().unwrap().refused);
}

macro_rules! waits {
    ($($name:ident: $test:ident($via_hub:literal);)+) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            $test($via_hub).await;
        }
    )+};
}

waits! {
    p2_hub_refresh_waits_for_the_move: refresh_waits(true);
    p2_peer_refresh_waits_for_the_move: refresh_waits(false);
    p2_hub_move_waits_for_the_refresh: move_waits(true);
    p2_peer_move_waits_for_the_refresh: move_waits(false);
}
