//! One of the two machines in the P2 replay (see `../p2.rs`): a laptop with
//! its own state, or a Hub, and how the driver observes the tokens it has.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use latch::config::{StatePaths, UserConfig};
use latch::custody::OAuthTokenSet;
use latch::custody::crypto::{MasterKey, load_or_create_master_key};
use latch::custody::oauth::now_unix_ms;
use latch::custody::refresh::RefreshCoordinator;
use latch::store::{Store, UpsertAccount};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::ROUTE;
use crate::wire::{Held, WAIT};

/// One machine's custody: its database, key and refreshes.
pub(crate) struct Side {
    /// A laptop's own. None on a Hub.
    pub(crate) paths: Option<StatePaths>,
    pub(crate) db: PathBuf,
    pub(crate) owner: [u8; 16],
    pub(crate) key: MasterKey,
    pub(crate) refresh: RefreshCoordinator,
    /// A refresh the provider has decided, and latch's call waiting for it.
    pub(crate) under_way: Option<(Held, JoinHandle<()>)>,
}

impl Side {
    pub(crate) fn paths(&self) -> StatePaths {
        self.paths.clone().expect("a laptop")
    }

    pub(crate) fn account(&self) -> Option<[u8; 16]> {
        let store = Store::open(&self.db).unwrap();
        let account = store.get_account(self.owner, ROUTE).unwrap();
        account.map(|a| a.id)
    }

    /// The number of the refresh token stored, or 0 for none.
    pub(crate) fn holds(&self) -> i64 {
        let Some(id) = self.account() else { return 0 };
        let store = Store::open(&self.db).unwrap();
        let row = store.get_secret(id).unwrap();
        row.map_or(0, |row| self.number(id, &row.ciphertext))
    }

    /// The same for the token held for a move, and the move's transfer.
    pub(crate) fn fenced(&self) -> (i64, Option<Uuid>) {
        let store = Store::open(&self.db).unwrap();
        let fences = store.fences(self.owner).unwrap();
        fences.first().map_or((0, None), |(_, f)| {
            let n = self.number(f.account_id, &f.ciphertext);
            (n, Some(f.transfer_id))
        })
    }

    fn number(&self, account: [u8; 16], sealed: &[u8]) -> i64 {
        let plain = self.key.unseal(&account, sealed).unwrap();
        let tokens: OAuthTokenSet = serde_json::from_slice(plain.as_slice()).unwrap();
        let refresh = tokens.refresh_token.unwrap();
        let n = refresh.strip_prefix("rt-").unwrap().parse().unwrap();
        assert_eq!(tokens.access_token, format!("at-{n}"), "one token set");
        n
    }

    /// Waits until this side has recorded a decision about the transfer.
    pub(crate) async fn decided(&self, id: Uuid) {
        let db = rusqlite::Connection::open(&self.db).unwrap();
        db.busy_timeout(WAIT).unwrap();
        let recorded = || {
            let sql = "SELECT 1 FROM custody_decisions WHERE transfer_id = ?1";
            // The table is made with the first decision.
            db.query_row(sql, [id.as_bytes()], |_| Ok(())).is_ok()
        };
        let wait = async {
            while !recorded() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(WAIT, wait)
            .await
            .expect("the other side decides");
    }

    /// Starts a refresh as a request to the upstream does after a 401.
    pub(crate) fn ask(&self) -> JoinHandle<()> {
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

pub(crate) fn laptop(root: PathBuf) -> (StatePaths, MasterKey) {
    let key_file = root.join("master.key");
    let paths = StatePaths::from_root(root.clone(), Some(key_file.clone()));
    paths.ensure_dirs().unwrap();
    let key = load_or_create_master_key(&root, Some(&key_file)).unwrap();
    (paths, key)
}

pub(crate) fn side(paths: &StatePaths, key: &MasterKey) -> Side {
    let store = Store::open(&paths.db_file).unwrap();
    Side {
        paths: Some(paths.clone()),
        db: paths.db_file.clone(),
        owner: store.ensure_local_owner(now_unix_ms()).unwrap(),
        key: key.clone(),
        refresh: RefreshCoordinator::new(paths.lock_dir.clone()).unwrap(),
        under_way: None,
    }
}

/// Stores the family's first token for one OAuth route, as a login does.
pub(crate) fn log_in(paths: &StatePaths, key: &MasterKey, provider: SocketAddr) {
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
        resource: None,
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

pub(crate) fn toml_config(text: &str) -> UserConfig {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    std::fs::write(&file, text).unwrap();
    UserConfig::load(&file).unwrap()
}
