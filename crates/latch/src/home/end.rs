//! One end of a move: what the machine that has the logins, and the one that gets them, each do
//! when the command that moves them asks. On another machine it is `latch home end`, over SSH.
//!
//! Secrets cross only inside the sealed bundle of [`crate::peer_transfer`]. What else is said
//! names them by a fingerprint under a key made for this move.

use std::collections::BTreeMap;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt as _, BufReader};
use uuid::Uuid;

use super::serve::{hello, write_line};
use super::ssh::Role;
use crate::config::{RouteConfig, RouteKind, StatePaths, UserConfig};
use crate::crypto::{MasterKey, load_or_create_master_key};
use crate::custody::OAuthTokenSet;
use crate::custody::moving::Decisions;
use crate::custody::new_url::reload_daemon;
use crate::custody::oauth::now_unix_ms;
use crate::daemon::ipc::{CtlRequest, CtlResponse, DataRequest, DataResponse, send_ctl, send_data};
use crate::daemon::remote;
use crate::local_clone::{Admit, ClonedSecretEntry, ExportTo, LocalExportOptions, sealed_entry};
use crate::peer_transfer::{Offer, PeerAckMsg, PeerBundleMsg, acknowledge, open_bundle, take};
use crate::store::custody_moves::{Decision, Destination, Offered, Receiving};
use crate::store::home::{Changing, Home, load};
use crate::store::home_move::{Credential, Phase, Record, What, name_of};
use crate::store::{AccountRow, Store};

/// Longest one route takes to list its tools: a server may be installed first.
const LIST: Duration = Duration::from_secs(60);
/// A bundle, and little more.
pub(super) const MAX_LINE: u64 = 4 * 1024 * 1024 + 1024;

/// A key made for one move.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Key([u8; 32]);

impl Key {
    pub(super) fn new() -> Result<Self, String> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|e| e.to_string())?;
        Ok(Self(key))
    }

    /// Names a secret to the other end, which has the same key.
    fn fingerprint(&self, route: &str, secret: &[u8]) -> String {
        let mut hash = blake3::Hasher::new_keyed(&self.0);
        hash.update(route.as_bytes());
        hash.update(&[0]);
        hash.update(secret);
        hash.finalize().to_hex().to_string()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "kebab-case")]
pub(super) enum Ask {
    /// What is on this machine.
    Look { key: Key },
    /// Has the daemon list each route's tools. None is run.
    Check { routes: Vec<String> },
    /// Takes part in the move, if this machine still has what was `seen` of each of its routes.
    Begin {
        key: Key,
        record: Record,
        seen: BTreeMap<String, Has>,
    },
    /// Seals `routes` for the other machine, with their logins or their API keys.
    Offer {
        key: Key,
        id: Uuid,
        routes: Vec<String>,
        logins: bool,
    },
    /// Ends the offer by the other end's answer. None came if it is empty.
    Settle { ack: Option<PeerAckMsg> },
    Take {
        key: Key,
        id: Uuid,
        sealed: PeerBundleMsg,
    },
    /// The new home's: everything is there and works. From here the move only goes on.
    Commit { id: Uuid },
    /// The old home's: home is elsewhere from now on. Deletes the API keys that moved.
    Retire { id: Uuid, home: Home },
    /// The new home's: the move failed. Refuses each login it has not taken yet.
    TurnBack { id: Uuid },
    /// The old home's: the move failed, and this is what the new one decided.
    Undo { id: Uuid, decided: Decisions },
    /// Ends this machine's part. A new home that failed deletes the API keys that arrived.
    Finish { id: Uuid },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "said", rename_all = "kebab-case")]
pub(super) enum Said {
    Looked(Box<Look>),
    Checked {
        routes: BTreeMap<String, Checked>,
    },
    Offered {
        sealed: PeerBundleMsg,
    },
    Settled {
        error: Option<String>,
    },
    Taken {
        ack: PeerAckMsg,
        error: Option<String>,
    },
    Decided {
        decided: Decisions,
    },
    /// Routes that still have a credential on the old home, which did not move.
    Retired {
        left: Vec<String>,
    },
    Done,
    Failed {
        why: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Look {
    pub(super) machine_id: String,
    pub(super) enrolled: bool,
    pub(super) home: Option<Home>,
    /// The last move it took part in.
    pub(super) moving: Option<Record>,
    pub(super) routes: BTreeMap<String, Route>,
}

/// A route, or a login or key whose route is gone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Route {
    /// A fingerprint of its settings. None if it is not in the config.
    pub(super) settings: Option<String>,
    /// Whether its tools can be listed without an agent.
    pub(super) lists: bool,
    /// It takes a login.
    pub(super) signs_in: bool,
    /// It gets cloud credentials with this machine's own issuer, which stays.
    pub(super) exchange: bool,
    pub(super) has: Has,
    /// Its kind and what is stored do not fit, so a transfer leaves it out.
    pub(super) misfit: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Has {
    #[default]
    Nothing,
    Key(String),
    Login(String),
    /// A login offered to another machine, whose answer never came.
    Held,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Checked {
    Works,
    /// Its server wants a new login.
    NoLogin,
    Fails(String),
}

pub(super) struct End {
    paths: StatePaths,
    master_key: MasterKey,
    offer: Option<Offer>,
}

impl End {
    /// This machine's end. Only for a person, as the daemon knows its agents.
    pub(super) async fn open(paths: StatePaths) -> Result<Self, String> {
        crate::process::ensure_not_inside_lease().map_err(|e| e.to_string())?;
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        remote::ready(&paths).await?;
        match send_ctl(&paths.ctl_sock, &CtlRequest::CheckOperator).await {
            Ok(CtlResponse::Ok { .. }) => {}
            Ok(CtlResponse::Error { message, .. }) => return Err(message),
            Ok(_) => return Err("its daemon can't tell who asks".to_owned()),
            Err(e) => return Err(e.to_string()),
        }
        let master_key =
            load_or_create_master_key(&paths.root, paths.master_key_override.as_deref())
                .map_err(|e| e.to_string())?;
        Ok(Self {
            paths,
            master_key,
            offer: None,
        })
    }

    pub(super) async fn answer(&mut self, ask: Ask) -> Said {
        let said = match ask {
            Ask::Look { key } => self.look(&key).map(|look| Said::Looked(Box::new(look))),
            Ask::Check { routes } => Ok(self.check(routes).await),
            Ask::Begin { key, record, seen } => self.begin(&key, record, &seen),
            Ask::Offer {
                key,
                id,
                routes,
                logins,
            } => self.offer(&key, id, routes, logins).await,
            Ask::Settle { ack } => Ok(self.settle(ack)),
            Ask::Take { key, id, sealed } => self.take(&key, id, &sealed),
            Ask::Commit { id } => self.commit(id).await,
            Ask::Retire { id, home } => self.retire(id, &home),
            Ask::TurnBack { id } => self.turn_back(id),
            Ask::Undo { id, decided } => self.undo(id, &decided),
            Ask::Finish { id } => self.finish(id),
        };
        said.unwrap_or_else(|why| Said::Failed { why })
    }

    fn store(&self) -> Result<(Store, Vec<AccountRow>), String> {
        let read = || {
            let store = Store::open(&self.paths.db_file)?;
            let owner = store.ensure_local_owner(now_unix_ms())?;
            let accounts = store.list_accounts(owner)?;
            Ok((store, accounts))
        };
        read().map_err(|e: crate::store::StoreError| e.to_string())
    }

    fn look(&self, key: &Key) -> Result<Look, String> {
        let config = UserConfig::load(&self.paths.config_file).map_err(|e| e.to_string())?;
        let mut routes = BTreeMap::new();
        for (name, route) in &config.routes {
            let settings = toml::to_string(route).map_err(|e| e.to_string())?;
            routes.insert(
                name.clone(),
                Route {
                    settings: Some(key.fingerprint(name, settings.as_bytes())),
                    lists: lists(route),
                    signs_in: route.parsed_kind() == Some(RouteKind::Oauth2),
                    exchange: config.oidc_exchange.contains_key(name),
                    ..Route::default()
                },
            );
        }
        let (store, accounts) = self.store()?;
        for account in accounts {
            let name = &account.route_key;
            let stored = store.get_secret(account.id).map_err(|e| e.to_string())?;
            let (has, misfit) = match stored {
                Some(row) => {
                    let has = self.has(key, name, account.id, &row.ciphertext)?;
                    let as_login = account.parsed_kind() == Some(RouteKind::Oauth2);
                    let fits = matches!(has, Has::Login(_)) == as_login;
                    (has, !fits)
                }
                None => match store.fence_of(account.id).map_err(|e| e.to_string())? {
                    Some(_) => (Has::Held, false),
                    None => continue,
                },
            };
            let route = routes.entry(name.clone()).or_default();
            (route.has, route.misfit) = (has, misfit);
        }
        Ok(Look {
            machine_id: store.machine_id().map_err(|e| e.to_string())?,
            enrolled: crate::store::presence::load(&self.paths.db_file)
                .map_err(|e| e.to_string())?
                .is_some(),
            home: load(&self.paths.root)?,
            moving: store.home_move().map_err(|e| e.to_string())?,
            routes,
        })
    }

    fn has(&self, key: &Key, route: &str, id: [u8; 16], sealed: &[u8]) -> Result<Has, String> {
        let secret = self
            .master_key
            .unseal(&id, sealed)
            .map_err(|e| format!("cannot open what is stored for '{route}': {e}"))?;
        let named = key.fingerprint(route, secret.as_slice());
        Ok(if OAuthTokenSet::is_in(secret.as_slice()) {
            Has::Login(named)
        } else {
            Has::Key(named)
        })
    }

    async fn check(&self, routes: Vec<String>) -> Said {
        let checks = routes.into_iter().map(|route| async {
            let ask = DataRequest::ListTools {
                route: route.clone(),
                refresh: true,
            };
            let listed = tokio::time::timeout(LIST, send_data(&self.paths.data_sock, &ask)).await;
            let checked = match listed {
                Ok(Ok(DataResponse::Tools { .. })) => Checked::Works,
                Ok(Ok(DataResponse::Error { code, .. })) if code == "auth_required" => {
                    Checked::NoLogin
                }
                Ok(Ok(DataResponse::Error { message, .. })) => Checked::Fails(message),
                Ok(Ok(_)) => Checked::Fails("unexpected answer".to_owned()),
                Ok(Err(e)) => Checked::Fails(e.to_string()),
                Err(_) => Checked::Fails(format!("no answer in {} seconds", LIST.as_secs())),
            };
            (route, checked)
        });
        Said::Checked {
            routes: join_all(checks).await.into_iter().collect(),
        }
    }

    /// Changes this machine's part of the move `id` with `change`, all of it or nothing.
    fn part<T>(
        &self,
        id: Uuid,
        change: impl FnOnce(&Receiving<'_>, [u8; 16], &mut Record) -> Result<T, String>,
    ) -> Result<T, String> {
        let text = |e: crate::store::StoreError| e.to_string();
        let mut store = Store::open(&self.paths.db_file).map_err(text)?;
        let owner = store.ensure_local_owner(now_unix_ms()).map_err(text)?;
        let receiving = store.receive().map_err(text)?;
        let record = receiving.home_move().map_err(text)?;
        let mut record = record
            .filter(|record| record.id == id)
            .ok_or("it takes no part in this move any more")?;
        let done = change(&receiving, owner, &mut record)?;
        receiving.put_home_move(&record).map_err(text)?;
        receiving.commit().map_err(text)?;
        Ok(done)
    }

    fn me(&self) -> Result<String, String> {
        let id = Store::open(&self.paths.db_file).and_then(|store| store.machine_id());
        id.map_err(|e| e.to_string())
    }

    fn begin(
        &self,
        key: &Key,
        mut record: Record,
        seen: &BTreeMap<String, Has>,
    ) -> Result<Said, String> {
        let me = self.me()?;
        let text = |e: crate::store::StoreError| e.to_string();
        let _changing = Changing::take(&self.paths.root)?;
        let other = if record.from.id == me {
            record.phase = Phase::Begun;
            &record.to
        } else {
            record.phase = Phase::Moving;
            &record.from
        };
        if let Some(home) = load(&self.paths.root)?
            && home.machine_id() != other.id
        {
            return Err("its home was changed meanwhile".to_owned());
        }
        let mut store = Store::open(&self.paths.db_file).map_err(text)?;
        let owner = store.ensure_local_owner(now_unix_ms()).map_err(text)?;
        let receiving = store.receive().map_err(text)?;
        if let Some(old) = receiving.home_move().map_err(text)?
            && old.under_way()
        {
            return Err(old.busy(&me));
        }
        for (route, item) in &mut record.routes {
            let now = receiving.credential(owner, route).map_err(text)?;
            let has = match &now {
                Some(Credential { held: Some(_), .. }) => Has::Held,
                Some(Credential {
                    account_id,
                    sealed: Some(sealed),
                    ..
                }) => self.has(key, route, *account_id, sealed)?,
                _ => Has::Nothing,
            };
            let was = seen.get(route).unwrap_or(&Has::Nothing);
            // The daemon may have refreshed the login that leaves, which is the newest then.
            let leaves = record.phase == Phase::Begun
                && matches!((was, &has), (Has::Login(_), Has::Login(_)));
            if (has != *was && !leaves) || has == Has::Held {
                return Err(changed(route));
            }
            item.had = now.and_then(|now| now.sealed).map(|now| name_of(&now));
        }
        receiving.put_home_move(&record).map_err(text)?;
        receiving.commit().map_err(text)?;
        Ok(Said::Done)
    }

    async fn offer(
        &mut self,
        key: &Key,
        id: Uuid,
        mut routes: Vec<String>,
        logins: bool,
    ) -> Result<Said, String> {
        let me = self.me()?;
        let to = self.part(id, |receiving, owner, record| {
            let back = record.to.id == me;
            match (back, record.phase) {
                (false, Phase::Begun) => record.phase = Phase::Moving,
                (false, Phase::Moving) | (true, Phase::Back) => {}
                _ => return Err("the move has gone on without this step".to_owned()),
            }
            for route in &routes {
                let Some(item) = record.routes.get(route) else {
                    return Err(format!("'{route}' is no part of this move"));
                };
                let now = receiving.credential(owner, route);
                let now = now.map_err(|e| e.to_string())?.and_then(|now| now.sealed);
                if item.what != What::Login && now.map(|now| name_of(&now)) != item.had {
                    return Err(changed(route));
                }
            }
            Ok(if back {
                record.from.id.clone()
            } else {
                record.to.id.clone()
            })
        })?;
        routes.sort();
        let options = LocalExportOptions {
            route_filter: routes,
            move_oauth: logins,
        };
        let to = Destination {
            id: to,
            hub_alias: None,
        };
        let to = ExportTo::Home(&to);
        let offer = Offer::prepare(&self.paths, &self.master_key, &options, &key.0, to).await?;
        let sealed = offer.sealed.clone();
        self.offer = Some(offer);
        Ok(Said::Offered { sealed })
    }

    fn settle(&mut self, ack: Option<PeerAckMsg>) -> Said {
        let ack = ack.ok_or_else(|| "the other machine did not answer".to_owned());
        let error = match self.offer.take().map(|o| o.settle(&self.paths, ack)) {
            None => Some("nothing was offered".to_owned()),
            Some(Err(why)) => Some(why),
            Some(Ok(report)) => {
                let left = report.oauth_not_moved.iter();
                let left: Vec<_> = left.map(|token| token.reason.clone()).collect();
                (!left.is_empty()).then(|| left.join("; "))
            }
        };
        Said::Settled { error }
    }

    fn take(&self, key: &Key, id: Uuid, sealed: &PeerBundleMsg) -> Result<Said, String> {
        if self.part(id, |_, _, record| Ok(record.from.id.clone()))? == self.me()? {
            return self.take_back(key, id, sealed);
        }
        let admit = Arriving(id);
        let (paths, master_key) = (&self.paths, &self.master_key);
        let (applied, ack) = take(paths, master_key, &key.0, sealed, false, Some(&admit))?;
        // Once decided, the answer goes back whatever else fails: the other end waits for it.
        let error = applied.and_then(|report| {
            reload_daemon(&self.paths)?;
            let kept: Vec<_> = report.url_kept.iter().map(|k| k.route.as_str()).collect();
            if kept.is_empty() {
                return Ok(());
            }
            Err(format!(
                "the credential there for {} is for another address",
                kept.join(", ")
            ))
        });
        Ok(Said::Taken {
            ack,
            error: error.err(),
        })
    }

    /// Takes the logins of a move that failed, and nothing else: the routes and keys never left.
    /// One does not replace what a person stored here since.
    fn take_back(&self, key: &Key, id: Uuid, sealed: &PeerBundleMsg) -> Result<Said, String> {
        let bundle = open_bundle(&key.0, sealed)?;
        let now = now_unix_ms();
        let decided = self.part(id, |receiving, owner, record| {
            let text = |e: crate::store::StoreError| e.to_string();
            let mut decided = Decisions::new();
            for entry in &bundle.oauth_secrets {
                let transfer = bundle.transfers.get(&entry.route_key);
                let item = record.routes.get(&entry.route_key);
                let Some(id) = transfer.filter(|id| item.is_some_and(|i| i.back == **id)) else {
                    continue;
                };
                let here = receiving
                    .credential(owner, &entry.route_key)
                    .map_err(text)?;
                let free = here.is_none_or(|here| here.sealed.is_none() && here.held.is_none());
                let known = receiving.decided(*id).map_err(text)?.is_some();
                let decision = if known || !free || record.phase != Phase::Back {
                    receiving.refuse(*id, now).map_err(text)?
                } else {
                    let (account_id, ciphertext) =
                        sealed_entry(receiving, &self.master_key, owner, entry, now)?;
                    let offer = Offered {
                        transfer_id: *id,
                        account_id,
                        ciphertext,
                    };
                    receiving.take(&offer, now).map_err(text)?
                };
                decided.insert(*id, decision);
            }
            Ok(decided)
        })?;
        reload_daemon(&self.paths)?;
        Ok(Said::Taken {
            ack: acknowledge(&key.0, true, Some(decided)),
            error: None,
        })
    }

    async fn commit(&self, id: Uuid) -> Result<Said, String> {
        // It may have been replaced since the move began.
        remote::ready(&self.paths).await?;
        self.part(id, |receiving, _, record| {
            match record.phase {
                Phase::Moving => {}
                Phase::Taken => return Ok(()),
                _ => return Err("this move has failed already".to_owned()),
            }
            for (route, item) in &record.routes {
                let decided = receiving.decided(item.transfer);
                let decided = decided.map_err(|e| e.to_string())?;
                if item.what == What::Login && decided != Some(Decision::Took) {
                    return Err(format!("the login for '{route}' did not arrive"));
                }
            }
            record.phase = Phase::Taken;
            Ok(())
        })?;
        Ok(Said::Done)
    }

    fn retire(&self, id: Uuid, home: &Home) -> Result<Said, String> {
        let changing = Changing::take(&self.paths.root)?;
        let points = load(&self.paths.root)?.is_some_and(|h| h.machine_id() == home.machine_id());
        self.part(id, |_, _, record| match record.phase {
            Phase::Moving => Ok(()),
            Phase::Ended if points => Ok(()),
            _ => Err("this move was ended there".to_owned()),
        })?;
        // First, so that no agent here is answered while its keys go.
        changing.save(Some(home))?;
        self.part(id, |receiving, owner, record| {
            let text = |e: crate::store::StoreError| e.to_string();
            for (route, item) in &record.routes {
                if let (What::Key, Some(had)) = (item.what, &item.had) {
                    receiving.delete_named(owner, route, had).map_err(text)?;
                }
            }
            record.phase = Phase::Ended;
            Ok(())
        })?;
        let (store, accounts) = self.store()?;
        let mut left = Vec::new();
        for account in accounts {
            let stored = store.get_secret(account.id).map(|row| row.is_some());
            let held = store.fence_of(account.id).map(|fence| fence.is_some());
            if stored
                .and_then(|stored| Ok(stored || held?))
                .map_err(|e| e.to_string())?
            {
                left.push(account.route_key);
            }
        }
        // The daemon drops what it read, and the connections it opened with it.
        reload_daemon(&self.paths)?;
        Ok(Said::Retired { left })
    }

    fn turn_back(&self, id: Uuid) -> Result<Said, String> {
        let decided = self.part(id, |receiving, _, record| {
            if !matches!(record.phase, Phase::Moving | Phase::Back) {
                return Err("this move has gone through already".to_owned());
            }
            record.phase = Phase::Back;
            let logins = record.routes.values().filter(|i| i.what == What::Login);
            logins
                .map(|item| {
                    let decided = receiving.refuse(item.transfer, now_unix_ms());
                    Ok((item.transfer, decided.map_err(|e| e.to_string())?))
                })
                .collect::<Result<Decisions, String>>()
        })?;
        Ok(Said::Decided { decided })
    }

    fn undo(&self, id: Uuid, decided: &Decisions) -> Result<Said, String> {
        self.part(id, |receiving, owner, record| {
            if record.phase == Phase::Ended {
                return Ok(());
            }
            record.phase = Phase::Back;
            for (route, item) in &record.routes {
                if let Some(decision) = decided.get(&item.transfer) {
                    receiving
                        .settle(owner, route, item.transfer, *decision, now_unix_ms())
                        .map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        })?;
        reload_daemon(&self.paths)?;
        Ok(Said::Done)
    }

    fn finish(&self, id: Uuid) -> Result<Said, String> {
        let me = self.me()?;
        let changing = Changing::take(&self.paths.root)?;
        let phase = self.part(id, |_, _, record| Ok(record.phase))?;
        if phase == Phase::Taken && load(&self.paths.root)?.is_some() {
            changing.save(None)?;
        }
        self.part(id, |receiving, owner, record| {
            let text = |e: crate::store::StoreError| e.to_string();
            if record.to.id == me && record.phase == Phase::Moving {
                return Err("this move is not decided yet".to_owned());
            }
            if record.phase == Phase::Back {
                for (route, item) in &record.routes {
                    if let Some(arrived) = &item.arrived {
                        receiving
                            .delete_named(owner, route, arrived)
                            .map_err(text)?;
                    }
                }
            }
            record.phase = Phase::Ended;
            Ok(())
        })?;
        reload_daemon(&self.paths)?;
        Ok(Said::Done)
    }
}

fn changed(route: &str) -> String {
    format!("the credential for '{route}' was changed there since the move began")
}

/// Lets in what the move brings, in place of what was there when it began and nothing else.
struct Arriving(Uuid);

impl Arriving {
    fn record(&self, receiving: &Receiving<'_>) -> Result<Record, String> {
        let record = receiving.home_move().map_err(|e| e.to_string())?;
        record
            .filter(|record| record.id == self.0 && record.phase == Phase::Moving)
            .ok_or_else(|| "the move has gone on without this step".to_owned())
    }
}

impl Admit for Arriving {
    fn admits(
        &self,
        receiving: &Receiving<'_>,
        master_key: &MasterKey,
        owner_id: [u8; 16],
        entry: &ClonedSecretEntry,
    ) -> Result<bool, String> {
        let record = self.record(receiving)?;
        let route = &entry.route_key;
        let item = record
            .routes
            .get(route)
            .ok_or_else(|| format!("'{route}' is no part of this move"))?;
        let here = receiving.credential(owner_id, route);
        let here = here.map_err(|e| e.to_string())?;
        if here.as_ref().is_some_and(|here| here.held.is_some()) {
            return Err(changed(route));
        }
        let sealed = here.and_then(|here| Some((here.account_id, here.sealed?)));
        let now = sealed.as_ref().map(|(_, sealed)| name_of(sealed));
        if item.arrived.is_some() && now == item.arrived {
            return Ok(false);
        }
        if item.arrived.is_some() || now != item.had {
            return Err(changed(route));
        }
        // The same key was there before: it is not this move's to delete.
        let same = sealed.is_some_and(|(id, sealed)| {
            let secret = master_key.unseal(&id, &sealed);
            secret.is_ok_and(|s| s.as_slice() == entry.secret_value.as_bytes())
        });
        Ok(!(same && item.what == What::Key))
    }

    fn stored(
        &self,
        receiving: &Receiving<'_>,
        entry: &ClonedSecretEntry,
        sealed: &[u8],
    ) -> Result<(), String> {
        let mut record = self.record(receiving)?;
        if let Some(item) = record.routes.get_mut(&entry.route_key)
            && item.what == What::Key
        {
            item.arrived = Some(name_of(sealed));
        }
        receiving.put_home_move(&record).map_err(|e| e.to_string())
    }
}

/// Whether the daemon can list the route's tools by itself: not for a plain HTTP API, nor for a
/// server that needs its agent's own session.
fn lists(route: &RouteConfig) -> bool {
    let kind = route.parsed_kind();
    !route.lease_channel
        && matches!(
            kind,
            Some(RouteKind::Stdio | RouteKind::Http | RouteKind::Oauth2)
        )
}

/// `latch home end`: answers the other side of a move on stdin and stdout.
pub(crate) async fn run(paths: StatePaths) -> Result<(), String> {
    let (end, refused) = match End::open(paths.clone()).await {
        Ok(end) => (Some(end), None),
        Err(why) => (None, Some(why)),
    };
    let mut stdout = tokio::io::stdout();
    write_line(&mut stdout, &hello(&paths, Role::End, refused)?).await?;
    let Some(mut end) = end else { return Ok(()) };
    let mut stdin = BufReader::new(tokio::io::stdin());
    // At the end of stdin an offer not settled stays held, as its answer is not known.
    while let Some(ask) = read_line(&mut stdin).await {
        write_line(&mut stdout, &end.answer(ask).await).await?;
    }
    Ok(())
}

/// The next line, if it is one of these.
pub(super) async fn read_line<T: serde::de::DeserializeOwned>(
    input: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> Option<T> {
    let mut line = zeroize::Zeroizing::new(Vec::new());
    let read = input.take(MAX_LINE).read_until(b'\n', &mut line).await;
    read.ok()?;
    serde_json::from_slice(&line).ok()
}
