//! OAuth tokens on their way to another machine (`latch push`, `latch send --move-oauth`), or into
//! an archive (`latch backup --move-oauth`).
//!
//! Only one machine may refresh a token, as each refresh retires the token it was made with. A
//! reply can be lost, so the source can't always tell whether the other machine has the token:
//!
//! 1. The source fences its token under a new transfer ID and only then offers it. A fenced
//!    token is kept, and nothing here can use it.
//! 2. The destination decides each ID once: it stores the token and records that it took it, or
//!    records that it refused. It answers a repeat with the same decision.
//! 3. The source deletes its token if it was taken, and may use it again if it was refused.
//!    With no answer it stays fenced, over restarts too, until the same command settles it, or
//!    a newer credential for the route is put on the same Hub, which calls the transfer off.
//!    Another laptop can't call it off. So a Hub is told what a token may replace, and refuses
//!    one held since before if the route has any credential by now.
//!
//! The account's refresh lock is held throughout, so requests wait for a move that ends soon.
//! `spec/p2/p2.qnt` models this. An archive has no other side to ask: there the lock is held
//! until this machine's copy is deleted, and #189 tracks the rest.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use latch_kernel::brand::APP_NAME;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::add::ApiKeySecret;
use crate::config::{RouteKind, StatePaths};
use crate::custody::crypto::MasterKey;
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::{AccountLock, RefreshCoordinator};
use crate::store::custody_moves::{Decision, Destination, Fence};
use crate::store::{AccountRow, Store, StoreError};

/// How long a move waits, over all its accounts, for refreshes under way: long enough for a
/// provider to answer, and shorter than a receiver waits for its bundle.
const MOVE_WAIT: Duration = Duration::from_secs(25);

/// A token that was to move and did not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotMoved {
    pub route: String,
    pub reason: String,
}

/// What the destination decided about each transfer, by its ID.
pub(crate) type Decisions = HashMap<Uuid, Decision>;

/// The one command that settles a fenced route.
pub(crate) fn settle_command(destination: &Destination, route: &str) -> String {
    match &destination.hub_alias {
        Some(alias) => format!("`{APP_NAME} push {alias} {route}`"),
        None => format!(
            "`{APP_NAME} send --move-oauth --route {route}`, received by the same machine as before"
        ),
    }
}

/// Why a key does not move as a login: the other machine could not use it, and this one would
/// delete its copy.
pub(crate) fn key_on_oauth_route(route: &str) -> String {
    format!(
        "'{route}' is an oauth2 route but has an API key, which can't move as a login. Change its kind back in the config and let the daemon load it, then try again"
    )
}

fn earlier_move(destination: &Destination, route: &str) -> String {
    format!(
        "an earlier move to another machine was not confirmed. Settle that first with {}",
        settle_command(destination, route)
    )
}

/// `error`, then what became of each token offered before it.
pub(crate) fn failed(error: &str, moved: &[String], not_moved: &[NotMoved]) -> String {
    let mut text = error.to_owned();
    for route in moved {
        text.push_str(&format!("\n  '{route}' did move: the other machine has it"));
    }
    for token in not_moved {
        text.push_str(&format!(
            "\n  '{}' was not moved: {}",
            token.route, token.reason
        ));
    }
    text
}

/// Ends the route's fence without an answer: its token may be used here again, though the other
/// machine may have it. False if it isn't fenced.
pub(crate) async fn take_back(paths: &StatePaths, route: &String) -> Result<bool, String> {
    // Any fence counts, whatever kind its route has now.
    let held = accounts(paths, [route], |store, account| {
        Ok(store.fence_of(account.id)?.is_some() && store.get_secret(account.id)?.is_none())
    })?;
    let moving = Moving::lock_accounts(paths, held).await?;
    let Some(token) = moving.tokens.first() else {
        return Ok(false);
    };
    let mut store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    let fence = store.fence_of(token.account_id);
    let Some(fence) = fence.map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    let (id, now) = (fence.transfer_id, now_unix_ms());
    store
        .settle_fence(token.account_id, id, Decision::Refused, now)
        .map_err(|e| e.to_string())
}

struct Token {
    route: String,
    account_id: [u8; 16],
    /// What was read to be sent without a fence, sealed. Sealing is randomized, so this names
    /// one stored value.
    copied: Option<Vec<u8>>,
    fence: Option<Fence>,
    /// The destination has another credential for the route, which this one did not replace.
    other_there: bool,
    _lock: AccountLock,
}

/// The tokens of one move, each locked until this is dropped.
#[derive(Default)]
pub(crate) struct Moving {
    tokens: Vec<Token>,
    not_moved: Vec<NotMoved>,
}

impl Moving {
    /// Locks every one of `routes` that has an OAuth token stored or fenced.
    pub(crate) async fn lock<'a>(
        paths: &StatePaths,
        routes: impl IntoIterator<Item = &'a String>,
    ) -> Result<Self, String> {
        let oauth = accounts(paths, routes, |store, account| {
            Ok(account.parsed_kind() == Some(RouteKind::Oauth2)
                && (store.get_secret(account.id)?.is_some()
                    || store.fence_of(account.id)?.is_some()))
        })?;
        Self::lock_accounts(paths, oauth).await
    }

    /// The route's token if it is held for this destination, offered to it before. Another
    /// machine may have one held for that machine.
    pub(crate) async fn held_for(
        paths: &StatePaths,
        route: &String,
        destination: &str,
    ) -> Result<Self, String> {
        let fence_of = |store: &Store, account| {
            let fence = store.fence_of(account)?;
            Ok::<_, StoreError>(fence.filter(|f| f.destination.id == destination))
        };
        // Any fence counts, whatever kind its route has now.
        let held = accounts(paths, [route], |store, account| {
            Ok(fence_of(store, account.id)?.is_some())
        })?;
        let mut moving = Self::lock_accounts(paths, held).await?;
        for mut token in std::mem::take(&mut moving.tokens) {
            token.fence = Store::open(&paths.db_file)
                .and_then(|store| fence_of(&store, token.account_id))
                .map_err(|e| e.to_string())?;
            moving.tokens.extend(token.fence.is_some().then_some(token));
        }
        Ok(moving)
    }

    async fn lock_accounts(
        paths: &StatePaths,
        accounts: Vec<(String, [u8; 16])>,
    ) -> Result<Self, String> {
        if accounts.is_empty() {
            return Ok(Self::default());
        }
        let locks = RefreshCoordinator::new(paths.lock_dir.clone()).map_err(|e| e.to_string())?;
        let end = tokio::time::Instant::now() + MOVE_WAIT;
        let mut tokens = Vec::with_capacity(accounts.len());
        for (route, account_id) in accounts {
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            let lock = locks
                .lock(account_id, &route, left)
                .await
                .map_err(|e| e.to_string())?;
            tokens.push(Token {
                route,
                account_id,
                copied: None,
                fence: None,
                other_there: false,
                _lock: lock,
            });
        }
        Ok(Self {
            tokens,
            not_moved: Vec::new(),
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Fails if one of them is an API key, before anything is held or sent. What can't be opened
    /// is reported when it is read to be sent.
    pub(crate) fn refuse_keys(
        &self,
        paths: &StatePaths,
        master_key: &MasterKey,
    ) -> Result<(), String> {
        if self.tokens.is_empty() {
            return Ok(());
        }
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        for token in &self.tokens {
            let stored = store.get_secret(token.account_id);
            if let Some(row) = stored.map_err(|e| e.to_string())?
                && let Ok(secret) = master_key.unseal(&token.account_id, &row.ciphertext)
                && ApiKeySecret::is_in(secret.as_slice())
            {
                return Err(key_on_oauth_route(&token.route));
            }
        }
        Ok(())
    }

    /// Notes the routes whose API key stays here, as it is no login.
    pub(crate) fn leave_out(&mut self, keys: Vec<String>) {
        self.not_moved
            .extend(keys.into_iter().map(|route| NotMoved {
                reason: key_on_oauth_route(&route),
                route,
            }));
    }

    /// Moves none of the tokens, for one reason.
    pub(crate) fn decline(&mut self, reason: &str) {
        for token in self.tokens.drain(..) {
            self.not_moved.push(NotMoved {
                route: token.route,
                reason: reason.to_owned(),
            });
        }
    }

    /// Fences every token for `destination`. One already fenced for another machine does not
    /// move: that one may have taken it.
    pub(crate) fn fence(
        &mut self,
        paths: &StatePaths,
        destination: &Destination,
    ) -> Result<(), String> {
        if self.tokens.is_empty() {
            return Ok(());
        }
        let ids: Vec<[u8; 16]> = self.tokens.iter().map(|t| t.account_id).collect();
        let fences = Store::open(&paths.db_file)
            .and_then(|mut store| store.fence(&ids, destination, now_unix_ms()))
            .map_err(|e| format!("could not record the move, so nothing was sent: {e}"))?;
        for mut token in std::mem::take(&mut self.tokens) {
            let fence = fences.iter().find(|f| f.account_id == token.account_id);
            // Its token may have been revoked since it was locked.
            let Some(fence) = fence else { continue };
            if fence.destination.id == destination.id {
                token.fence = Some(fence.clone());
                self.tokens.push(token);
            } else {
                self.not_moved.push(NotMoved {
                    reason: earlier_move(&fence.destination, &token.route),
                    route: token.route,
                });
            }
        }
        Ok(())
    }

    /// Leaves out every token held for an earlier move, which can't be copied.
    pub(crate) fn skip_fenced(&mut self, paths: &StatePaths) -> Result<(), String> {
        if self.tokens.is_empty() {
            return Ok(());
        }
        let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
        for token in std::mem::take(&mut self.tokens) {
            let stored = store.get_secret(token.account_id);
            let fence = store.fence_of(token.account_id);
            match (stored, fence) {
                (Ok(None), Ok(Some(fence))) => self.not_moved.push(NotMoved {
                    reason: earlier_move(&fence.destination, &token.route),
                    route: token.route,
                }),
                (Ok(_), Ok(_)) => self.tokens.push(token),
                (Err(e), _) | (_, Err(e)) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    /// The account's fence, if its token is offered.
    pub(crate) fn offered(&self, account_id: [u8; 16]) -> Option<&Fence> {
        let token = self.tokens.iter().find(|t| t.account_id == account_id);
        token.and_then(|t| t.fence.as_ref())
    }

    /// Each offered token's decision, looked up by its route.
    pub(crate) fn decided(&self, by_route: impl Fn(&str) -> Option<Decision>) -> Decisions {
        let decided = self.tokens.iter().filter_map(|t| {
            let fence = t.fence.as_ref()?;
            Some((fence.transfer_id, by_route(&t.route)?))
        });
        decided.collect()
    }

    /// The transfers held since an earlier move whose route is one of those `chosen`.
    pub(crate) fn held_before(&self, chosen: impl Fn(&str) -> bool) -> Vec<Uuid> {
        let held = self.tokens.iter().filter(|t| chosen(&t.route));
        let fences = held.filter_map(|t| t.fence.as_ref());
        fences.filter(|f| !f.fresh).map(|f| f.transfer_id).collect()
    }

    /// What each transfer may replace, from the versions of what the Hub had just before. One held
    /// since an earlier move may replace nothing: what is there may be newer.
    pub(crate) fn replaces(
        &self,
        there: &BTreeMap<String, String>,
    ) -> HashMap<Uuid, Option<String>> {
        let offered = self.tokens.iter().filter_map(|t| {
            let fence = t.fence.as_ref()?;
            let version = there.get(&t.route).filter(|_| fence.fresh);
            Some((fence.transfer_id, version.cloned()))
        });
        offered.collect()
    }

    /// Notes the `chosen` routes for which the destination has another credential.
    pub(crate) fn note_other(&mut self, chosen: impl Fn(&str, &Fence) -> bool) {
        for token in &mut self.tokens {
            let fence = token.fence.as_ref();
            token.other_there |= fence.is_some_and(|f| chosen(&token.route, f));
        }
    }

    pub(crate) fn not_moved(self) -> Vec<NotMoved> {
        self.not_moved
    }

    pub(crate) fn transfers(&self) -> Vec<Uuid> {
        let fences = self.tokens.iter().filter_map(|t| t.fence.as_ref());
        fences.map(|f| f.transfer_id).collect()
    }

    /// The decisions if nothing was sent after all: a token fenced for this move works here
    /// again. One held for an earlier move is not in it.
    pub(crate) fn unsent(&self) -> Decisions {
        let fences = self.tokens.iter().filter_map(|t| t.fence.as_ref());
        fences
            .filter(|f| f.fresh)
            .map(|f| (f.transfer_id, Decision::Refused))
            .collect()
    }

    /// Settles each offered token by its decision. Returns the routes that moved and those that
    /// did not. A token with no decision stays fenced.
    pub(crate) fn settle(
        self,
        paths: &StatePaths,
        decisions: &Decisions,
    ) -> (Vec<String>, Vec<NotMoved>) {
        let (mut moved, mut not_moved) = (Vec::new(), self.not_moved);
        for token in self.tokens {
            let Some(fence) = token.fence else { continue };
            let held = || {
                format!(
                    "the other machine may have it, so it is held here and can't be used. Settle it with {}",
                    settle_command(&fence.destination, &token.route)
                )
            };
            let other = if token.other_there {
                format!(
                    ". The other machine kept the credential it has for this route, which may be newer. {} would replace that one now",
                    settle_command(&fence.destination, &token.route)
                )
            } else {
                String::new()
            };
            let reason = match decisions.get(&fence.transfer_id) {
                None => held(),
                Some(decision) => {
                    let settled = Store::open(&paths.db_file).and_then(|mut store| {
                        let (account, now) = (token.account_id, now_unix_ms());
                        let ended =
                            store.settle_fence(account, fence.transfer_id, *decision, now)?;
                        Ok((ended, store.get_secret(account)?.is_some()))
                    });
                    match (settled, decision) {
                        (Ok(_), Decision::Took) => {
                            moved.push(token.route);
                            continue;
                        }
                        // Something here ended the fence while the other machine decided.
                        (Ok((false, false)), Decision::Refused) => format!(
                            "the other machine did not take it, and nothing is stored here any more: it was revoked meanwhile. Log in again with `{APP_NAME} login {}`",
                            token.route
                        ),
                        (Ok((false, true)), Decision::Refused) => format!(
                            "the other machine did not take it. The login made here since stays{other}"
                        ),
                        (Ok((true, _)), Decision::Refused) => format!(
                            "the other machine did not take it. It works here as before{other}"
                        ),
                        (Err(e), _) => format!("{e}; {}", held()),
                    }
                }
            };
            not_moved.push(NotMoved {
                route: token.route,
                reason,
            });
        }
        (moved, not_moved)
    }

    /// Notes what was read to be sent without a fence. False if the account isn't locked: its
    /// token was stored since, and must not be sent.
    pub(crate) fn copies(&mut self, account_id: [u8; 16], sealed: &[u8]) -> bool {
        let token = self.tokens.iter_mut().find(|t| t.account_id == account_id);
        token.is_some_and(|t| {
            t.copied = Some(sealed.to_vec());
            true
        })
    }

    /// The routes whose token was copied.
    pub(crate) fn copied(&self) -> Vec<String> {
        let copied = self.tokens.iter().filter(|t| t.copied.is_some());
        copied.map(|t| t.route.clone()).collect()
    }

    /// The archive has the copied tokens. Deletes this machine's copy of each, and says which
    /// routes moved and which did not.
    pub(crate) fn delete_copied(self, paths: &StatePaths) -> (Vec<String>, Vec<NotMoved>) {
        let (mut moved, mut not_moved) = (Vec::new(), self.not_moved);
        for token in self.tokens {
            let Some(copied) = token.copied else { continue };
            let deleted = Store::open(&paths.db_file)
                .and_then(|store| store.delete_secret_if(token.account_id, &copied));
            let reason = match deleted {
                Ok(true) => {
                    moved.push(token.route);
                    continue;
                }
                Ok(false) => "the token stored here changed during the move, so it was kept. The archive has the earlier one".to_owned(),
                Err(e) => format!(
                    "this machine's copy could not be deleted: {e}. Delete the archive, or run `{APP_NAME} revoke {}` here before you restore it",
                    token.route
                ),
            };
            not_moved.push(NotMoved {
                route: token.route,
                reason,
            });
        }
        (moved, not_moved)
    }
}

/// Those of `routes` that are `oauth2` and have an API key. Such a key moves nowhere. One that
/// can't be opened is reported when it is read to be sent.
pub(crate) fn api_keys<'a>(
    paths: &StatePaths,
    master_key: &MasterKey,
    routes: impl IntoIterator<Item = &'a String>,
) -> Result<Vec<String>, String> {
    let keys = accounts(paths, routes, |store, account| {
        let oauth = account.parsed_kind() == Some(RouteKind::Oauth2);
        let stored = store.get_secret(account.id)?.filter(|_| oauth);
        let secret = stored.and_then(|row| master_key.unseal(&account.id, &row.ciphertext).ok());
        Ok(secret.is_some_and(|secret| ApiKeySecret::is_in(secret.as_slice())))
    })?;
    Ok(keys.into_iter().map(|(route, _)| route).collect())
}

/// The accounts of those of `routes` that `chosen` picks.
fn accounts<'a>(
    paths: &StatePaths,
    routes: impl IntoIterator<Item = &'a String>,
    chosen: impl Fn(&Store, &AccountRow) -> Result<bool, StoreError>,
) -> Result<Vec<(String, [u8; 16])>, String> {
    if !paths.db_file.is_file() {
        return Ok(Vec::new());
    }
    let read = || {
        let store = Store::open(&paths.db_file)?;
        let owner = store.ensure_local_owner(now_unix_ms())?;
        let mut accounts = Vec::new();
        for route in routes {
            if let Some(account) = store.get_account(owner, route)?
                && chosen(&store, &account)?
            {
                accounts.push((route.clone(), account.id));
            }
        }
        Ok(accounts)
    };
    read().map_err(|e: StoreError| e.to_string())
}

#[cfg(test)]
#[path = "moving_tests.rs"]
mod tests;
