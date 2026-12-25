//! OAuth tokens on their way to another machine: `latch hub push`, `latch send --move-oauth` and
//! `latch backup --move-oauth`.
//!
//! A refresh retires the token it was made with, so a token that is refreshed while it moves
//! arrives dead. Each account's refresh lock is therefore held from before its token is read
//! until this machine's copy is deleted, and only the copy that was sent is deleted.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{RouteKind, StatePaths};
use crate::custody::oauth::now_unix_ms;
use crate::custody::refresh::{AccountLock, RefreshCoordinator};
use crate::store::Store;

/// How long a move waits, over all its accounts, for refreshes under way: long enough for a
/// provider to answer, and shorter than a receiver waits for its bundle.
const MOVE_WAIT: Duration = Duration::from_secs(25);

/// A token that another machine was sent and this one still holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotMoved {
    pub route: String,
    pub reason: String,
}

struct Token {
    route: String,
    account_id: [u8; 16],
    /// What was read to be sent, sealed. Sealing is randomized, so this names one stored value.
    sent: Option<Vec<u8>>,
    _lock: AccountLock,
}

/// The tokens of one move, each locked until this is dropped.
#[derive(Default)]
pub(crate) struct Moving(Vec<Token>);

impl Moving {
    /// Locks every one of `routes` that has an OAuth token stored.
    pub(crate) async fn lock<'a>(
        paths: &StatePaths,
        routes: impl IntoIterator<Item = &'a String>,
    ) -> Result<Self, String> {
        let accounts = oauth_accounts(paths, routes)?;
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
                sent: None,
                _lock: lock,
            });
        }
        Ok(Self(tokens))
    }

    /// Notes what was read to be sent. False if the account isn't locked: its token was stored
    /// since, and must not be sent.
    pub(crate) fn sends(&mut self, account_id: [u8; 16], sealed: &[u8]) -> bool {
        let token = self.0.iter_mut().find(|t| t.account_id == account_id);
        token.is_some_and(|t| {
            t.sent = Some(sealed.to_vec());
            true
        })
    }

    /// The routes whose token was read to be sent.
    pub(crate) fn sent(&self) -> Vec<String> {
        let sent = self.0.iter().filter(|t| t.sent.is_some());
        sent.map(|t| t.route.clone()).collect()
    }

    /// The other machine has the tokens `arrived` names. Deletes this machine's copy of each,
    /// and says which routes moved and which did not.
    pub(crate) fn settle(
        self,
        paths: &StatePaths,
        arrived: impl Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<NotMoved>) {
        let (mut moved, mut kept) = (Vec::new(), Vec::new());
        let mut store = None;
        for token in self.0 {
            let Some(sent) = token.sent else { continue };
            let reason = if arrived(&token.route) {
                let deleted = match &store {
                    Some(store) => Ok(store),
                    None => Store::open(&paths.db_file).map(|s| &*store.insert(s)),
                }
                .and_then(|s| s.delete_secret_if(token.account_id, &sent));
                match deleted {
                    Ok(true) => {
                        moved.push(token.route);
                        continue;
                    }
                    Ok(false) => "the token stored here changed during the move, so it was kept. The other machine has the earlier one".to_owned(),
                    Err(e) => format!(
                        "this machine's copy could not be deleted: {e}. Both machines have the token; run `{} revoke {}` here before either uses it",
                        latch_kernel::brand::APP_NAME, token.route
                    ),
                }
            } else {
                "the other machine did not store it".to_owned()
            };
            kept.push(NotMoved {
                route: token.route,
                reason,
            });
        }
        (moved, kept)
    }
}

fn oauth_accounts<'a>(
    paths: &StatePaths,
    routes: impl IntoIterator<Item = &'a String>,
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
                && account.parsed_kind() == Some(RouteKind::Oauth2)
                && store.get_secret(account.id)?.is_some()
            {
                accounts.push((route.clone(), account.id));
            }
        }
        Ok(accounts)
    };
    read().map_err(|e: crate::store::StoreError| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::UpsertAccount;

    /// A laptop with an OAuth account per route, each holding `sealed-1`.
    fn laptop(routes: &[&str]) -> (StatePaths, Vec<[u8; 16]>) {
        let root = std::env::temp_dir().join(format!("latch-moving-{}", uuid::Uuid::now_v7()));
        let paths = StatePaths::from_root(root, None);
        paths.ensure_dirs().unwrap();
        let mut store = Store::open(&paths.db_file).unwrap();
        let owner_id = store.ensure_local_owner(1).unwrap();
        let mut ids = Vec::new();
        for route_key in routes {
            let account = store
                .upsert_account(&UpsertAccount {
                    owner_id,
                    route_key,
                    kind: "oauth2",
                    destination_origin: "https://mcp.example",
                    issuer: None,
                    token_origin: None,
                    config_json: "{}",
                    now_ms: 1,
                })
                .unwrap();
            store
                .put_secrets(&[(account.id, b"sealed-1".to_vec())], 1)
                .unwrap();
            ids.push(account.id);
        }
        (paths, ids)
    }

    /// Only the copy that was sent is deleted, and a route whose copy stays is not reported
    /// as moved.
    #[tokio::test]
    async fn a_move_deletes_only_what_it_sent() {
        let names = ["gone", "login", "refused", "unread"];
        let (paths, ids) = laptop(&names);
        let routes = names.map(str::to_owned);
        let mut moving = Moving::lock(&paths, &routes).await.unwrap();
        for id in &ids[..3] {
            assert!(moving.sends(*id, b"sealed-1"));
        }
        assert!(!moving.sends([9; 16], b"sealed-1"), "it is not locked");
        // A login during the move. The generation is 1 again; the secret is not the same.
        let mut store = Store::open(&paths.db_file).unwrap();
        store.delete_secret(ids[1]).unwrap();
        store
            .put_secrets(&[(ids[1], b"sealed-2".to_vec())], 2)
            .unwrap();

        let (moved, kept) = moving.settle(&paths, |route| route != "refused");
        assert_eq!(moved, ["gone"]);
        let kept: Vec<&str> = kept.iter().map(|k| k.route.as_str()).collect();
        assert_eq!(kept, ["login", "refused"]);
        let held = |id| store.get_secret(id).unwrap().map(|s| s.ciphertext);
        assert_eq!(
            ids.into_iter().map(held).collect::<Vec<_>>(),
            [
                None,
                Some(b"sealed-2".to_vec()),
                Some(b"sealed-1".to_vec()),
                Some(b"sealed-1".to_vec())
            ]
        );
        let _ = std::fs::remove_dir_all(&paths.root);
    }

    /// A copy that can't be deleted is reported as not moved, with what to do.
    #[tokio::test]
    async fn a_failed_delete_is_not_a_move() {
        let (paths, ids) = laptop(&["linear"]);
        let mut moving = Moving::lock(&paths, &["linear".to_owned()]).await.unwrap();
        assert!(moving.sends(ids[0], b"sealed-1"));
        let mut broken = paths.clone();
        broken.db_file.clone_from(&paths.root);
        let (moved, kept) = moving.settle(&broken, |_| true);
        assert!(moved.is_empty());
        assert!(
            kept[0].reason.contains("revoke linear"),
            "{}",
            kept[0].reason
        );
        let _ = std::fs::remove_dir_all(&paths.root);
    }
}
