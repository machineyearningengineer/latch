//! Single-writer OAuth token refresh (`tokio::sync::Mutex` + cross-process `File::lock` + SQLite CAS on the exact secret read).

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use url::Url;
use zeroize::Zeroizing;

use crate::custody::client_auth::{RefreshResponse, TokenError, token_request};
use crate::custody::crypto::MasterKey;
use crate::custody::http::{build_safe_client, validate_outbound_url};
use crate::custody::moving::how_to_settle;
use crate::custody::oauth::{expires_at_ms, now_unix_ms};
use crate::custody::{CustodyError, NotRenewed, OAuthTokenSet, renewal};
use crate::secret::SecretBytes;
use crate::store::home_move::What;
use crate::store::{CasOutcome, SealedSecretRow, Store};

/// Refresh window ahead of token expiry (60 seconds).
const REFRESH_SKEW_MS: i64 = 60_000;

/// The longest a refresh request to the provider may take.
const REFRESH_TIMEOUT: Duration = Duration::from_secs(20);

/// How often a refresh tries again for the lock another one holds.
pub(super) const LOCK_RETRY: Duration = Duration::from_millis(25);

/// How long a stopping process waits for refreshes already sent: past the request's own
/// timeout, with room for the address check before it and the store after it.
pub const REFRESH_DRAIN: Duration = Duration::from_secs(45);

/// How long a request waits for a refresh or a move of its token that is under way: past the
/// provider's time to answer, so that a slow refresh is waited for.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// Held by whoever refreshes an account's token or moves it to another machine, one at a time
/// across every process that shares the lock directory.
pub(crate) struct AccountLock {
    _in_process: tokio::sync::OwnedMutexGuard<()>,
    _file: std::fs::File,
}

type AccountLockMap = HashMap<[u8; 16], Arc<tokio::sync::Mutex<()>>>;

/// Coordinates single-writer OAuth token refreshes per `account_id`.
#[derive(Clone)]
pub struct RefreshCoordinator {
    lock_dir: PathBuf,
    in_process: Arc<Mutex<AccountLockMap>>,
}

impl RefreshCoordinator {
    /// Creates a coordinator storing cross-process lock files under `lock_dir`.
    pub fn new(lock_dir: PathBuf) -> Result<Self, CustodyError> {
        std::fs::create_dir_all(&lock_dir)?;
        Ok(Self {
            lock_dir,
            in_process: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn account_mutex(&self, account_id: [u8; 16]) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self
            .in_process
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry(account_id)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Returns a fresh bearer token for `account_id`, executing at most one refresh
    /// across concurrent tasks and processes when the stored token is expired (or `force = true` after HTTP 401).
    pub async fn get_or_refresh_bearer(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        account_id: [u8; 16],
        route_key: &str,
        allow_loopback: bool,
        force: bool,
    ) -> Result<SecretBytes, CustodyError> {
        let rejected = if force {
            let store = Store::open(db_path)?;
            match store.get_secret(account_id)? {
                Some(row) => Some(row.ciphertext),
                // On its way to another machine: the same one is back if the move is refused.
                None => store.fence_of(account_id)?.map(|fence| fence.ciphertext),
            }
        } else {
            None
        };
        let route = (route_key, allow_loopback);
        let (token, _) = self
            .bearer_and_source(db_path, master_key, account_id, route, rejected.as_deref())
            .await?;
        Ok(token)
    }

    /// As [`Self::get_or_refresh_bearer`], with the stored secret, sealed, the token came from:
    /// what tells this credential from one stored after it. `rejected` is the one that the server
    /// no longer takes. All who were rejected with it share one refresh, however late they ask.
    pub async fn bearer_and_source(
        &self,
        db_path: &Path,
        master_key: &MasterKey,
        account_id: [u8; 16],
        (route_key, allow_loopback): (&str, bool),
        rejected: Option<&[u8]>,
    ) -> Result<(SecretBytes, Vec<u8>), CustodyError> {
        let usable = |row: &SealedSecretRow, tokens: &OAuthTokenSet| {
            rejected != Some(row.ciphertext.as_slice()) && !is_expiring(tokens, now_unix_ms())
        };
        // Fast path without taking refresh lock if token is still fresh and was not rejected.
        {
            let store = Store::open(db_path)?;
            match store.get_secret(account_id)? {
                Some(row) => {
                    let tokens = decode_tokens(master_key, account_id, &row.ciphertext)?;
                    if usable(&row, &tokens) {
                        let token = SecretBytes::from_vec(tokens.access_token.into_bytes());
                        return Ok((token, row.ciphertext));
                    }
                }
                // On its way to another machine: once the move ends, it may be back.
                None if store.fence_of(account_id)?.is_some() => {}
                None => return Err(no_token(&store, account_id, route_key)),
            }
        }

        // A caller dropped while it waits for either lock, as when an agent cancels its call,
        // asks for no refresh.
        // 1. In-process single-flight mutex per account_id.
        // 2. Cross-process advisory flock on lock file (held across re-read + refresh + CAS).
        let lock = self.lock(account_id, route_key, LOCK_WAIT).await?;

        // 3. Re-read under lock: if another task/process already refreshed, reuse immediately.
        let (current, current_tokens) = {
            let store = Store::open(db_path)?;
            let Some(row) = store.get_secret(account_id)? else {
                return Err(no_token(&store, account_id, route_key));
            };
            let tokens = decode_tokens(master_key, account_id, &row.ciphertext)?;
            if usable(&row, &tokens) {
                let token = SecretBytes::from_vec(tokens.access_token.into_bytes());
                return Ok((token, row.ciphertext));
            }
            (row, tokens)
        };

        // From here the refresh runs to the end on its own: a caller dropped after the provider
        // rotated the refresh token must not lose the new one before it is stored. The caller,
        // dropped, never uses the result.
        let refresh = refresh_locked(
            db_path.to_owned(),
            master_key.clone(),
            account_id,
            route_key.to_owned(),
            allow_loopback,
            (current, current_tokens),
            lock,
        );
        tokio::spawn(refresh)
            .await
            .map_err(|e| CustodyError::OAuth(format!("token refresh stopped: {e}")))?
    }

    /// Waits up to `wait` for the account's lock.
    pub(crate) async fn lock(
        &self,
        account_id: [u8; 16],
        route_key: &str,
        wait: Duration,
    ) -> Result<AccountLock, CustodyError> {
        let locked = async {
            Ok(AccountLock {
                _in_process: self.account_mutex(account_id).lock_owned().await,
                _file: self.acquire_flock(account_id).await?,
            })
        };
        tokio::time::timeout(wait, locked)
            .await
            .unwrap_or_else(|_| {
                Err(CustodyError::Busy {
                    route_key: route_key.to_owned(),
                })
            })
    }

    /// Waits for the lock, which another process, or another coordinator in this one, may hold
    /// across a request to the provider. It tries again and again rather than block a thread:
    /// a blocked one could neither be cancelled nor let the process exit.
    async fn acquire_flock(&self, account_id: [u8; 16]) -> Result<std::fs::File, CustodyError> {
        let file = lock_file(&self.lock_dir, account_id)?;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) => tokio::time::sleep(LOCK_RETRY).await,
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }
}

/// The file that stands for the account's lock across processes, not locked yet.
pub(super) fn lock_file(lock_dir: &Path, account_id: [u8; 16]) -> std::io::Result<std::fs::File> {
    let mut hex = String::with_capacity(32);
    for b in account_id {
        hex.push_str(&format!("{b:02x}"));
    }
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_dir.join(format!("{hex}.lock")))
}

/// The refresh itself, under the account's lock, from asking the provider to storing the new token.
async fn refresh_locked(
    db_path: PathBuf,
    master_key: MasterKey,
    account_id: [u8; 16],
    route_key: String,
    allow_loopback: bool,
    (current, current_tokens): (SealedSecretRow, OAuthTokenSet),
    _lock: AccountLock,
) -> Result<(SecretBytes, Vec<u8>), CustodyError> {
    // Execute single upstream refresh request.
    // `_sent` holds a stopping process until the new token is stored.
    let refresh_token = current_tokens.refresh_token.as_deref();
    let renewed = match refresh_token.filter(|token| !token.is_empty()) {
        Some(token) => execute_refresh(&current_tokens, token, &route_key, allow_loopback).await,
        None => Err(CustodyError::AuthRequired {
            route_key: route_key.clone(),
            why: Some(NotRenewed::NoRefreshToken),
        }),
    };
    let (refreshed, _sent) = renewed.inspect_err(|e| {
        let over = is_expiring(&current_tokens, now_unix_ms());
        renewal::note(&db_path, account_id, (&current, over), &route_key, e);
    })?;
    let access_bytes = refreshed.access_token.as_bytes().to_vec();

    let serialized = Zeroizing::new(
        serde_json::to_vec(&refreshed)
            .map_err(|e| CustodyError::OAuth(format!("token serialize failed: {e}")))?,
    );
    let sealed = master_key.seal(&account_id, &serialized)?;

    let mut store = Store::open(&db_path)?;
    let cas = store.put_or_cas_secret(account_id, Some(&current), &sealed, now_unix_ms())?;

    match cas {
        CasOutcome::Updated { .. } => Ok((SecretBytes::from_vec(access_bytes), sealed)),
        CasOutcome::Conflict => {
            // The login was revoked or replaced meanwhile. What came back is dropped, and what
            // is stored now, if it is a login, is used.
            let latest =
                store
                    .get_secret(account_id)?
                    .ok_or_else(|| CustodyError::AuthRequired {
                        route_key: route_key.clone(),
                        why: None,
                    })?;
            let winning = decode_tokens(&master_key, account_id, &latest.ciphertext)?;
            let token = SecretBytes::from_vec(winning.access_token.into_bytes());
            Ok((token, latest.ciphertext))
        }
    }
}

/// Refreshes sent from this process and not yet stored, and whether it is stopping.
#[derive(Default)]
struct Admission {
    state: Mutex<(bool, usize)>,
}

static ADMISSION: Admission = Admission {
    state: Mutex::new((false, 0)),
};

/// Counts a sent refresh until it is stored or fails, however its task ends.
struct Sent(&'static Admission);

impl Admission {
    fn lock(&self) -> std::sync::MutexGuard<'_, (bool, usize)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// None once the process is stopping.
    fn admit(&'static self) -> Option<Sent> {
        let mut state = self.lock();
        if state.0 {
            return None;
        }
        state.1 += 1;
        Some(Sent(self))
    }

    async fn drain(&self, close: bool, wait: Duration) -> bool {
        if close {
            self.lock().0 = true;
        }
        let end = tokio::time::Instant::now() + wait;
        while self.lock().1 > 0 {
            if tokio::time::Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.1 = state.1.saturating_sub(1);
    }
}

/// Waits, up to `wait`, for every refresh this process sent to be stored. True if none is left.
pub async fn drain_refreshes(wait: Duration) -> bool {
    ADMISSION.drain(false, wait).await
}

/// Lets refreshes be sent again, as when a daemon that meant to hand over to a new build keeps
/// serving instead.
pub fn reopen_refreshes() {
    ADMISSION.lock().0 = false;
}

/// For a process that is exiting: sends no further refresh, then waits, up to `wait`, for
/// every one already sent, so none is dropped after the provider rotated the refresh token and
/// before latch stored the new one. True if none is left.
pub async fn close_refreshes(wait: Duration) -> bool {
    ADMISSION.drain(true, wait).await
}

/// Why the account has no token to use: it is held for an unsettled move, or needs a login.
fn no_token(store: &Store, account_id: [u8; 16], route_key: &str) -> CustodyError {
    let route_key = route_key.to_owned();
    if let (Ok(Some(record)), Ok(me)) = (store.home_move(), store.machine_id())
        && record.under_way()
        && let Some(item) = record.routes.get(&route_key)
        && item.what == What::Login
    {
        let settle = record.command(&me);
        return CustodyError::Moving { route_key, settle };
    }
    match store.fence_of(account_id) {
        Ok(Some(fence)) => CustodyError::Held {
            settle: how_to_settle(store, &fence, &route_key),
            route_key,
        },
        Ok(None) => CustodyError::AuthRequired {
            route_key,
            why: None,
        },
        Err(e) => e.into(),
    }
}

fn is_expiring(tokens: &OAuthTokenSet, now_ms: i64) -> bool {
    match tokens.expires_at_ms {
        Some(exp) => now_ms.saturating_add(REFRESH_SKEW_MS) >= exp,
        None => false,
    }
}

fn decode_tokens(
    master_key: &MasterKey,
    account_id: [u8; 16],
    ciphertext: &[u8],
) -> Result<OAuthTokenSet, CustodyError> {
    let raw = master_key.unseal(&account_id, ciphertext)?;
    serde_json::from_slice(raw.as_slice())
        // The parser's error can quote a token.
        .map_err(|_| CustodyError::OAuth("the stored login can't be read".to_owned()))
}

async fn execute_refresh(
    current: &OAuthTokenSet,
    refresh_token: &str,
    route_key: &str,
    allow_loopback: bool,
) -> Result<(OAuthTokenSet, Sent), CustodyError> {
    let url = Url::parse(&current.token_endpoint)
        .map_err(|e| CustodyError::OAuth(format!("invalid token_endpoint: {e}")))?;
    let not_renewed = |why| CustodyError::NotRenewed {
        route_key: route_key.to_owned(),
        why,
    };
    validate_outbound_url(&url, allow_loopback)
        .await
        .map_err(|e| {
            not_renewed(match e {
                CustodyError::SsrfBlocked(_) => NotRenewed::Blocked,
                // Its name can't be looked up.
                _ => NotRenewed::NoAnswer,
            })
        })?;
    // Admitted only now, the address checked, just before the request goes: from here the
    // provider may rotate the refresh token, so a stopping process waits for this one, which
    // its timeout bounds, until the new token is stored. A process already stopping sends none.
    let sent = ADMISSION.admit().ok_or_else(|| {
        CustodyError::OAuth("latch is stopping; the token was not refreshed".to_owned())
    })?;

    let client = build_safe_client(REFRESH_TIMEOUT)?;
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    // MCP wants it in every token request, and RFC 8707 has it in a refresh too.
    if let Some(resource) = &current.resource {
        form.push(("resource", resource));
    }
    let request = token_request(
        client.post(url),
        form,
        &current.client_id,
        current.client_secret.as_deref(),
        &current.token_endpoint_auth_method,
    );

    let resp = request
        .send()
        .await
        .map_err(|_| not_renewed(NotRenewed::NoAnswer))?;

    let status = resp.status();
    let body = resp.text().await;
    let raw_body = Zeroizing::new(match body {
        Ok(body) => body,
        // The status says enough.
        Err(_) if !status.is_success() => String::new(),
        Err(_) => return Err(not_renewed(NotRenewed::NoAnswer)),
    });
    let refusal = TokenError::parse(&raw_body);
    if !status.is_success() || refusal.is_some() {
        let status = status.as_u16();
        return Err(renewal::refused(route_key, status, refusal.as_ref()));
    }
    // A parser's error can quote the answer, and so a token in it.
    let parsed =
        RefreshResponse::parse(&raw_body).map_err(|_| not_renewed(NotRenewed::Unusable))?;

    let tokens = OAuthTokenSet {
        access_token: parsed.access_token,
        refresh_token: parsed
            .refresh_token
            .filter(|token| !token.is_empty())
            .or_else(|| current.refresh_token.clone()),
        expires_at_ms: parsed.expires_in.map(expires_at_ms),
        token_type: parsed
            .token_type
            .unwrap_or_else(|| current.token_type.clone()),
        scope: parsed.scope.or_else(|| current.scope.clone()),
        client_id: current.client_id.clone(),
        client_secret: current.client_secret.clone(),
        token_endpoint: current.token_endpoint.clone(),
        token_endpoint_auth_method: current.token_endpoint_auth_method.clone(),
        issuer: current.issuer.clone(),
        resource: current.resource.clone(),
    };
    Ok((tokens, sent))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::store::UpsertAccount;

    /// A provider that answers each refresh after `delay` with `fresh-token-<n>` and
    /// `rt-<n>`, and an account whose stored token has expired.
    async fn expired_account(
        delay: Duration,
    ) -> (
        PathBuf,
        PathBuf,
        MasterKey,
        [u8; 16],
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let dir = std::env::temp_dir().join(format!("latch-refresh-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("state.db");
        let lock_dir = dir.join("locks");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let count = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(delay).await;
                let body = format!(
                    r#"{{"access_token":"fresh-token-{count}","refresh_token":"rt-{count}","expires_in":3600}}"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let key = MasterKey::generate().unwrap();
        let mut store = Store::open(&db_path).unwrap();
        let owner = store.ensure_local_owner(now_unix_ms()).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "porkbun",
                kind: "oauth2",
                destination_origin: &format!("http://{addr}"),
                issuer: Some(&format!("http://{addr}")),
                token_origin: Some(&format!("http://{addr}")),
                config_json: "{}",
                now_ms: now_unix_ms(),
            })
            .unwrap();

        let expired = OAuthTokenSet {
            access_token: "stale-token".to_owned(),
            refresh_token: Some("rt-0".to_owned()),
            expires_at_ms: Some(1_000), // expired
            token_type: "Bearer".to_owned(),
            scope: Some("api".to_owned()),
            client_id: "cid".to_owned(),
            client_secret: None,
            token_endpoint: format!("http://{addr}/token"),
            token_endpoint_auth_method: "none".to_owned(),
            issuer: format!("http://{addr}"),
            resource: None,
        };
        let ct = key
            .seal(&acct.id, &serde_json::to_vec(&expired).unwrap())
            .unwrap();
        store
            .put_or_cas_secret(acct.id, None, &ct, now_unix_ms())
            .unwrap()
            .stored()
            .unwrap();
        drop(store);

        (dir, lock_dir, key, acct.id, hits, server)
    }

    #[tokio::test]
    async fn eight_parallel_expired_calls_trigger_exactly_one_refresh() {
        let (dir, lock_dir, key, account, hits, server) =
            expired_account(Duration::from_millis(40)).await;
        let db_path = dir.join("state.db");
        let coord = RefreshCoordinator::new(lock_dir).unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = coord.clone();
            let p = db_path.clone();
            let k = key.clone();
            let id = account;
            handles.push(tokio::spawn(async move {
                c.get_or_refresh_bearer(&p, &k, id, "porkbun", true, false)
                    .await
            }));
        }

        for h in handles {
            let tok = h.await.unwrap().unwrap();
            assert_eq!(tok.as_slice(), b"fresh-token-1");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A caller dropped while the provider answers, as when an agent cancels its call, still
    /// leaves the rotated refresh token stored.
    #[tokio::test]
    async fn a_refresh_whose_caller_is_dropped_still_stores_the_new_token() {
        let (dir, lock_dir, key, account, hits, server) =
            expired_account(Duration::from_millis(300)).await;
        let db_path = dir.join("state.db");
        let coord = RefreshCoordinator::new(lock_dir).unwrap();
        let (c, p, k) = (coord.clone(), db_path.clone(), key.clone());
        let caller = tokio::spawn(async move {
            c.get_or_refresh_bearer(&p, &k, account, "porkbun", true, false)
                .await
        });
        while hits.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        // A process exiting now waits for the refresh first.
        assert!(drain_refreshes(Duration::from_secs(5)).await);

        let row = Store::open(&db_path)
            .unwrap()
            .get_secret(account)
            .unwrap()
            .unwrap();
        let stored = decode_tokens(&key, account, &row.ciphertext).unwrap();
        assert_eq!(
            stored.refresh_token.as_deref(),
            Some("rt-1"),
            "the rotated token was lost"
        );
        let tok = coord
            .get_or_refresh_bearer(&db_path, &key, account, "porkbun", true, false)
            .await
            .unwrap();
        assert_eq!(tok.as_slice(), b"fresh-token-1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A parser's error quotes what it can't read.
    #[test]
    fn a_stored_login_that_cannot_be_read_is_not_quoted() {
        let key = MasterKey::generate().unwrap();
        let sealed = key.seal(
            &[1; 16],
            br#"{"access_token":"at","expires_at_ms":"SECRET"}"#,
        );
        let err = decode_tokens(&key, [1; 16], &sealed.unwrap()).unwrap_err();
        assert!(!err.to_string().contains("SECRET"), "{err}");
    }

    /// A caller dropped while another process holds the lock, as when its agent cancels the
    /// call, asks the provider for nothing once the lock is free, and nothing it left behind
    /// keeps the process from exiting meanwhile.
    #[test]
    fn a_caller_dropped_while_it_waits_for_the_lock_sends_no_refresh() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (dir, lock_dir, key, account, hits, _server) =
            rt.block_on(expired_account(Duration::ZERO));
        let coord = RefreshCoordinator::new(lock_dir).unwrap();
        let db_path = dir.join("state.db");
        let ask = || {
            let (c, p, k) = (coord.clone(), db_path.clone(), key.clone());
            async move {
                c.get_or_refresh_bearer(&p, &k, account, "porkbun", true, false)
                    .await
            }
        };
        rt.block_on(async {
            let held = coord.acquire_flock(account).await.unwrap();
            let caller = tokio::spawn(ask());
            tokio::time::sleep(Duration::from_millis(100)).await;
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            drop(held);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(hits.load(Ordering::SeqCst), 0, "the refresh went out");
            assert_eq!(ask().await.unwrap().as_slice(), b"fresh-token-1");
        });

        let held = rt.block_on(coord.acquire_flock(account)).unwrap();
        let other = coord.clone();
        rt.spawn(async move { other.acquire_flock(account).await.map(drop) });
        std::thread::sleep(Duration::from_millis(100));
        let (exited, exits) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(rt);
            let _ = exited.send(());
        });
        let exits = exits.recv_timeout(Duration::from_secs(5));
        assert!(exits.is_ok(), "the lock kept the process from exiting");
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A request that needs a refresh while the token is moved waits only so long, then says so.
    #[tokio::test]
    async fn waiting_for_a_locked_account_ends() {
        let dir = std::env::temp_dir().join(format!("latch-lock-test-{}", uuid::Uuid::now_v7()));
        let short = Duration::from_millis(100);
        let mover = RefreshCoordinator::new(dir.clone()).unwrap();
        let held = mover.lock([1; 16], "porkbun", short).await.unwrap();
        // Another task of this process, and another process.
        for coord in [mover.clone(), RefreshCoordinator::new(dir.clone()).unwrap()] {
            let Err(err) = coord.lock([1; 16], "porkbun", short).await else {
                panic!("two hold one account");
            };
            assert!(matches!(err, CustodyError::Busy { .. }), "{err}");
            coord.lock([2; 16], "other", short).await.unwrap();
        }
        drop(held);
        mover.lock([1; 16], "porkbun", short).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stopping process sends no new refresh and waits for each one already sent.
    #[tokio::test]
    async fn a_stopping_process_sends_no_refresh_and_waits_for_sent_ones() {
        let admission: &'static Admission = Box::leak(Box::default());
        let sent = admission.admit().unwrap();
        let closing = tokio::spawn(admission.drain(true, Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !closing.is_finished(),
            "it did not wait for the sent refresh"
        );
        assert!(
            admission.admit().is_none(),
            "a refresh was sent while stopping"
        );
        drop(sent);
        assert!(closing.await.unwrap());
        assert!(admission.drain(false, Duration::ZERO).await);
    }

    /// Two coordinators share the lock files, as the MCP router and the HTTP proxy do. One
    /// waiting for the lock never stops the runtime the other needs to finish its refresh.
    #[test]
    fn a_refresh_waiting_for_the_lock_never_blocks_the_one_holding_it() {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (dir, lock_dir, key, account, hits, server) =
                    expired_account(Duration::from_millis(300)).await;
                let db_path = dir.join("state.db");
                let first = RefreshCoordinator::new(lock_dir.clone()).unwrap();
                let second = RefreshCoordinator::new(lock_dir).unwrap();
                let (p, k) = (db_path.clone(), key.clone());
                let holder = tokio::spawn(async move {
                    first
                        .get_or_refresh_bearer(&p, &k, account, "porkbun", true, false)
                        .await
                });
                while hits.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let waiter = second
                    .get_or_refresh_bearer(&db_path, &key, account, "porkbun", true, false)
                    .await
                    .unwrap();
                assert_eq!(holder.await.unwrap().unwrap().as_slice(), b"fresh-token-1");
                assert_eq!(waiter.as_slice(), b"fresh-token-1");
                server.abort();
                let _ = std::fs::remove_dir_all(&dir);
            });
            let _ = done_tx.send(());
        });
        assert!(
            done_rx.recv_timeout(Duration::from_secs(15)).is_ok(),
            "the refreshes deadlocked"
        );
    }
}
