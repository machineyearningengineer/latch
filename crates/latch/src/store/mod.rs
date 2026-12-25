//! Local SQLite persistence layer backed by STRICT tables and centralized queries.

mod browser;
mod browser_leases;
mod calls;
pub mod inbox;
pub mod ledger;
pub mod m2;
pub mod m4;
pub mod queries;
pub mod queries_browser;
pub mod queries_inbox;
pub mod schema;
pub mod tasks;
mod upstream_sessions;

pub use calls::CalledTool;

pub use browser::{BrowserGate, BrowserGrant, BrowserRelaxation, RelaxationScope};
pub use browser_leases::{
    AgentGrant, BrowserLease, BrowserRevoke, REVOCATION_PAGE, Revocation, SessionLinks,
};

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use thiserror::Error;
use uuid::Uuid;

/// Local operator principal subject inside `~/.latch/state.db`.
pub const LOCAL_OWNER_SUBJECT: &str = "local-owner";

/// Errors returned by the SQLite store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error(
        "another process changed this credential at the same time; nothing was stored, try again"
    )]
    SecretChanged,
    #[error("gate requires valid operator presence for this request (Hub operators use --passkey)")]
    Presence,
    #[error("delegated lease identity conflicts with stored lineage")]
    LeaseConflict,
    #[error("delegated lease limit reached for this root")]
    ChildLimit,
    #[error("stop the running daemon or Hub before upgrading the database: {0}")]
    MigrationBusy(String),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid 16-byte UUID stored in column '{0}'")]
    InvalidUuid(&'static str),
    #[error(
        "master key does not match this database — restore your Keychain/backup key, or re-add/re-login routes"
    )]
    MasterKeyMismatch,
    #[error(
        "database schema v{db_ver} is newer than this latch binary (supports up to v{supported}) — upgrade the installed latch executable and restart the daemon"
    )]
    UnsupportedSchemaVersion { db_ver: i64, supported: i64 },
    #[error(
        "database schema v{db_ver} needs v{required}. Upgrade the installed daemon and run 'latch up --restart' when idle. The database has not been upgraded."
    )]
    DaemonUpgradeRequired { db_ver: i64, required: i64 },
}

/// Account row describing a configured local or remote upstream route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRow {
    pub id: [u8; 16],
    pub owner_id: [u8; 16],
    pub route_key: String,
    pub kind: String,
    pub destination_origin: String,
    pub issuer: Option<String>,
    pub token_origin: Option<String>,
    pub config_json: String,
    pub updated_at_ms: i64,
}

impl AccountRow {
    /// Returns this account's typed [`crate::config::RouteKind`].
    #[must_use]
    pub fn parsed_kind(&self) -> Option<crate::config::RouteKind> {
        crate::config::RouteKind::parse(&self.kind)
    }
}

/// Parameters to upsert an [`AccountRow`].
#[derive(Debug, Clone)]
pub struct UpsertAccount<'a> {
    pub owner_id: [u8; 16],
    pub route_key: &'a str,
    pub kind: &'a str,
    pub destination_origin: &'a str,
    pub issuer: Option<&'a str>,
    pub token_origin: Option<&'a str>,
    pub config_json: &'a str,
    pub now_ms: i64,
}

/// Encrypted secret payload + CAS generation counter from `account_secrets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSecretRow {
    pub generation: i64,
    pub ciphertext: Vec<u8>,
    pub rotated_at_ms: i64,
}

/// Result of an atomic `BEGIN IMMEDIATE` generation CAS rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a conflict stored nothing"]
pub enum CasOutcome {
    Updated { new_generation: i64 },
    Conflict,
}

impl CasOutcome {
    /// The new generation, or an error if nothing was stored.
    pub fn stored(self) -> Result<i64, StoreError> {
        match self {
            Self::Updated { new_generation } => Ok(new_generation),
            Self::Conflict => Err(StoreError::SecretChanged),
        }
    }
}

/// Pinned upstream MCP session record (`Mcp-Session-Id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSessionRow {
    pub session_id: String,
    pub protocol_ver: String,
    pub updated_at_ms: i64,
}

/// Pending OAuth PKCE authorization state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthPendingRow {
    pub route_key: String,
    pub pkce_verifier_ct: Vec<u8>,
    pub expires_at_ms: i64,
}

/// Recorded audit ledger event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    pub id: [u8; 16],
    pub lease_id: [u8; 16],
    pub principal_id: [u8; 16],
    pub route: String,
    pub model: Option<String>,
    pub decision: i64,
    pub status: i64,
    pub latency_us: i64,
    pub cost_micros: i64,
}

/// Input parameters for recording a new audit ledger event.
#[derive(Debug, Clone)]
pub struct NewEvent<'a> {
    pub lease_id: [u8; 16],
    pub principal_id: [u8; 16],
    pub on_behalf_of_id: Option<[u8; 16]>,
    pub route: &'a str,
    pub model: Option<&'a str>,
    pub decision: i64,
    pub status: i64,
    pub latency_us: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub cost_micros: i64,
    pub pricing_ver: Option<&'a str>,
}

/// Handle to the local `STRICT` SQLite database.
pub struct Store {
    path: Option<std::path::PathBuf>,
    conn: Connection,
}

impl Store {
    /// Opens or creates the SQLite database at `path` with `0600` permissions on Unix.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_file(path, false)
    }

    /// Only the daemon holding the directory's exclusive lock may upgrade its store.
    pub(crate) fn open_at_daemon_start(path: &Path) -> Result<Self, StoreError> {
        Self::open_file(path, true)
    }

    fn open_file(path: &Path, daemon_start: bool) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        schema::initialize_file(&conn, Some(path), daemon_start)?;
        Ok(Self {
            conn,
            path: Some(path.canonicalize()?),
        })
    }

    /// Opens an ephemeral in-memory database (used in tests and ephemeral CI runs).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        schema::initialize(&conn)?;
        Ok(Self { conn, path: None })
    }

    /// Runs an online SQLite backup into `dest_path` (safe under concurrent WAL readers/writers).
    pub fn backup_to_file(&self, dest_path: &Path) -> Result<(), StoreError> {
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut dst = Connection::open(dest_path)?;
        let backup = rusqlite::backup::Backup::new(&self.conn, &mut dst)?;
        backup.run_to_completion(64, std::time::Duration::from_millis(5), None)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Verifies `master_key` against the database's `key_canary`, or seeds the canary on first
    /// open (after verifying against any existing sealed `account_secrets` row on legacy DBs).
    pub fn verify_or_seed_master_key(
        &self,
        master_key: &crate::custody::crypto::MasterKey,
    ) -> Result<(), StoreError> {
        const CANARY_AAD: &[u8] = b"latch:master-key-canary:v1";
        const CANARY_PLAINTEXT: &[u8] = b"latch:ok:v1";

        let existing: Option<Vec<u8>> = self
            .conn
            .query_row(queries::SELECT_KEY_CANARY, [], |row| row.get(0))
            .optional()?;

        if let Some(blob) = existing {
            let plain = master_key
                .unseal(CANARY_AAD, &blob)
                .map_err(|_| StoreError::MasterKeyMismatch)?;
            if plain.as_slice() != CANARY_PLAINTEXT {
                return Err(StoreError::MasterKeyMismatch);
            }
            return Ok(());
        }

        // No canary yet: if the DB already holds sealed secrets for local-owner, verify the key
        // decrypts at least one row before seeding so a wrong key never poisons the canary.
        let owner_opt: Option<Vec<u8>> = self
            .conn
            .query_row(
                queries::SELECT_PRINCIPAL_BY_SUBJECT,
                [LOCAL_OWNER_SUBJECT],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(owner_raw) = owner_opt
            && let Ok(owner_id) = <[u8; 16]>::try_from(owner_raw.as_slice())
        {
            for acct in self.list_accounts(owner_id)? {
                if let Some(secret) = self.get_secret(acct.id)? {
                    master_key
                        .unseal(&acct.id, &secret.ciphertext)
                        .map_err(|_| StoreError::MasterKeyMismatch)?;
                    break;
                }
            }
        }

        let verifier = master_key
            .seal(CANARY_AAD, CANARY_PLAINTEXT)
            .map_err(|_| StoreError::MasterKeyMismatch)?;
        self.conn
            .execute(queries::INSERT_KEY_CANARY_IF_ABSENT, params![verifier])?;
        Ok(())
    }

    /// Ensures the local human owner principal exists and returns its 16-byte UUIDv7 ID.
    pub fn ensure_local_owner(&self, now_ms: i64) -> Result<[u8; 16], StoreError> {
        let existing: Option<Vec<u8>> = self
            .conn
            .query_row(
                queries::SELECT_PRINCIPAL_BY_SUBJECT,
                [LOCAL_OWNER_SUBJECT],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(bytes) = existing {
            return decode_uuid(&bytes, "principals.id");
        }

        let id = *Uuid::now_v7().as_bytes();
        self.conn.execute(
            queries::INSERT_PRINCIPAL,
            params![
                id.as_slice(),
                1i64, // human
                1i64, // owner
                LOCAL_OWNER_SUBJECT,
                Option::<&[u8]>::None,
                Option::<&[u8]>::None,
                Option::<&str>::None,
                Option::<&[u8]>::None,
                now_ms,
            ],
        )?;
        Ok(id)
    }

    /// Inserts or updates an account for `(owner_id, route_key)` and returns the current row.
    pub fn upsert_account(&self, input: &UpsertAccount<'_>) -> Result<AccountRow, StoreError> {
        let new_id = *Uuid::now_v7().as_bytes();
        self.conn.execute(
            queries::UPSERT_ACCOUNT,
            params![
                new_id.as_slice(),
                input.owner_id.as_slice(),
                input.route_key,
                input.kind,
                input.destination_origin,
                input.issuer,
                input.token_origin,
                input.config_json,
                input.now_ms,
            ],
        )?;
        self.get_account(input.owner_id, input.route_key)?
            .ok_or_else(|| StoreError::Sqlite(rusqlite::Error::QueryReturnedNoRows))
    }

    /// Fetches an account by `(owner_id, route_key)`.
    pub fn get_account(
        &self,
        owner_id: [u8; 16],
        route_key: &str,
    ) -> Result<Option<AccountRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_ACCOUNT_BY_OWNER_ROUTE,
                params![owner_id.as_slice(), route_key],
                map_account_row,
            )
            .optional()?
            .transpose()
    }

    /// Lists all accounts belonging to `owner_id`, ordered by `route_key`.
    pub fn list_accounts(&self, owner_id: [u8; 16]) -> Result<Vec<AccountRow>, StoreError> {
        let mut stmt = self.conn.prepare(queries::LIST_ACCOUNTS_BY_OWNER)?;
        let rows = stmt.query_map(params![owner_id.as_slice()], map_account_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Deletes an account and cascades its sealed secret.
    pub fn delete_account(&self, owner_id: [u8; 16], route_key: &str) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::DELETE_ACCOUNT_BY_OWNER_ROUTE,
            params![owner_id.as_slice(), route_key],
        )?;
        Ok(affected > 0)
    }

    /// Reads the current sealed secret and CAS generation for `account_id`.
    pub fn get_secret(&self, account_id: [u8; 16]) -> Result<Option<SealedSecretRow>, StoreError> {
        self.conn
            .query_row(
                queries::SELECT_ACCOUNT_SECRET,
                params![account_id.as_slice()],
                |row| {
                    Ok(SealedSecretRow {
                        generation: row.get(0)?,
                        ciphertext: row.get(1)?,
                        rotated_at_ms: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Stores initial secret or atomically rotates via `BEGIN IMMEDIATE` + `generation` CAS.
    pub fn put_or_cas_secret(
        &mut self,
        account_id: [u8; 16],
        expected_generation: Option<i64>,
        ciphertext: &[u8],
        now_ms: i64,
    ) -> Result<CasOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = match expected_generation {
            None => {
                // Replace if absent; if already present, caller had a stale None view -> Conflict.
                let existing: Option<i64> = tx
                    .query_row(
                        queries::SELECT_ACCOUNT_SECRET,
                        params![account_id.as_slice()],
                        |row| row.get(0),
                    )
                    .optional()?;
                if existing.is_some() {
                    CasOutcome::Conflict
                } else {
                    tx.execute(
                        queries::INSERT_ACCOUNT_SECRET,
                        params![account_id.as_slice(), ciphertext, now_ms],
                    )?;
                    CasOutcome::Updated { new_generation: 1 }
                }
            }
            Some(expected_gen) => {
                let updated = tx.execute(
                    queries::CAS_UPDATE_ACCOUNT_SECRET,
                    params![account_id.as_slice(), ciphertext, now_ms, expected_gen],
                )?;
                if updated == 1 {
                    CasOutcome::Updated {
                        new_generation: expected_gen + 1,
                    }
                } else {
                    CasOutcome::Conflict
                }
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Stores every secret, over whatever each account has, or none of them.
    pub(crate) fn put_secrets(
        &mut self,
        secrets: &[([u8; 16], Vec<u8>)],
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (account_id, ciphertext) in secrets {
            let generation: Option<i64> = tx
                .query_row(
                    queries::SELECT_ACCOUNT_SECRET,
                    params![account_id.as_slice()],
                    |row| row.get(0),
                )
                .optional()?;
            match generation {
                None => tx.execute(
                    queries::INSERT_ACCOUNT_SECRET,
                    params![account_id.as_slice(), ciphertext, now_ms],
                )?,
                Some(generation) => tx.execute(
                    queries::CAS_UPDATE_ACCOUNT_SECRET,
                    params![account_id.as_slice(), ciphertext, now_ms, generation],
                )?,
            };
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes stored secret material for `account_id` (used on revoke/logout).
    pub fn delete_secret(&self, account_id: [u8; 16]) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::DELETE_ACCOUNT_SECRET,
            params![account_id.as_slice()],
        )?;
        Ok(affected > 0)
    }

    /// Deletes the account's secret only if it is still `ciphertext`. A login or refresh since
    /// then has sealed another, which stays.
    pub(crate) fn delete_secret_if(
        &self,
        account_id: [u8; 16],
        ciphertext: &[u8],
    ) -> Result<bool, StoreError> {
        let affected = self.conn.execute(
            queries::DELETE_THIS_ACCOUNT_SECRET,
            params![account_id.as_slice(), ciphertext],
        )?;
        Ok(affected > 0)
    }

    /// Records a pending OAuth PKCE authorization state.
    pub fn put_oauth_pending(
        &self,
        state: &str,
        route_key: &str,
        pkce_verifier_ct: &[u8],
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            queries::INSERT_OAUTH_PENDING,
            params![state, route_key, pkce_verifier_ct, expires_at_ms],
        )?;
        Ok(())
    }

    /// Atomically consumes a pending OAuth PKCE state if present and unexpired.
    pub fn take_oauth_pending(
        &mut self,
        state: &str,
        now_ms: i64,
    ) -> Result<Option<OAuthPendingRow>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<OAuthPendingRow> = tx
            .query_row(queries::SELECT_OAUTH_PENDING, params![state], |r| {
                Ok(OAuthPendingRow {
                    route_key: r.get(0)?,
                    pkce_verifier_ct: r.get(1)?,
                    expires_at_ms: r.get(2)?,
                })
            })
            .optional()?;
        if row.is_some() {
            tx.execute(queries::DELETE_OAUTH_PENDING, params![state])?;
        }
        tx.commit()?;
        Ok(row.filter(|r| now_ms < r.expires_at_ms))
    }

    /// Appends a UUIDv7 audit event to the ledger.
    pub fn record_event(&self, event: &NewEvent<'_>) -> Result<[u8; 16], StoreError> {
        let id = *Uuid::now_v7().as_bytes();
        self.conn.execute(
            queries::INSERT_EVENT,
            params![
                id.as_slice(),
                event.lease_id.as_slice(),
                event.principal_id.as_slice(),
                event.on_behalf_of_id.as_ref().map(<[u8; 16]>::as_slice),
                event.route,
                event.model,
                event.decision,
                event.status,
                event.latency_us,
                event.input_tokens,
                event.output_tokens,
                event.cache_read_tokens,
                event.cache_write_tokens,
                event.cost_micros,
                event.pricing_ver,
            ],
        )?;
        Ok(id)
    }

    /// Lists the most recent `limit` audit events across all routes (keyset seek).
    pub fn list_recent_events(&self, limit: i64) -> Result<Vec<EventRecord>, StoreError> {
        let max_cursor = [0xFFu8; 16];
        let mut stmt = self.conn.prepare(queries::LIST_RECENT_EVENTS)?;
        let rows = stmt.query_map(params![max_cursor.as_slice(), limit], map_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists the most recent `limit` audit events for a specific route.
    pub fn list_recent_events_by_route(
        &self,
        route: &str,
        limit: i64,
    ) -> Result<Vec<EventRecord>, StoreError> {
        let max_cursor = [0xFFu8; 16];
        let mut stmt = self.conn.prepare(queries::LIST_RECENT_EVENTS_BY_ROUTE)?;
        let rows = stmt.query_map(params![route, max_cursor.as_slice(), limit], map_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }
}

fn map_account_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<AccountRow, StoreError>> {
    let id_vec: Vec<u8> = row.get(0)?;
    let owner_vec: Vec<u8> = row.get(1)?;
    let route_key: String = row.get(2)?;
    let kind: String = row.get(3)?;
    let destination_origin: String = row.get(4)?;
    let issuer: Option<String> = row.get(5)?;
    let token_origin: Option<String> = row.get(6)?;
    let config_json: String = row.get(7)?;
    let updated_at_ms: i64 = row.get(8)?;

    Ok(Ok(AccountRow {
        id: match decode_uuid(&id_vec, "accounts.id") {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        },
        owner_id: match decode_uuid(&owner_vec, "accounts.owner_id") {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        },
        route_key,
        kind,
        destination_origin,
        issuer,
        token_origin,
        config_json,
        updated_at_ms,
    }))
}

fn map_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<EventRecord, StoreError>> {
    let id_vec: Vec<u8> = row.get(0)?;
    let lease_vec: Vec<u8> = row.get(1)?;
    let principal_vec: Vec<u8> = row.get(2)?;
    let route: String = row.get(3)?;
    let model: Option<String> = row.get(4)?;
    let decision: i64 = row.get(5)?;
    let status: i64 = row.get(6)?;
    let latency_us: i64 = row.get(7)?;
    let cost_micros: i64 = row.get(8)?;

    Ok(Ok(EventRecord {
        id: match decode_uuid(&id_vec, "events.id") {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        },
        lease_id: match decode_uuid(&lease_vec, "events.lease_id") {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        },
        principal_id: match decode_uuid(&principal_vec, "events.principal_id") {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        },
        route,
        model,
        decision,
        status,
        latency_us,
        cost_micros,
    }))
}

pub(crate) fn decode_uuid(bytes: &[u8], col: &'static str) -> Result<[u8; 16], StoreError> {
    bytes.try_into().map_err(|_| StoreError::InvalidUuid(col))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_generation_cas_prevents_lost_updates() {
        let mut store = Store::open_in_memory().unwrap();
        let owner = store.ensure_local_owner(1_000).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "porkbun",
                kind: "oauth2",
                destination_origin: "https://mcp.porkbun.com",
                issuer: Some("https://mcp.porkbun.com"),
                token_origin: Some("https://mcp.porkbun.com"),
                config_json: "{}",
                now_ms: 1_000,
            })
            .unwrap();

        assert_eq!(
            store
                .put_or_cas_secret(acct.id, None, b"ct-v1", 1_001)
                .unwrap(),
            CasOutcome::Updated { new_generation: 1 }
        );
        // Second initial insert must conflict.
        assert_eq!(
            store
                .put_or_cas_secret(acct.id, None, b"ct-race", 1_002)
                .unwrap(),
            CasOutcome::Conflict
        );
        // Valid CAS rotation advances generation 1 -> 2.
        assert_eq!(
            store
                .put_or_cas_secret(acct.id, Some(1), b"ct-v2", 1_003)
                .unwrap(),
            CasOutcome::Updated { new_generation: 2 }
        );
        // Stale generation 1 now conflicts.
        assert_eq!(
            store
                .put_or_cas_secret(acct.id, Some(1), b"ct-stale", 1_004)
                .unwrap(),
            CasOutcome::Conflict
        );
        let latest = store.get_secret(acct.id).unwrap().unwrap();
        assert_eq!(latest.generation, 2);
        assert_eq!(latest.ciphertext, b"ct-v2");
    }

    #[test]
    fn upstream_session_and_oauth_pending_round_trip() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .upsert_upstream_session(
                "executor-google",
                "default",
                "sess-abc",
                "2025-11-25",
                2_000,
            )
            .unwrap();
        let sess = store
            .get_upstream_session("executor-google", "default")
            .unwrap()
            .unwrap();
        assert_eq!(sess.session_id, "sess-abc");

        store
            .put_oauth_pending("state-1", "porkbun", b"ct-pkce", 5_000)
            .unwrap();
        let taken = store.take_oauth_pending("state-1", 3_000).unwrap().unwrap();
        assert_eq!(taken.route_key, "porkbun");
        // Single-use consume.
        assert!(
            store
                .take_oauth_pending("state-1", 3_001)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn master_key_canary_seeds_and_detects_mismatch_on_fresh_and_legacy_dbs() {
        let mut store = Store::open_in_memory().unwrap();
        let key_a = crate::custody::crypto::MasterKey::generate().unwrap();
        let key_b = crate::custody::crypto::MasterKey::generate().unwrap();

        // Simulate pre-canary DB containing a sealed secret encrypted with key_a.
        let owner = store.ensure_local_owner(1_000).unwrap();
        let acct = store
            .upsert_account(&UpsertAccount {
                owner_id: owner,
                route_key: "openai",
                kind: "api-key",
                destination_origin: "https://api.openai.com",
                issuer: None,
                token_origin: None,
                config_json: "{}",
                now_ms: 1_000,
            })
            .unwrap();
        let ct = key_a.seal(&acct.id, b"secret").unwrap();
        store
            .put_or_cas_secret(acct.id, None, &ct, 1_001)
            .unwrap()
            .stored()
            .unwrap();

        // Wrong key must fail loudly before seeding a bad canary.
        assert!(matches!(
            store.verify_or_seed_master_key(&key_b),
            Err(StoreError::MasterKeyMismatch)
        ));

        // Right key verifies against existing secret and seeds the canary.
        store.verify_or_seed_master_key(&key_a).unwrap();

        // Subsequent checks fail fast against the canary for a mismatched key.
        assert!(matches!(
            store.verify_or_seed_master_key(&key_b),
            Err(StoreError::MasterKeyMismatch)
        ));
        store.verify_or_seed_master_key(&key_a).unwrap();
    }
}
