//! STRICT SQLite DDL and migration bootstrapper.

use super::StoreError;
use rusqlite::Connection;
use std::path::Path;

/// Current schema version recorded in `schema_meta`.
pub const SCHEMA_VERSION: i64 = 3;

/// Exact STRICT DDL matching `ARCHITECTURE.md` section 5.
pub const SCHEMA_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_meta (
  version INTEGER PRIMARY KEY
) STRICT;

CREATE TABLE IF NOT EXISTS key_canary (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  verifier BLOB NOT NULL
) STRICT;

-- 1. IDENTITY
CREATE TABLE IF NOT EXISTS principals (
  id                 BLOB PRIMARY KEY,
  kind               INTEGER NOT NULL,
  role               INTEGER NOT NULL DEFAULT 3,
  subject            TEXT NOT NULL UNIQUE,
  owner_id           BLOB REFERENCES principals(id),
  invited_by         BLOB REFERENCES principals(id),
  key_alg            TEXT,
  public_key         BLOB,
  created_at_ms      INTEGER NOT NULL,
  revoked_at_ms      INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_principals_active_role ON principals(role) WHERE revoked_at_ms IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_pk ON principals(public_key) WHERE public_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_principals_owner ON principals(owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_principals_invited_by ON principals(invited_by) WHERE invited_by IS NOT NULL;

-- 2. CUSTODY (standard rowid B-tree on blob-heavy account_secrets)
CREATE TABLE IF NOT EXISTS accounts (
  id                 BLOB PRIMARY KEY,
  owner_id           BLOB NOT NULL REFERENCES principals(id),
  route_key          TEXT NOT NULL,
  kind               TEXT NOT NULL,
  destination_origin TEXT NOT NULL,
  issuer             TEXT,
  token_origin       TEXT,
  config_json        TEXT NOT NULL,
  updated_at_ms      INTEGER NOT NULL,
  UNIQUE(owner_id, route_key)
) STRICT;

CREATE TABLE IF NOT EXISTS account_secrets (
  account_id         BLOB PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  generation         INTEGER NOT NULL DEFAULT 1,
  ciphertext         BLOB NOT NULL,
  rotated_at_ms      INTEGER NOT NULL
) STRICT;

-- 3. AUTHORITY (content-addressed policies + leases + atomic single-use gates)
CREATE TABLE IF NOT EXISTS policies (
  hash               BLOB PRIMARY KEY,
  snapshot           BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS leases (
  id                 BLOB PRIMARY KEY,
  root_lease_id      BLOB NOT NULL,
  parent_id          BLOB REFERENCES leases(id),
  principal_id       BLOB NOT NULL REFERENCES principals(id),
  on_behalf_of_id    BLOB REFERENCES principals(id),
  dpop_jkt           BLOB,
  policy_hash        BLOB NOT NULL REFERENCES policies(hash),
  budget_micros      INTEGER,
  expires_at_ms      INTEGER NOT NULL,
  revoked_at_ms      INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_leases_active ON leases(principal_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_parent ON leases(parent_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_root ON leases(root_lease_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_obo ON leases(on_behalf_of_id, expires_at_ms) WHERE revoked_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_leases_exp ON leases(expires_at_ms) WHERE revoked_at_ms IS NULL;

CREATE TABLE IF NOT EXISTS revoked_jtis (
  jti                BLOB PRIMARY KEY,
  revoked_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS gates (
  id                 BLOB PRIMARY KEY,
  lease_id           BLOB NOT NULL REFERENCES leases(id),
  route              TEXT NOT NULL,
  request_digest     BLOB NOT NULL,
  display_summary    TEXT NOT NULL,
  status             INTEGER NOT NULL,
  expires_at_ms      INTEGER NOT NULL,
  decided_by         BLOB REFERENCES principals(id),
  decided_at_ms      INTEGER,
  consumed_at_ms     INTEGER,
  UNIQUE(lease_id, request_digest)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_gates_pending ON gates(expires_at_ms) WHERE status = 0;

-- 4. OPERATIONAL STATE (repo trust, stateful MCP sessions, paired hubs, pending OAuth)
CREATE TABLE IF NOT EXISTS repo_trust (
  repo_path          TEXT PRIMARY KEY,
  manifest_hash      BLOB NOT NULL,
  trusted_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS upstream_sessions (
  route_key          TEXT NOT NULL,
  client_key         TEXT NOT NULL,
  session_id         TEXT NOT NULL,
  protocol_ver       TEXT NOT NULL,
  updated_at_ms      INTEGER NOT NULL,
  PRIMARY KEY (route_key, client_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS paired_hubs (
  alias              TEXT PRIMARY KEY,
  endpoint           TEXT NOT NULL,
  host_pk            BLOB NOT NULL,
  created_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS oauth_pending (
  state              TEXT PRIMARY KEY,
  route_key          TEXT NOT NULL,
  pkce_verifier_ct   BLOB NOT NULL,
  expires_at_ms      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- 5. LEDGER (UUIDv7 ordered events + <=24-row dimensional budget seeks)
CREATE TABLE IF NOT EXISTS events (
  id                 BLOB PRIMARY KEY,
  lease_id           BLOB NOT NULL,
  principal_id       BLOB NOT NULL,
  on_behalf_of_id    BLOB,
  route              TEXT NOT NULL,
  model              TEXT,
  decision           INTEGER NOT NULL,
  status             INTEGER NOT NULL,
  latency_us         INTEGER NOT NULL,
  input_tokens       INTEGER NOT NULL DEFAULT 0,
  output_tokens      INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_micros        INTEGER NOT NULL DEFAULT 0,
  pricing_ver        TEXT
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_events_lease ON events(lease_id, id);
CREATE INDEX IF NOT EXISTS idx_events_principal ON events(principal_id, id);
CREATE INDEX IF NOT EXISTS idx_events_route ON events(route, id);

-- One durable hold per affected scope, removed atomically with settlement.
CREATE TABLE IF NOT EXISTS budget_holds (
  operation BLOB NOT NULL,
  scope_kind INTEGER NOT NULL,
  scope_id BLOB NOT NULL,
  amount INTEGER NOT NULL CHECK(amount >= 0),
  created_ms INTEGER NOT NULL,
  PRIMARY KEY(operation, scope_kind, scope_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_hold_scope ON budget_holds(scope_kind,scope_id,amount);

CREATE TABLE IF NOT EXISTS budget_counters (
  scope_kind         INTEGER NOT NULL,
  scope_id           BLOB NOT NULL,
  bucket_hour_ms     INTEGER NOT NULL,
  calls              INTEGER NOT NULL DEFAULT 0,
  errors             INTEGER NOT NULL DEFAULT 0,
  cost_micros        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope_kind, scope_id, bucket_hour_ms)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_budget_window ON budget_counters(scope_kind, bucket_hour_ms, scope_id, cost_micros);
"#;

/// SQLite backup includes committed WAL pages. The caller holds BEGIN IMMEDIATE
/// on another connection, excluding writers until the migration commits.
fn backup(path: &Path, old: i64) -> Result<(), StoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    let backup = path.with_extension(format!("db.before-v{old}-{}", uuid::Uuid::now_v7()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&backup)?;
    let source = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    if let Err(e) = source.backup("main", &backup, None::<fn(rusqlite::backup::Progress)>) {
        let _ = std::fs::remove_file(&backup);
        return Err(e.into());
    }
    file.sync_all()?;
    eprintln!("Saved pre-upgrade database at {}", backup.display());
    Ok(())
}

/// Durable MCP Tasks, created by the daemon at start, or by revoking a route before that. Kept
/// out of [`SCHEMA_DDL`] so adding it needs no version bump: older binaries ignore an extra table.
pub(crate) const TASKS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS mcp_tasks (
  id                  BLOB PRIMARY KEY,
  route               TEXT NOT NULL,
  tool                TEXT NOT NULL,
  arguments           TEXT NOT NULL,
  acp_session         TEXT,
  lease_expires_at_ms INTEGER NOT NULL,
  status              TEXT NOT NULL,
  outcome             TEXT,
  created_at_ms       INTEGER NOT NULL,
  updated_at_ms       INTEGER NOT NULL,
  agent_pid           INTEGER,
  selection           TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_status ON mcp_tasks(status);
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_created ON mcp_tasks(created_at_ms);
"#;

/// The tool behind each MCP call's audit events, by the call's own lease. Made when first
/// written, and kept out of [`SCHEMA_DDL`] so adding it needs no version bump.
pub(crate) const CALLS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS mcp_calls (
  lease_id  BLOB PRIMARY KEY,
  tool      TEXT NOT NULL,
  listed_as TEXT
) STRICT, WITHOUT ROWID;
"#;

/// Initializes a connection without granting daemon migration rights.
pub fn initialize(conn: &Connection) -> Result<(), StoreError> {
    initialize_file(
        conn,
        conn.path().filter(|s| !s.is_empty()).map(Path::new),
        false,
    )
}

pub(super) fn initialize_file(
    conn: &Connection,
    path: Option<&Path>,
    daemon_start: bool,
) -> Result<(), StoreError> {
    migrate(conn, path, daemon_start)?;
    if daemon_start {
        add_tasks_table(conn)?;
        add_browser_tables(conn)?;
    }
    Ok(())
}

/// Creates the browser tables that are missing, and adds `acp_session` to the two an older
/// binary may have created without it. Older binaries ignore it.
pub(super) fn add_browser_tables(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(super::browser::BROWSER_DDL)?;
    conn.execute_batch(super::browser::queries::BROWSER_LEASE_DDL)?;
    let missing = |conn: &Connection, table: &str| {
        conn.query_row(
            "SELECT COUNT(*) = 0 FROM pragma_table_info(?1) WHERE name = 'acp_session'",
            [table],
            |r| r.get::<_, bool>(0),
        )
    };
    for table in ["browser_decisions", "browser_receipts"] {
        if !missing(conn, table)? {
            continue;
        }
        // Looked up again under the write lock: another latch process may be adding it.
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
        if missing(&tx, table)? {
            tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN acp_session TEXT"))?;
        }
        tx.commit()?;
    }
    Ok(())
}

/// Creates the task table if it is missing, and adds `selection` to one an older binary created.
/// It holds the tool selection a task was started under, rechecked when it resumes, so `outcome`
/// stays empty until the task is claimed or settled. Older binaries ignore it.
pub(super) fn add_tasks_table(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(TASKS_DDL)?;
    let present: bool = conn.query_row(
        "SELECT COUNT(*) > 0 FROM pragma_table_info('mcp_tasks') WHERE name = 'selection'",
        [],
        |r| r.get(0),
    )?;
    if !present {
        conn.execute_batch("ALTER TABLE mcp_tasks ADD COLUMN selection TEXT")?;
    }
    Ok(())
}

fn migrate(conn: &Connection, path: Option<&Path>, daemon_start: bool) -> Result<(), StoreError> {
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let current = check(conn, path, daemon_start)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )?;
    // Recheck under the writer lock. Two clients can start against the same
    // old database, and a second migration must never unbind verified parents.
    if current == Some(SCHEMA_VERSION) {
        return Ok(());
    }
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let version = check(&tx, path, daemon_start)?;
    if version == Some(SCHEMA_VERSION) {
        return Ok(());
    }
    // Keep the daemon's lock through COMMIT. Check legacy sockets before
    // backing up, including when the daemon already holds its startup lock.
    let _guard = if let (Some(old), Some(path)) = (version, path) {
        let guard = guard_upgrade(conn, daemon_start)?;
        check(&tx, Some(path), daemon_start)?;
        backup(path, old)?;
        guard
    } else {
        None
    };
    tx.execute_batch(SCHEMA_DDL)?;
    if version.is_some() {
        // Before v3 the only recorded children were gated leaves, whose parent
        // was always set to the root, even for a nested grant. Preserve the root,
        // revocation and gate rows. Bind the true parent on first verified use.
        tx.execute(
            "UPDATE leases SET parent_id=NULL WHERE id<>root_lease_id AND parent_id=root_lease_id",
            [],
        )?;
    }
    tx.execute(
        "INSERT INTO schema_meta (version) VALUES (?1)",
        [SCHEMA_VERSION],
    )?;
    tx.commit()?;
    Ok(())
}

fn check(
    conn: &Connection,
    path: Option<&Path>,
    daemon_start: bool,
) -> Result<Option<i64>, StoreError> {
    let Some(db_ver) = schema_version(conn)? else {
        return Ok(None);
    };
    // The lock file persists when stopped. A newer client must not strand the
    // binary the service manager will start on the next login.
    if db_ver < SCHEMA_VERSION
        && !daemon_start
        && let Some(path) = path
        && let marker = path.with_file_name(crate::daemon::DAEMON_LOCK)
        && marker.try_exists()?
        && marker.metadata()?.len() > 0
    {
        return Err(StoreError::DaemonUpgradeRequired {
            db_ver,
            required: SCHEMA_VERSION,
        });
    }
    Ok(Some(db_ver))
}

/// Check the on-disk version before stopping a daemon. Never migrate here.
pub(crate) fn preflight(path: &Path) -> Result<(), StoreError> {
    if path.try_exists()? {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        schema_version(&conn)?;
    }
    Ok(())
}

fn guard_upgrade(
    conn: &Connection,
    daemon_start: bool,
) -> Result<Option<crate::daemon::DaemonLock>, StoreError> {
    use crate::store::StoreError;
    let root = conn
        .path()
        .and_then(|p| std::path::Path::new(p).parent())
        .ok_or_else(|| StoreError::MigrationBusy("cannot locate database owner".into()))?;
    let lock = if daemon_start {
        None
    } else {
        Some(crate::daemon::acquire_migration_lock(root).map_err(StoreError::MigrationBusy)?)
    };
    // v0.1.9 predates daemon.lock. Probe the old daemon and Hub too.
    for name in [
        latch_kernel::brand::CTL_SOCKET,
        latch_kernel::brand::DATA_SOCKET,
        "hub-ctl.sock",
    ] {
        let socket = root.join(name);
        if !socket.try_exists()? {
            continue;
        }
        match std::os::unix::net::UnixStream::connect(socket) {
            Ok(_) => return Err(StoreError::MigrationBusy(format!("{name} active"))),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(lock)
}

fn schema_version(conn: &Connection) -> Result<Option<i64>, crate::store::StoreError> {
    if !conn.table_exists(None, "schema_meta")? {
        return Ok(None);
    }
    let version: Option<i64> = conn.query_row(
        crate::store::queries::SELECT_MAX_SCHEMA_VERSION,
        [],
        |row| row.get(0),
    )?;
    if let Some(db_ver) = version
        && db_ver > SCHEMA_VERSION
    {
        return Err(crate::store::StoreError::UnsupportedSchemaVersion {
            db_ver,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Store, StoreError, m2::BudgetScopeKind, m4::NewHubLease};

    #[test]
    fn v2_upgrade_preserves_custody_spend_and_revocation_and_binds_lineage_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::path::Path::new("/tmp").join(uuid::Uuid::now_v7().to_string());
        std::fs::create_dir_all(&dir)?;
        let db = dir.join("state.db");
        let backup = dir.join("before.db");
        let conn = Connection::open(&db)?;
        // Frozen from the v0.1.9 release, independent of current DDL.
        conn.execute_batch(include_str!("../../tests/fixtures/schema-v2.sql"))?;
        conn.execute_batch(
            "INSERT INTO schema_meta VALUES(2);
            INSERT INTO principals(id,kind,subject,created_at_ms) VALUES(zeroblob(16),1,'owner',0);
            INSERT INTO policies VALUES(zeroblob(32),zeroblob(32));
            INSERT INTO key_canary VALUES(1,x'1234');",
        )?;
        let root = [1u8; 16];
        let leaf = [3u8; 16];
        conn.execute("INSERT INTO leases VALUES(?1,?1,NULL,zeroblob(16),NULL,NULL,zeroblob(32),100,999,NULL)",[root])?;
        conn.execute(
            "INSERT INTO leases VALUES(?1,?2,?2,zeroblob(16),NULL,NULL,zeroblob(32),50,900,NULL)",
            [leaf, root],
        )?;
        conn.execute("INSERT INTO revoked_jtis VALUES(?1,1)", [[4u8; 16]])?;
        conn.execute("INSERT INTO budget_counters VALUES(5,?1,0,1,0,37)", [root])?;
        drop(conn);
        std::fs::copy(&db, &backup)?;
        let daemon = crate::daemon::acquire_migration_lock(&dir)?;
        assert!(matches!(
            Store::open(&db),
            Err(StoreError::MigrationBusy(_))
        ));
        drop(daemon);
        for name in ["ctl.sock", "data.sock", "hub-ctl.sock"] {
            let socket = dir.join(name);
            let listener = std::os::unix::net::UnixListener::bind(&socket)?;
            assert!(matches!(
                Store::open(&db),
                Err(StoreError::MigrationBusy(_))
            ));
            drop(listener);
            // A child another test is spawning can hold a copy of the
            // listener until it execs, so the socket may answer a little
            // longer (#108). The stale file stays, as after a crash.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                assert!(std::time::Instant::now() < deadline, "{name} still answers");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        assert_eq!(schema_version(&Connection::open(&db)?)?, Some(2));
        let store = Store::open(&db)?;
        assert_eq!(
            store.budget_totals(BudgetScopeKind::Worktree, &root, 0)?,
            (37, 0)
        );
        assert!(store.is_jti_revoked([4; 16])?);
        assert!(store.pending_holds()?.is_empty());
        let mut grant = NewHubLease {
            id: [2; 16],
            root_lease_id: root,
            parent_id: Some(root),
            principal_id: [0; 16],
            on_behalf_of_id: None,
            dpop_jkt: None,
            policy_hash: [0; 32],
            budget_micros: Some(50),
            expires_at_ms: 900,
        };
        store.remember_child(&grant)?;
        grant.id = leaf;
        grant.parent_id = Some([2; 16]);
        store.remember_child(&grant)?;
        drop(store);
        let reopened = Store::open(&db)?;
        reopened.remember_child(&grant)?;
        grant.parent_id = Some(root);
        assert!(matches!(
            reopened.remember_child(&grant),
            Err(StoreError::LeaseConflict)
        ));
        assert_eq!(schema_version(&reopened.conn)?, Some(3));
        let verifier: Vec<u8> =
            reopened
                .conn
                .query_row("SELECT verifier FROM key_canary WHERE id=1", [], |r| {
                    r.get(0)
                })?;
        assert_eq!(verifier, [0x12, 0x34]);
        drop(reopened);
        let restored = Connection::open(backup)?;
        assert_eq!(schema_version(&restored)?, Some(2));
        assert!(!restored.table_exists(None, "budget_holds")?);
        drop(restored);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod task_selection_tests {
    use super::*;

    /// A task table an older binary made gains `selection`, once, keeping its rows.
    #[test]
    fn an_older_task_table_gains_the_selection_column() {
        let conn = Connection::open_in_memory().unwrap();
        let older = TASKS_DDL.replace(",\n  selection           TEXT", "");
        assert_ne!(older, TASKS_DDL);
        conn.execute_batch(&older).unwrap();
        conn.execute(
            "INSERT INTO mcp_tasks (id, route, tool, arguments, lease_expires_at_ms, status, created_at_ms, updated_at_ms) \
             VALUES (x'01', 'r', 't', '{}', 0, 'working', 0, 0)",
            [],
        )
        .unwrap();
        add_tasks_table(&conn).unwrap();
        add_tasks_table(&conn).unwrap();
        let selection: Option<String> = conn
            .query_row("SELECT selection FROM mcp_tasks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(selection, None);
    }
}

#[cfg(test)]
mod browser_tables_tests {
    use super::*;
    use crate::store::browser::queries::BROWSER_LEASE_DDL;

    /// Tables an older binary made gain `acp_session`, once, keeping their rows.
    #[test]
    fn older_browser_tables_gain_the_session_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::store::browser::BROWSER_DDL)
            .unwrap();
        let older = BROWSER_LEASE_DDL
            .replace(",\n  acp_session  TEXT", "")
            .replace("  acp_session    TEXT,\n", "");
        assert!(!older.contains("acp_session"));
        conn.execute_batch(&older).unwrap();
        conn.execute(
            "INSERT INTO browser_receipts (host_kid, operation_id, seq, epoch, outcome, at_ms, received_at_ms) \
             VALUES ('k', 'op', 1, 1, 'done', 1, 1)",
            [],
        )
        .unwrap();
        add_browser_tables(&conn).unwrap();
        add_browser_tables(&conn).unwrap();
        let kept: (String, Option<String>) = conn
            .query_row(
                "SELECT operation_id, acp_session FROM browser_receipts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(kept, ("op".to_owned(), None));
        conn.prepare("SELECT acp_session FROM browser_decisions")
            .unwrap();
    }
}
