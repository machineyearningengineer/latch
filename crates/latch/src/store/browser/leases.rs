//! What a person grants a browser agent, the session leases latch issues from it, and the
//! revocation log the relay host follows (SEAM C1, C5).
//!
//! Issuing and revoking each run in one immediate transaction, so they are ordered: a lease is
//! either issued before a revoke, which then cuts it, or never issued.

use rusqlite::{OptionalExtension, Row, Transaction, TransactionBehavior, params};

use super::queries as q;
use crate::store::m2::NewLease;
use crate::store::queries::BROWSER_CLOSE_LEASE_GATES;
use crate::store::{Store, StoreError};

/// How many log entries one `revocations` answer may carry (SEAM C5).
pub const REVOCATION_PAGE: usize = 256;

/// Whether `name` may name an agent (`AgentName` of `seam/v1`).
pub(crate) fn valid_agent(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// What a person lets one agent do in browsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGrant {
    pub id: String,
    pub agent: String,
    /// Exact names, and prefixes such as `jobs-*`: every Identity starting with `jobs-`.
    pub identities: Vec<String>,
    /// `act`, `observe` or both.
    pub scopes: Vec<String>,
    /// `lease.sock` may issue this grant's leases too, not only the agent's own session.
    pub direct: bool,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

impl AgentGrant {
    #[must_use]
    pub fn live(&self, now_ms: i64) -> bool {
        self.revoked_at_ms.is_none() && now_ms < self.expires_at_ms
    }

    /// Whether it covers the Identity `name`.
    #[must_use]
    pub fn covers(&self, name: &str) -> bool {
        self.identities.iter().any(|i| covers_identity(i, name))
    }

    /// The Identities it names exactly: all a lease can name without being asked for one.
    #[must_use]
    pub fn exact_identities(&self) -> Vec<String> {
        let exact = |i: &&String| identity_prefix(i).is_none();
        self.identities.iter().filter(exact).cloned().collect()
    }
}

/// What `entry` of a grant's Identities starts with, if it is a prefix and not an exact name.
#[must_use]
pub fn identity_prefix(entry: &str) -> Option<&str> {
    entry.strip_suffix('*')
}

/// Whether `entry` of a grant's Identities covers the Identity `name`. A lease never holds a
/// prefix, so none covers another, and an empty one covers nothing.
fn covers_identity(entry: &str, name: &str) -> bool {
    match identity_prefix(entry) {
        Some(prefix) => !prefix.is_empty() && !name.contains('*') && name.starts_with(prefix),
        None => entry == name,
    }
}

/// The two lease rows an agent session stands on (`pipe::mcp::session`): the root, which names
/// the session, and the link delegated to its key. It is live while neither is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLinks {
    pub root: [u8; 16],
    pub link: [u8; 16],
}

impl SessionLinks {
    fn text(&self) -> String {
        let hex = |id: [u8; 16]| uuid::Uuid::from_bytes(id).simple().to_string();
        text(&[hex(self.root), hex(self.link)])
    }

    fn parse(stored: &str, column: usize) -> rusqlite::Result<Self> {
        let ids = list(stored, column)?
            .iter()
            .map(|id| uuid::Uuid::parse_str(id).map(uuid::Uuid::into_bytes))
            .collect::<Result<Vec<_>, _>>();
        match ids.as_deref() {
            Ok(&[root, link]) => Ok(Self { root, link }),
            _ => Err(rusqlite::Error::InvalidColumnType(
                column,
                "session".into(),
                rusqlite::types::Type::Text,
            )),
        }
    }
}

/// A session lease as issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserLease {
    pub id: String,
    /// The grant it came from: the signed lease's `parent_lease_id`.
    pub grant_id: String,
    /// The agent session it was issued to, when latch fronts the agent.
    pub session: Option<SessionLinks>,
    pub agent: String,
    pub identities: Vec<String>,
    pub scopes: Vec<String>,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub parent_expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

/// What a revoke cuts, as the log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserRevoke<'a> {
    /// A lease, or a grant and every lease issued from it.
    Lease(&'a str),
    Agent(&'a str),
    /// Every agent on one Identity. Grants keep their other Identities, but lose each prefix
    /// that covers it: a grant cannot say "all but this one".
    Identity(&'a str),
    /// A paired device or relay host, by its key ID.
    Device(&'a str),
}

impl BrowserRevoke<'_> {
    const fn parts(&self) -> (&'static str, &str) {
        match self {
            Self::Lease(t) => ("lease", t),
            Self::Agent(t) => ("agent", t),
            Self::Identity(t) => ("identity", t),
            Self::Device(t) => ("device", t),
        }
    }
}

/// One entry of the revocation log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub seq: i64,
    /// `lease`, `agent`, `identity` or `device`.
    pub kind: String,
    pub target: String,
    pub at_ms: i64,
}

/// What a revoke did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub entry: Revocation,
    /// How many live grants, leases and pinned keys it cut or narrowed.
    pub cut: usize,
    /// Each agent whose grant lost a prefix, and the prefix.
    pub prefixes: Vec<(String, String)>,
}

/// A relay host whose key a person pinned: it may connect as this latch's browser host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHost {
    /// Its key ID.
    pub kid: String,
    pub public_key: [u8; 32],
    pub added_at_ms: i64,
}

fn host_row(r: &Row<'_>) -> rusqlite::Result<RelayHost> {
    Ok(RelayHost {
        kid: r.get(0)?,
        public_key: r.get(1)?,
        added_at_ms: r.get(2)?,
    })
}

fn list(text: &str, column: usize) -> rusqlite::Result<Vec<String>> {
    serde_json::from_str(text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn text(items: &[String]) -> String {
    serde_json::json!(items).to_string()
}

fn grant_row(r: &Row<'_>) -> rusqlite::Result<AgentGrant> {
    Ok(AgentGrant {
        id: r.get(0)?,
        agent: r.get(1)?,
        identities: list(&r.get::<_, String>(2)?, 2)?,
        scopes: list(&r.get::<_, String>(3)?, 3)?,
        direct: r.get(4)?,
        created_at_ms: r.get(5)?,
        expires_at_ms: r.get(6)?,
        revoked_at_ms: r.get(7)?,
    })
}

fn lease_row(r: &Row<'_>) -> rusqlite::Result<BrowserLease> {
    Ok(BrowserLease {
        id: r.get(0)?,
        grant_id: r.get(1)?,
        session: r
            .get::<_, Option<String>>(2)?
            .map(|s| SessionLinks::parse(&s, 2))
            .transpose()?,
        agent: r.get(3)?,
        identities: list(&r.get::<_, String>(4)?, 4)?,
        scopes: list(&r.get::<_, String>(5)?, 5)?,
        issued_at_ms: r.get(6)?,
        expires_at_ms: r.get(7)?,
        parent_expires_at_ms: r.get(8)?,
        revoked_at_ms: r.get(9)?,
    })
}

fn covers(have: &[String], want: &[String]) -> bool {
    !want.is_empty() && want.iter().all(|w| have.contains(w))
}

impl Store {
    /// Starts a transaction that holds the write lock from here, and is durable once committed.
    pub(crate) fn browser_write(&self) -> Result<Transaction<'_>, StoreError> {
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        Ok(Transaction::new_unchecked(
            &self.conn,
            TransactionBehavior::Immediate,
        )?)
    }

    /// Records a person's grant. Returns false, changing nothing, while the agent has a live
    /// one: which of two applies would otherwise be a guess.
    pub fn insert_agent_grant(&self, grant: &AgentGrant) -> Result<bool, StoreError> {
        let tx = self.browser_write()?;
        if self
            .agent_grant(&grant.agent)?
            .is_some_and(|g| g.live(grant.created_at_ms))
        {
            return Ok(false);
        }
        tx.execute(
            q::INSERT_AGENT_GRANT,
            params![
                grant.id,
                grant.agent,
                text(&grant.identities),
                text(&grant.scopes),
                grant.direct,
                grant.created_at_ms,
                grant.expires_at_ms
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The agent's newest grant, live or not.
    pub fn agent_grant(&self, agent: &str) -> Result<Option<AgentGrant>, StoreError> {
        Ok(self
            .conn
            .query_row(q::SELECT_AGENT_GRANT, params![agent], grant_row)
            .optional()?)
    }

    /// Every live grant, soonest to expire first.
    pub fn list_agent_grants(&self, now_ms: i64) -> Result<Vec<AgentGrant>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_AGENT_GRANTS)?;
        let rows = stmt.query_map(params![now_ms], grant_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Records a lease before it is signed, and returns the newest revocation log entry then:
    /// an agent or Identity revoke cuts the leases from before it. Returns `None`, recording
    /// nothing, unless its grant is live and at least as wide, as long and as old, and the agent
    /// session it is for is unrevoked. One for no session needs a direct grant.
    pub fn issue_browser_lease(
        &self,
        lease: &BrowserLease,
        now_ms: i64,
    ) -> Result<Option<i64>, StoreError> {
        let tx = self.browser_write()?;
        let grant = tx
            .query_row(
                q::SELECT_AGENT_GRANT_BY_ID,
                params![lease.grant_id],
                grant_row,
            )
            .optional()?;
        let within = grant.is_some_and(|g| {
            g.live(now_ms)
                && g.created_at_ms <= lease.issued_at_ms
                && (g.direct || lease.session.is_some())
                && g.agent == lease.agent
                && !lease.identities.is_empty()
                && (lease.identities.iter()).all(|name| {
                    g.identities
                        .iter()
                        .any(|entry| covers_identity(entry, name))
                })
                && covers(&g.scopes, &lease.scopes)
                && lease.expires_at_ms <= lease.parent_expires_at_ms
                && lease.parent_expires_at_ms <= g.expires_at_ms
        });
        if !within || !self.session_live(lease.session)? {
            return Ok(None);
        }
        tx.execute(
            q::INSERT_BROWSER_LEASE,
            params![
                lease.id,
                lease.grant_id,
                lease.session.map(|s| s.text()),
                lease.agent,
                text(&lease.identities),
                text(&lease.scopes),
                lease.issued_at_ms,
                lease.expires_at_ms,
                lease.parent_expires_at_ms
            ],
        )?;
        let revocation_seq = self.latest_browser_revocation()?;
        tx.commit()?;
        Ok(Some(revocation_seq))
    }

    /// A lease latch issued, revoked or not.
    pub fn browser_lease(&self, id: &str) -> Result<Option<BrowserLease>, StoreError> {
        Ok(self
            .conn
            .query_row(q::SELECT_BROWSER_LEASE, params![id], lease_row)
            .optional()?)
    }

    /// Pins a relay host's key. Returns false if it already was. A key that was removed stays out.
    pub fn trust_relay_host(&self, host: &RelayHost) -> Result<bool, StoreError> {
        let tx = self.browser_write()?;
        if self.device_revoked(&host.kid)? {
            return Err(StoreError::RelayHostRemoved);
        }
        let row = params![host.kid, host.public_key.as_slice(), host.added_at_ms];
        let added = tx.execute(q::INSERT_RELAY_HOST, row)? > 0;
        tx.commit()?;
        Ok(added)
    }

    pub fn relay_host(&self, kid: &str) -> Result<Option<RelayHost>, StoreError> {
        Ok(self
            .conn
            .query_row(q::SELECT_RELAY_HOST, params![kid], host_row)
            .optional()?)
    }

    pub fn relay_hosts(&self) -> Result<Vec<RelayHost>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_RELAY_HOSTS)?;
        let rows = stmt.query_map([], host_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Logs a revoke and cuts what it covers: grants, issued leases and their open gates, or a
    /// relay host's pinned key. Logged even when it cuts none, since a relay host may hold a
    /// lease this store no longer knows.
    pub fn revoke_browser(
        &self,
        target: BrowserRevoke<'_>,
        now_ms: i64,
    ) -> Result<Revoked, StoreError> {
        let tx = self.browser_write()?;
        let (kind, name) = target.parts();
        let entry = log(&tx, kind, name, now_ms)?;
        let mut cut = match target {
            BrowserRevoke::Device(kid) => {
                tx.execute(q::DELETE_HOST_DEVICES, params![kid])?;
                tx.execute(q::DELETE_RELAY_HOST, params![kid])?
            }
            _ => 0,
        };
        let mut prefixes = Vec::new();
        for grant in self.list_agent_grants(now_ms)? {
            let hit = match target {
                BrowserRevoke::Lease(id) => grant.id == id,
                BrowserRevoke::Agent(agent) => grant.agent == agent,
                BrowserRevoke::Identity(id) => {
                    grant.identities.iter().any(|i| covers_identity(i, id))
                }
                BrowserRevoke::Device(_) => false,
            };
            if !hit {
                continue;
            }
            cut += 1;
            let mut left = Vec::new();
            if let BrowserRevoke::Identity(id) = target {
                let (lost, kept): (Vec<_>, _) =
                    (grant.identities.into_iter()).partition(|i| covers_identity(i, id));
                left = kept;
                let lost = lost.into_iter().filter(|i| identity_prefix(i).is_some());
                prefixes.extend(lost.map(|i| (grant.agent.clone(), i)));
            }
            if left.is_empty() {
                tx.execute(q::REVOKE_AGENT_GRANT, params![grant.id, now_ms])?;
            } else {
                tx.execute(q::NARROW_AGENT_GRANT, params![grant.id, text(&left)])?;
            }
        }
        for lease in self.live_browser_leases(now_ms)? {
            let hit = match target {
                BrowserRevoke::Lease(id) => lease.id == id || lease.grant_id == id,
                BrowserRevoke::Agent(agent) => lease.agent == agent,
                BrowserRevoke::Identity(id) => lease.identities.iter().any(|i| i == id),
                BrowserRevoke::Device(_) => false,
            };
            if hit {
                cut += 1;
                self.cut_lease(&tx, &lease.id, now_ms)?;
            }
        }
        tx.commit()?;
        Ok(Revoked {
            entry,
            cut,
            prefixes,
        })
    }

    /// Stores a new agent session's lease rows and, if its host named one, its agent: all or none.
    pub fn insert_session_leases(
        &self,
        links: &[NewLease; 2],
        agent: Option<&str>,
    ) -> Result<(), StoreError> {
        self.ensure_browser_tables()?;
        let tx = self.browser_write()?;
        for link in links {
            self.insert_lease(link)?;
        }
        if let Some(agent) = agent {
            let [root, link] = links;
            let row = params![root.id.as_slice(), link.id.as_slice(), agent];
            tx.execute(q::INSERT_SESSION_AGENT, row)?;
        }
        Ok(tx.commit()?)
    }

    /// The agent a session was opened for, if its host named one, and the session's links.
    pub fn session_agent(
        &self,
        root: [u8; 16],
    ) -> Result<Option<(String, SessionLinks)>, StoreError> {
        self.ensure_browser_tables()?;
        let row = params![root.as_slice()];
        Ok(self
            .conn
            .query_row(q::SELECT_SESSION_AGENT, row, |r| {
                let link = r.get(0)?;
                Ok((r.get(1)?, SessionLinks { root, link }))
            })
            .optional()?)
    }

    /// Whether both of a session's stored links are there and unrevoked. An expired one still
    /// counts: it is renewed only when the session uses it.
    pub(crate) fn session_live(&self, session: Option<SessionLinks>) -> Result<bool, StoreError> {
        let Some(SessionLinks { root, link }) = session else {
            return Ok(true);
        };
        for id in [root, link] {
            if self
                .get_lease(id)?
                .is_none_or(|row| row.revoked_at_ms.is_some())
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Runs `revoke`, one of the statements that revoke rows of `leases`, and in the same
    /// transaction cuts every browser lease whose agent session it ended. Each is logged on its
    /// own, since the log cannot name a session. The agent's grant stays.
    pub(in crate::store) fn revoke_leases_and_browsers(
        &self,
        revoke: &str,
        id: [u8; 16],
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        // A store this binary has just upgraded, or a Hub's, may not have the tables yet.
        self.ensure_browser_tables()?;
        let tx = self.browser_write()?;
        let count = tx.execute(revoke, params![now_ms, id.as_slice()])?;
        if count > 0 {
            for lease in self.live_browser_leases(now_ms)? {
                if !self.session_live(lease.session)? {
                    log(&tx, "lease", &lease.id, now_ms)?;
                    self.cut_lease(&tx, &lease.id, now_ms)?;
                }
            }
        }
        tx.commit()?;
        Ok(count)
    }

    fn live_browser_leases(&self, now_ms: i64) -> Result<Vec<BrowserLease>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_BROWSER_LEASES)?;
        let rows = stmt.query_map(params![now_ms], lease_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn cut_lease(&self, tx: &Transaction<'_>, id: &str, now_ms: i64) -> Result<(), StoreError> {
        tx.execute(q::REVOKE_BROWSER_LEASE, params![id, now_ms])?;
        tx.execute(BROWSER_CLOSE_LEASE_GATES, params![id, now_ms])?;
        Ok(())
    }

    /// Log entries after `seq`, oldest first, at most [`REVOCATION_PAGE`].
    pub fn browser_revocations_after(&self, seq: i64) -> Result<Vec<Revocation>, StoreError> {
        let mut stmt = self.conn.prepare_cached(q::LIST_BROWSER_REVOCATIONS)?;
        let page = i64::try_from(REVOCATION_PAGE).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![seq, page], |r| {
            Ok(Revocation {
                seq: r.get(0)?,
                kind: r.get(1)?,
                target: r.get(2)?,
                at_ms: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest log entry's number, or 0 for an empty log.
    pub fn latest_browser_revocation(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn
            .query_row(q::LATEST_BROWSER_REVOCATION, [], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }
}

fn log(
    tx: &Transaction<'_>,
    kind: &str,
    target: &str,
    at_ms: i64,
) -> Result<Revocation, StoreError> {
    tx.execute(q::INSERT_BROWSER_REVOCATION, params![kind, target, at_ms])?;
    Ok(Revocation {
        seq: tx.last_insert_rowid(),
        kind: kind.to_owned(),
        target: target.to_owned(),
        at_ms,
    })
}

#[cfg(test)]
#[path = "leases_tests.rs"]
mod tests;
