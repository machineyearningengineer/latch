//! Browser session leases (SEAM C1): who gets one, for what, and for how long.
//!
//! A lease is recorded before it is signed, in the transaction that finds its grant and its
//! agent session live. So a revoke either cuts it or came first, and then it never exists.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::ProviderKey;
use crate::store::{AgentGrant, BrowserLease, SessionLinks, Store, StoreError};

/// How long a lease lasts, unless its grant ends sooner. Its adapter asks again before then.
const LEASE_MS: i64 = 60 * 60 * 1000;

/// A lease starts this long ago, so a relay host whose clock is a little slow accepts it.
const CLOCK_SKEW_MS: i64 = 30 * 1000;

/// Why no lease was issued, in the order they are checked (`LeaseRefusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// latch cannot tell, or cannot sign, now.
    Unavailable,
    /// The request names another agent than the session's.
    WrongAgent,
    /// The agent session, or its grant, was revoked.
    Revoked,
    /// No grant covers it.
    NotGranted,
}

impl Refused {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::WrongAgent => "wrong_agent",
            Self::Revoked => "revoked",
            Self::NotGranted => "not_granted",
        }
    }
}

impl From<StoreError> for Refused {
    fn from(e: StoreError) -> Self {
        eprintln!("latch: no browser lease: {e}");
        Self::Unavailable
    }
}

/// What an adapter asks for.
#[derive(Debug, Clone)]
pub struct Wanted {
    /// The adapter's own key, in base64url: only its holder can use the lease.
    pub session_key: String,
    pub agent: Option<String>,
    /// `None`: every Identity the grant names exactly.
    pub identities: Option<Vec<String>>,
    pub scopes: Vec<String>,
}

/// A lease as its adapter gets it.
#[derive(Debug)]
pub struct Issued {
    pub lease_id: String,
    pub expires_at_ms: i64,
    /// The signed `session_lease`.
    pub envelope: Value,
}

/// Issues leases from the grants in latch's store.
pub struct LeaseIssuer {
    db: PathBuf,
    key: ProviderKey,
}

impl LeaseIssuer {
    #[must_use]
    pub const fn new(db: PathBuf, key: ProviderKey) -> Self {
        Self { db, key }
    }

    /// Issues what `wanted` asks to the agent session whose lease is `session`. A caller outside
    /// a session, or a session whose host named no agent, has no grant.
    pub fn issue_fronted(
        &self,
        session: Option<[u8; 16]>,
        wanted: &Wanted,
        now_ms: i64,
    ) -> Result<Issued, Refused> {
        let root = session.ok_or(Refused::NotGranted)?;
        let store = Store::open(&self.db)?;
        let (agent, links) = store.session_agent(root)?.ok_or(Refused::NotGranted)?;
        if wanted.agent.as_ref().is_some_and(|named| *named != agent) {
            return Err(Refused::WrongAgent);
        }
        if !store.session_live(Some(links))? {
            return Err(Refused::Revoked);
        }
        let grant = store.agent_grant(&agent)?.ok_or(Refused::NotGranted)?;
        if grant.revoked_at_ms.is_some() {
            return Err(Refused::Revoked);
        }
        self.issue(&store, grant, Some(links), wanted, now_ms)
    }

    /// Issues what `wanted` asks to a program of this OS user, for the agent it names, from a
    /// grant the person made direct. Every refusal but `Unavailable` reads the same, so a caller
    /// learns nothing about which agents exist or were revoked.
    pub fn issue_direct(&self, wanted: &Wanted, now_ms: i64) -> Result<Issued, Refused> {
        let store = Store::open(&self.db)?;
        let agent = wanted.agent.as_ref().ok_or(Refused::NotGranted)?;
        let grant = store.agent_grant(agent)?.ok_or(Refused::NotGranted)?;
        self.issue(&store, grant, None, wanted, now_ms)
    }

    /// Records the lease, then signs it.
    fn issue(
        &self,
        store: &Store,
        grant: AgentGrant,
        session: Option<SessionLinks>,
        wanted: &Wanted,
        now_ms: i64,
    ) -> Result<Issued, Refused> {
        let identities = match &wanted.identities {
            Some(named) => named.clone(),
            None => grant.exact_identities(),
        };
        if identities.is_empty() {
            // `seam/v1` has no reason of its own for this, so only the log can say it.
            eprintln!(
                "latch: no browser lease: the grant for {} covers Identities only by prefix ({}), \
                 so the request must name one",
                grant.agent,
                grant.identities.join(",")
            );
            return Err(Refused::NotGranted);
        }
        let lease = BrowserLease {
            id: uuid::Uuid::now_v7().simple().to_string(),
            grant_id: grant.id,
            session,
            agent: grant.agent,
            identities,
            scopes: wanted.scopes.clone(),
            issued_at_ms: (now_ms - CLOCK_SKEW_MS).max(grant.created_at_ms),
            expires_at_ms: (now_ms + LEASE_MS).min(grant.expires_at_ms),
            parent_expires_at_ms: grant.expires_at_ms,
            revoked_at_ms: None,
        };
        // Checks the grant and the session again, against any revoke since.
        let revocation_seq = store
            .issue_browser_lease(&lease, now_ms)?
            .ok_or(Refused::NotGranted)?;
        let payload = json!({
            "type": "session_lease",
            "lease_id": lease.id,
            "parent_lease_id": lease.grant_id,
            "agent": lease.agent,
            "identities": lease.identities,
            "scopes": lease.scopes,
            "session_key": wanted.session_key,
            "issued_at_ms": lease.issued_at_ms,
            "expires_at_ms": lease.expires_at_ms,
            "parent_expires_at_ms": lease.parent_expires_at_ms,
            "revocation_seq": revocation_seq,
        });
        Ok(Issued {
            envelope: self.key.envelope("session_lease", &payload),
            lease_id: lease.id,
            expires_at_ms: lease.expires_at_ms,
        })
    }
}

#[cfg(test)]
#[path = "leases_tests.rs"]
mod tests;
