//! Agent session principals (SEAM C0, PLAN L3).
//!
//! Each `latch mcp serve` session generates its own Ed25519 key, which never leaves that
//! process. The router mints a root lease and delegates it to the session key; every call in
//! the session is authorized under that lease and, if it opens a gate, stores its own lease
//! under it. The lease survives a daemon restart (the session presents it again and proves it
//! holds the key) and is revoked on its own with `latch revoke <lease-id>`.
//!
//! The lease is renewed as the session uses it, so a session may stay open for days. A renewal
//! signs the same lease again with a later expiry and only while both stored links are
//! unrevoked: the lease keeps its ID, so one revoke ends every version of it, for good. A lease
//! that lapsed while its session was idle, or the machine asleep, is renewed too, since only
//! the holder of its key can use it.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use latch_kernel::{
    CaveatSpec, LeaseChain, LeaseError, LeaseId, Policy, PublicKeyBytes, RootGrant, RootGrantSpec,
    RouteScope, VerifiedLease, decode_lease_chain, encode_lease_chain,
};

use super::{McpError, McpRouter};
use crate::custody::oauth::now_unix_ms;
use crate::store::Store;
use crate::store::m2::NewLease;

/// How long a session lease lives after it is issued or renewed.
pub(crate) const SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// A lease with less than this left is renewed when it is next used.
const RENEW_WITHIN_MS: u64 = SESSION_TTL_MS / 2;

/// Derives the key that issues session leases from the master key, so a restarted daemon
/// still trusts the leases it issued before.
const ISSUER_CONTEXT: &str = "latch mcp session issuer v1";

/// What a session signs to prove it holds its key on a connection.
const PROOF_CONTEXT: &[u8] = b"latch-mcp-session-v1\0";

/// A session's key. Generated in the process that serves the agent; never sent to another.
pub struct SessionKey(SigningKey);

impl SessionKey {
    /// A fresh random key.
    pub fn generate() -> Result<Self, McpError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| McpError::Config(format!("session key: {e}")))?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// The key for the next build that this process runs, never for another process.
    pub(crate) fn to_base64(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0.as_bytes()))
    }

    pub(crate) fn from_base64(raw: &str) -> Option<Self> {
        let seed = zeroize::Zeroizing::new(URL_SAFE_NO_PAD.decode(raw).ok()?);
        Some(Self(SigningKey::from_bytes(
            seed.as_slice().try_into().ok()?,
        )))
    }

    /// The public half, which the session's lease is delegated to.
    #[must_use]
    pub fn public(&self) -> PublicKeyBytes {
        PublicKeyBytes(self.0.verifying_key().to_bytes())
    }

    /// Signs a connection's challenge for `lease` (or for no lease yet).
    #[must_use]
    pub fn prove(&self, nonce: &[u8; 32], lease: Option<&str>) -> String {
        let sig = ed25519_dalek::Signer::sign(&self.0, &proof_payload(nonce, lease));
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }
}

fn proof_payload(nonce: &[u8; 32], lease: Option<&str>) -> Vec<u8> {
    let mut out = PROOF_CONTEXT.to_vec();
    out.extend_from_slice(nonce);
    let lease_hash = blake3::hash(lease.unwrap_or_default().as_bytes());
    out.extend_from_slice(lease_hash.as_bytes());
    out
}

/// Whether `signature` proves `presenter` signed this connection's challenge for `lease`.
#[must_use]
pub fn proof_holds(
    presenter: &PublicKeyBytes,
    nonce: &[u8; 32],
    lease: Option<&str>,
    signature: &str,
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&presenter.0) else {
        return false;
    };
    let Some(sig) = URL_SAFE_NO_PAD
        .decode(signature)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
    else {
        return false;
    };
    key.verify(&proof_payload(nonce, lease), &Signature::from_bytes(&sig))
        .is_ok()
}

/// A public key in the form the session handshake carries it.
pub fn parse_presenter(raw: &str) -> Option<PublicKeyBytes> {
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    Some(PublicKeyBytes(<[u8; 32]>::try_from(bytes).ok()?))
}

/// `key` in the form the session handshake carries it.
#[must_use]
pub fn encode_presenter(key: &PublicKeyBytes) -> String {
    URL_SAFE_NO_PAD.encode(key.0)
}

/// Whether `name` may name an agent (`AgentName` of `seam/v1`).
pub(crate) fn valid_agent(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// Who a call comes from: the caller's ACP session tag (correlation only) and the agent
/// session whose lease it runs under, if any.
#[derive(Debug, Clone, Default)]
pub struct Caller {
    pub acp_session: Option<String>,
    pub session: Option<SessionGrant>,
}

/// A session's lease: a root grant from the router's key, delegated to the session key. Only
/// made for a session that proved it holds that key.
#[derive(Debug, Clone)]
pub struct SessionGrant {
    /// The lease as last renewed, shared by every clone: a call or stream that began before a
    /// renewal goes on under it.
    chain: Arc<Mutex<LeaseChain>>,
    presenter: PublicKeyBytes,
    root: LeaseId,
    /// The link delegated to the session key. Neither ID ever changes.
    link: LeaseId,
}

impl SessionGrant {
    fn new(chain: LeaseChain, presenter: PublicKeyBytes) -> Self {
        let root = chain.root.root_lease_id;
        let link = chain.caveats.last().map_or(root, |c| c.jti);
        Self {
            chain: Arc::new(Mutex::new(chain)),
            presenter,
            root,
            link,
        }
    }

    fn chain(&self) -> std::sync::MutexGuard<'_, LeaseChain> {
        self.chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The lease ID that `latch revoke` takes and that audit events and gates carry.
    #[must_use]
    pub fn lease_id(&self) -> [u8; 16] {
        self.root.0
    }

    /// When the lease ends unless it is renewed, in Unix milliseconds.
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.chain()
            .effective_bounds()
            .map_or(0, |(expires, ..)| expires)
    }

    /// The lease in the form a session keeps and presents again after a reconnect.
    #[must_use]
    pub fn token(&self) -> String {
        URL_SAFE_NO_PAD.encode(encode_lease_chain(&self.chain()))
    }

    /// The link delegated to the session key: the parent of each call's lease.
    pub(crate) fn jti(&self) -> [u8; 16] {
        self.link.0
    }
}

/// Checks a session's lease: signatures, its key, and both stored links unrevoked. Renews it
/// if it is due.
#[derive(Clone)]
pub(crate) struct SessionCheck {
    db: std::path::PathBuf,
    issuer: SigningKey,
    grant: SessionGrant,
    /// Set once a check fails, so the call is audited as refused, not as an upstream error.
    pub(crate) refused: Arc<std::sync::atomic::AtomicBool>,
}

impl SessionCheck {
    /// The session's lease, which names it.
    pub(crate) fn lease_id(&self) -> [u8; 16] {
        self.grant.lease_id()
    }

    pub(crate) fn verify(&self) -> Result<VerifiedLease, McpError> {
        let checked = self.check();
        if checked.is_err() {
            self.refused
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        checked
    }

    fn check(&self) -> Result<VerifiedLease, McpError> {
        let store = Store::open(&self.db)?;
        let live = |id: [u8; 16]| {
            store
                .get_lease(id)
                .ok()
                .flatten()
                .is_some_and(|row| row.revoked_at_ms.is_none())
        };
        let revoked = !(live(self.grant.lease_id()) && live(self.grant.jti()));
        let issuer = PublicKeyBytes(self.issuer.verifying_key().to_bytes());
        let invalid = |e| McpError::Config(format!("session lease no longer valid: {e}"));
        let verify = |chain: &LeaseChain, at: u64| {
            chain
                .verify(&issuer, &self.grant.presenter, at, |_, _| revoked)
                .map_err(invalid)
        };
        let now = u64::try_from(now_unix_ms()).unwrap_or(u64::MAX);
        let chain = self.grant.chain().clone();
        let expires = self.grant.expires_at_ms();
        // One that has lapsed is checked as it stood at its end, then renewed.
        let lease = verify(&chain, now.min(expires.saturating_sub(1)))?;
        if expires.saturating_sub(now) >= RENEW_WITHIN_MS {
            return Ok(lease);
        }
        let until = now.saturating_add(SESSION_TTL_MS);
        let renewed = sign(
            &self.issuer,
            (self.grant.root, self.grant.link),
            self.grant.presenter,
            lease.routes(),
            until,
        )?;
        let renewed_lease = verify(&renewed, now)?;
        // The store decides between a renewal and a revoke: it extends no revoked link.
        let stored = i64::try_from(until).unwrap_or(i64::MAX);
        if !store.renew_session_lease(self.grant.lease_id(), self.grant.jti(), stored)? {
            return Err(invalid(LeaseError::Revoked));
        }
        *self.grant.chain() = renewed;
        Ok(renewed_lease)
    }
}

/// Signs a session lease: a root grant, and the link that delegates it to `presenter`.
fn sign(
    issuer: &SigningKey,
    (root_lease_id, link): (LeaseId, LeaseId),
    presenter: PublicKeyBytes,
    routes: &RouteScope,
    expires_at_ms: u64,
) -> Result<LeaseChain, McpError> {
    let root = RootGrant::mint(
        issuer,
        RootGrantSpec {
            root_lease_id,
            jti: root_lease_id,
            holder_pk: PublicKeyBytes(issuer.verifying_key().to_bytes()),
            expires_at_ms,
            budget_micros: None,
            routes: routes.clone(),
            read_only_only: false,
            needs: std::collections::BTreeSet::new(),
        },
    );
    LeaseChain::from_root(root)
        .attenuate(
            issuer,
            CaveatSpec {
                jti: link,
                next_holder_pk: presenter,
                expires_at_ms,
                budget_micros: None,
                routes: routes.clone(),
                read_only_only: false,
                extra_needs: std::collections::BTreeSet::new(),
            },
        )
        .map_err(|e| McpError::Config(format!("session lease: {e}")))
}

impl McpRouter {
    /// Mints a lease for a new session whose key is `presenter`, limited to `routes`. `agent` is
    /// the name its host gave it, which decides the browser grant it may use and never changes.
    pub fn open_session(
        &self,
        presenter: PublicKeyBytes,
        routes: RouteScope,
        agent: Option<&str>,
    ) -> Result<SessionGrant, McpError> {
        self.open_session_for(presenter, routes, agent, SESSION_TTL_MS)
    }

    pub(crate) fn open_session_for(
        &self,
        presenter: PublicKeyBytes,
        routes: RouteScope,
        agent: Option<&str>,
        ttl_ms: u64,
    ) -> Result<SessionGrant, McpError> {
        if let Some(name) = agent.filter(|name| !valid_agent(name)) {
            return Err(McpError::Config(format!("invalid agent name '{name}'")));
        }
        let now = u64::try_from(now_unix_ms()).unwrap_or(0);
        let expires_at_ms = now.saturating_add(ttl_ms);
        let root_id = LeaseId(*uuid::Uuid::now_v7().as_bytes());
        let jti = LeaseId(*uuid::Uuid::now_v7().as_bytes());
        let issuer = self.session_issuer();
        let chain = sign(&issuer, (root_id, jti), presenter, &routes, expires_at_ms)?;
        // A lease is only good if the session can present it again after a reconnect.
        if decode_lease_chain(&encode_lease_chain(&chain)).is_err() {
            return Err(McpError::Config(
                "session lease cannot be encoded: too many routes or needs".into(),
            ));
        }

        // Both links are stored, so `latch revoke <lease-id>` revokes the session by its root.
        // Each call is still checked against its route's policy; the row's policy only names
        // one, as the leases table requires.
        let store = Store::open(&self.paths.db_file)?;
        let policy_hash = Policy::deny_all().content_hash();
        store.put_policy(policy_hash, &policy_hash)?;
        let expires = i64::try_from(expires_at_ms).unwrap_or(i64::MAX);
        let row = |id, parent_id| NewLease {
            id,
            root_lease_id: root_id.0,
            parent_id,
            principal_id: self.owner_id,
            policy_hash,
            budget_micros: None,
            expires_at_ms: expires,
        };
        store.insert_session_leases(&[row(root_id.0, None), row(jti.0, Some(root_id.0))], agent)?;
        Ok(SessionGrant::new(chain, presenter))
    }

    /// The session lease `token` again, renewed if due, for a session that proved it holds
    /// `presenter`'s key.
    pub fn resume_session(
        &self,
        token: &str,
        presenter: PublicKeyBytes,
    ) -> Result<SessionGrant, McpError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| McpError::Config("session lease is not valid".into()))?;
        let chain = decode_lease_chain(&bytes)
            .map_err(|_| McpError::Config("session lease is not valid".into()))?;
        let grant = SessionGrant::new(chain, presenter);
        self.verify_session(&grant)?;
        Ok(grant)
    }

    /// The agent `grant`'s session was opened for.
    pub(crate) fn session_agent(&self, grant: &SessionGrant) -> Result<Option<String>, McpError> {
        let stored = Store::open(&self.paths.db_file)?.session_agent(grant.lease_id())?;
        Ok(stored.map(|(agent, _)| agent))
    }

    /// Checks `grant` now: signatures, its key, and both stored links unrevoked. Renews it if
    /// it is due.
    pub(crate) fn verify_session(&self, grant: &SessionGrant) -> Result<VerifiedLease, McpError> {
        self.session_check(grant).verify()
    }

    /// What checks `grant` again later, apart from the router: just before a call is written.
    pub(crate) fn session_check(&self, grant: &SessionGrant) -> SessionCheck {
        SessionCheck {
            db: self.paths.db_file.clone(),
            issuer: self.session_issuer(),
            grant: grant.clone(),
            refused: Arc::default(),
        }
    }

    /// Stores a call's own lease beneath the session's, so its gate and audit events join it.
    pub(crate) fn store_call_lease(&self, id: [u8; 16], session: &SessionGrant, expires_ms: u64) {
        if let Ok(store) = Store::open(&self.paths.db_file) {
            let policy_hash = Policy::deny_all().content_hash();
            let _ = store.put_policy(policy_hash, &policy_hash);
            let _ = store.insert_lease(&NewLease {
                id,
                root_lease_id: session.lease_id(),
                parent_id: Some(session.jti()),
                principal_id: self.owner_id,
                policy_hash,
                budget_micros: None,
                expires_at_ms: i64::try_from(expires_ms).unwrap_or(i64::MAX),
            });
        }
    }

    fn session_issuer(&self) -> SigningKey {
        SigningKey::from_bytes(&blake3::derive_key(
            ISSUER_CONTEXT,
            self.master_key.as_bytes(),
        ))
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

/// Open daemon connections per agent session.
#[derive(Default)]
pub(crate) struct Attached(tokio::sync::Mutex<std::collections::HashMap<[u8; 16], usize>>);

/// A daemon connection holding its session's upstream connections open.
pub(crate) struct Attachment {
    router: std::sync::Arc<McpRouter>,
    session: [u8; 16],
}

impl Drop for Attachment {
    fn drop(&mut self) {
        let router = std::sync::Arc::clone(&self.router);
        let session = self.session;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { router.detach_session(session).await });
        }
    }
}

impl McpRouter {
    /// Holds `session`'s upstream connections open while the returned guard lives.
    pub(crate) async fn attach_session(
        self: &std::sync::Arc<Self>,
        session: [u8; 16],
    ) -> Attachment {
        let mut attached = self.attached.0.lock().await;
        // A cancel still pending from before must not forget what this connection will use.
        // Counted only once that is settled: an attach dropped while it waits holds nothing.
        self.http_client.resume_session(session).await;
        *attached.entry(session).or_default() += 1;
        drop(attached);
        Attachment {
            router: std::sync::Arc::clone(self),
            session,
        }
    }

    /// Once no connection holds `session`, lets go of its upstream processes and sessions. A
    /// connection attaching meanwhile waits, so it never loses the ones it would use.
    pub(crate) async fn detach_session(&self, session: [u8; 16]) {
        let mut attached = self.attached.0.lock().await;
        let Some(count) = attached.get_mut(&session) else {
            return;
        };
        *count -= 1;
        if *count > 0 {
            return;
        }
        attached.remove(&session);
        // First, and at once: a process slow to end must not keep them.
        self.http_client.end_session(&self.paths.db_file, session);
        self.stdio_pool.end_session(session).await;
        self.forget_listings(session).await;
    }
}
