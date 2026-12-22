//! Exchanging a latch-signed token for short-lived cloud credentials.
//!
//! Each exchange is for one lease: the token names the lease, AWS records it
//! as the role session name, and the result is cached for that lease alone
//! and never past its expiry. The token goes only to a pinned provider
//! endpoint. Credentials stay inside latch; nothing here returns a token.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::sts_xml::parse_assume_role;
use super::{Issuer, OidcError, RoleArn, TokenRequest};
use crate::custody::crypto::MasterKey;
use crate::custody::http::validate_outbound_url;

/// Requested AWS session length: the STS minimum, so a session latch has
/// stopped using dies soonest.
pub const AWS_SESSION_SECS: u64 = 900;

/// Credentials are refreshed this long before they expire.
const REFRESH_MARGIN_MS: u64 = 60_000;

/// Largest provider reply read.
const MAX_REPLY_BYTES: usize = 64 * 1024;

const AWS_STS_GLOBAL: &str = "https://sts.amazonaws.com/";
const GCP_STS: &str = "https://sts.googleapis.com/v1/token";
const GCP_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// A cloud that trusts latch's issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    /// AWS STS `AssumeRoleWithWebIdentity`.
    Aws,
    /// Google Cloud workload identity federation (STS token exchange).
    Gcp,
}

impl Provider {
    /// Parses `aws` or `gcp`.
    pub fn parse(raw: &str) -> Result<Self, OidcError> {
        match raw.to_ascii_lowercase().as_str() {
            "aws" => Ok(Self::Aws),
            "gcp" => Ok(Self::Gcp),
            other => Err(OidcError::Invalid(format!(
                "OIDC provider must be aws or gcp, not '{other}'"
            ))),
        }
    }
}

/// The provider's token endpoint. Only the pinned endpoint receives a
/// token; a configured endpoint must name it, except a loopback endpoint
/// on a route that allows loopback (a local mock).
pub fn sts_endpoint(
    provider: Provider,
    region: Option<&str>,
    configured: Option<&str>,
    allow_loopback: bool,
) -> Result<Url, OidcError> {
    let pinned = match (provider, region) {
        (Provider::Aws, None) => AWS_STS_GLOBAL.to_owned(),
        (Provider::Aws, Some(region)) => {
            validate_region(region)?;
            format!("https://sts.{region}.amazonaws.com/")
        }
        (Provider::Gcp, None) => GCP_STS.to_owned(),
        (Provider::Gcp, Some(_)) => {
            return Err(OidcError::Invalid(
                "region applies only to aws OIDC routes".to_owned(),
            ));
        }
    };
    let pinned = Url::parse(&pinned).map_err(|_| OidcError::Invalid("bad STS URL".to_owned()))?;
    let Some(raw) = configured.filter(|c| !c.is_empty()) else {
        return Ok(pinned);
    };
    let url = Url::parse(raw)
        .map_err(|_| OidcError::Invalid(format!("token_endpoint '{raw}' is not a URL")))?;
    if url == pinned {
        return Ok(pinned);
    }
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if allow_loopback && loopback {
        return Ok(url);
    }
    Err(OidcError::Invalid(format!(
        "token_endpoint must be {pinned} (or omitted); no other host may receive the token"
    )))
}

/// An AWS region name such as `eu-west-2`.
pub fn validate_region(region: &str) -> Result<(), OidcError> {
    // `us-east-1`, `us-gov-west-1`: a two-letter area, words, a number.
    let parts: Vec<&str> = region.split('-').collect();
    let letters = |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase());
    let ok = region.len() <= 32
        && parts.len() >= 3
        && parts.first().is_some_and(|p| p.len() == 2 && letters(p))
        && parts
            .last()
            .is_some_and(|p| (1..=2).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .get(1..parts.len() - 1)
            .is_some_and(|m| m.iter().all(letters));
    if ok {
        Ok(())
    } else {
        Err(OidcError::Invalid(format!(
            "'{region}' is not an AWS region"
        )))
    }
}

/// Temporary AWS credentials. Only SigV4 signing reads them.
pub struct AwsCredentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Zeroizing<String>,
}

/// What an exchange yields.
pub enum Credentials {
    /// Signs each AWS request.
    Aws(AwsCredentials),
    /// Sent as `Authorization: Bearer`.
    Bearer(Zeroizing<String>),
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Aws(_) => "Credentials::Aws(..)",
            Self::Bearer(_) => "Credentials::Bearer(..)",
        })
    }
}

/// The lease an exchange acts for.
#[derive(Debug, Clone)]
pub struct LeaseContext {
    /// The hop's own lease (not its root).
    pub lease_id: [u8; 16],
    pub root_id: [u8; 16],
    /// Every lease from the root to this one; revoking any purges the entry.
    pub lineage: Vec<[u8; 16]>,
    pub expires_at_ms: u64,
    /// The lease's effective route scope, rendered stably.
    pub scope: String,
}

impl LeaseContext {
    /// The lease ID as written in audit and revocation notices; also the
    /// `latch_lease` claim and the AWS `RoleSessionName`.
    #[must_use]
    pub fn rendered_id(&self) -> String {
        Uuid::from_bytes(self.lease_id).to_string()
    }
}

/// The token a route exchanges.
#[derive(Debug, Clone, Copy)]
pub enum Subject<'a> {
    /// A token latch signs for this grant and lease.
    Grant(&'a str),
    /// GCP only, the older form: a workload token from this environment
    /// variable of the Hub. It names no lease, but the result is still
    /// cached per lease and dropped on revoke.
    Env(&'a str),
}

/// Where and as whom one route exchanges.
#[derive(Debug, Clone)]
pub struct Target<'a> {
    /// The route the credentials are for; two routes never share them.
    pub route: &'a str,
    pub provider: Provider,
    pub subject: Subject<'a>,
    /// AWS: the token audience (`sts.amazonaws.com`). GCP: the workload
    /// identity provider, `//iam.googleapis.com/projects/.../providers/...`.
    pub audience: &'a str,
    pub role_arn: Option<&'a str>,
    /// From [`sts_endpoint`].
    pub endpoint: Url,
    /// Lets a loopback endpoint through the outbound check (local mocks).
    pub allow_loopback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    /// Root, then every lease down to this one: a lease ID alone can repeat
    /// under another root.
    chain: Vec<[u8; 16]>,
    route: String,
    provider: Provider,
    subject: String,
    role: String,
    audience: String,
    endpoint: String,
    scope: String,
}

struct Cached {
    credentials: Arc<Credentials>,
    expires_at_ms: u64,
    lineage: Vec<[u8; 16]>,
}

/// Exchanges and caches credentials per lease.
pub struct Exchanger {
    state_dir: PathBuf,
    cache: Mutex<HashMap<CacheKey, Cached>>,
    /// Moves after each purge. A revoke purges after it marks the lease, so
    /// an exchange in flight wakes here and asks `revoked` again.
    purged: tokio::sync::watch::Sender<u64>,
}

impl fmt::Debug for Exchanger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchanger")
            .field("state_dir", &self.state_dir)
            .finish_non_exhaustive()
    }
}

impl Exchanger {
    /// An exchanger signing with the issuer kept under `state_dir`. The
    /// issuer is read at each exchange, so a rotation needs no restart.
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            cache: Mutex::new(HashMap::new()),
            purged: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Credentials for `lease` at `target`, from the cache or a fresh
    /// exchange. `revoked` is asked before a cached value is used, before
    /// the provider is called, at each purge while it is called, and after
    /// it answers, so a revoke racing an exchange wins. A revoke that
    /// purges before the call starts stops it from starting; one during the
    /// call abandons it.
    pub async fn credentials(
        &self,
        master: &MasterKey,
        client: &reqwest::Client,
        lease: &LeaseContext,
        target: &Target<'_>,
        revoked: &(dyn Fn() -> bool + Sync),
        now_ms: u64,
    ) -> Result<Arc<Credentials>, OidcError> {
        // `now_ms` is when the call began; the revoke checks and the
        // exchange take time, so expiry is checked against the time since.
        let entered = std::time::Instant::now();
        let now = || {
            let elapsed = u64::try_from(entered.elapsed().as_millis()).unwrap_or(u64::MAX);
            now_ms.saturating_add(elapsed)
        };
        let expired = || lease.expires_at_ms <= now();
        let mut chain = vec![lease.root_id];
        chain.extend_from_slice(&lease.lineage);
        chain.push(lease.lease_id);
        if revoked() {
            // This lease's entries only: its ID may repeat under another root.
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|_, c| c.lineage != chain);
            return Err(OidcError::Revoked);
        }
        let key = CacheKey {
            chain: chain.clone(),
            route: target.route.to_owned(),
            provider: target.provider,
            subject: match target.subject {
                Subject::Grant(grant) => format!("grant:{grant}"),
                Subject::Env(name) => format!("env:{name}"),
            },
            role: target.role_arn.unwrap_or_default().to_owned(),
            audience: target.audience.to_owned(),
            endpoint: target.endpoint.to_string(),
            scope: lease.scope.clone(),
        };
        let hit = {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            let now = now();
            cache.retain(|_, c| c.expires_at_ms > now);
            if expired() {
                return Err(OidcError::Exchange("the lease has expired".to_owned()));
            }
            cache.get(&key).map(|hit| Arc::clone(&hit.credentials))
        };
        if let Some(hit) = hit {
            match target.subject {
                Subject::Env(_) => return Ok(hit),
                Subject::Grant(grant) => {
                    // `oidc retire-grant` runs in another process: a grant
                    // retired (or rebound) since the exchange drops what
                    // was cached for it, here at its next use.
                    match self.grant_in_use(grant, &grant_binding(target)) {
                        // The read can be slow: a revoke or expiry that
                        // landed meanwhile still wins.
                        Ok(true) if revoked() => return Err(OidcError::Revoked),
                        Ok(true) if expired() => {
                            return Err(OidcError::Exchange("the lease has expired".to_owned()));
                        }
                        Ok(true) => return Ok(hit),
                        Ok(false) => self.forget_grant(grant),
                        Err(e) => {
                            self.forget_grant(grant);
                            return Err(e);
                        }
                    }
                }
            }
        }
        // A role STS would refuse must not reserve a grant name.
        if target.provider == Provider::Aws {
            let role = target
                .role_arn
                .ok_or_else(|| OidcError::Invalid("aws OIDC routes need role_arn".to_owned()))?;
            let partition = RoleArn::parse(role)?.partition;
            let host = target.endpoint.host_str().unwrap_or_default();
            let gov_sts = host.starts_with("sts.us-gov-");
            if host.ends_with(".amazonaws.com") && (partition == "aws-us-gov") != gov_sts {
                return Err(OidcError::Invalid(format!(
                    "role partition {partition} does not match STS {host}"
                )));
            }
            if partition == "aws-cn" {
                return Err(OidcError::Invalid(
                    "aws-cn roles are not supported".to_owned(),
                ));
            }
        }
        validate_outbound_url(&target.endpoint, target.allow_loopback)
            .await
            .map_err(|e| OidcError::Exchange(e.to_string()))?;
        let token = match target.subject {
            Subject::Grant(grant) => {
                self.mint(master, lease, grant, target, revoked, (now_ms, entered))
                    .await?
            }
            Subject::Env(_) if target.provider != Provider::Gcp => {
                return Err(OidcError::Invalid(
                    "only gcp routes take a token from the environment".to_owned(),
                ));
            }
            Subject::Env(name) => Zeroizing::new(
                std::env::var(name)
                    .ok()
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| OidcError::Exchange(format!("{name} is not set")))?,
            ),
        };
        // Watch purges from before the last check, so a revoke landing
        // between that check and the provider call is seen first (#78).
        let mut purged = self.purged.subscribe();
        // Signing can wait on the issuer lock; a revoke in that time stops
        // the token before it reaches the provider.
        if revoked() {
            return Err(OidcError::Revoked);
        }
        if expired() {
            return Err(OidcError::Exchange("the lease has expired".to_owned()));
        }
        let call = async {
            match target.provider {
                Provider::Aws => aws_exchange(client, lease, target, &token).await,
                Provider::Gcp => gcp_exchange(client, target, &token).await,
            }
        };
        // Biased: a revoke already seen is never followed by the call.
        let (credentials, lifetime_ms) = tokio::select! {
            biased;
            () = revoked_at_purge(&mut purged, revoked) => return Err(OidcError::Revoked),
            reply = call => reply?,
        };
        // A grant retired while the provider answered gets nothing, and
        // nothing is cached for it.
        if let Subject::Grant(grant) = target.subject {
            match self.grant_in_use(grant, &grant_binding(target)) {
                Ok(true) => {}
                Ok(false) => {
                    self.forget_grant(grant);
                    return Err(OidcError::Invalid(format!("grant '{grant}' is not bound")));
                }
                Err(e) => {
                    self.forget_grant(grant);
                    return Err(e);
                }
            }
        }
        let credentials = Arc::new(credentials);
        // The cache lifetime counts from the start, so it ends sooner.
        let expires_at_ms = (now_ms + lifetime_ms)
            .saturating_sub(REFRESH_MARGIN_MS)
            .min(lease.expires_at_ms);
        // A revoke marks the lease before it purges, and the purge takes
        // this lock: asking again under the lock means a purge that already
        // ran is seen here, and one still to run finds the entry.
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if revoked() {
            return Err(OidcError::Revoked);
        }
        // A lease that expired while this ran (the exchange, or a slow
        // revoke check) gets nothing.
        if expired() {
            return Err(OidcError::Exchange("the lease has expired".to_owned()));
        }
        if expires_at_ms > now() {
            cache.insert(
                key,
                Cached {
                    credentials: Arc::clone(&credentials),
                    expires_at_ms,
                    lineage: chain,
                },
            );
        }
        Ok(credentials)
    }

    /// Drops every cached credential of a lease in `revoked` or below one,
    /// and wakes any exchange in flight to check its lease again.
    pub fn purge(&self, revoked: &[[u8; 16]]) {
        // First: waiting on the cache lock must not delay the wake-up.
        self.notify_revoke();
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, c| !c.lineage.iter().any(|id| revoked.contains(id)));
    }

    /// Wakes every exchange in flight to ask `revoked` again. A caller that
    /// marks a lease under a lock calls this under the same lock, so an
    /// exchange that wakes sees the mark.
    pub fn notify_revoke(&self) {
        self.purged.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Whether the issuer still holds `grant` for `binding`: `Err` once it
    /// is retired or bound elsewhere, `Ok(false)` if the issuer has no
    /// record of it (replaced since), so it is exchanged afresh.
    fn grant_in_use(&self, grant: &str, binding: &str) -> Result<bool, OidcError> {
        let issuer = Issuer::load(&self.state_dir)?.ok_or(OidcError::NotInitialized)?;
        Ok(!issuer.check_grant(grant, binding)?)
    }

    /// Drops every cached credential exchanged for `grant`.
    fn forget_grant(&self, grant: &str) {
        let subject = format!("grant:{grant}");
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k, _| k.subject != subject);
    }

    /// Number of cached credentials (for tests and status).
    #[must_use]
    pub fn cached(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    async fn mint(
        &self,
        master: &MasterKey,
        lease: &LeaseContext,
        grant: &str,
        target: &Target<'_>,
        revoked: &(dyn Fn() -> bool + Sync),
        (now_ms, entered): (u64, std::time::Instant),
    ) -> Result<Zeroizing<String>, OidcError> {
        let state_dir = self.state_dir.clone();
        let expires_at_ms = lease.expires_at_ms;
        let master = master.clone();
        let grant_name = grant;
        let grant = grant.to_owned();
        let audience = token_audience(target);
        let binding = grant_binding(target);
        let lease_id = lease.rendered_id();
        let stopped = |_| OidcError::Key("token signing stopped".to_owned());
        // Check, sign and reserve under one lock: a retire or a second
        // route racing for a new name sees either all of it or none.
        let (lock, mut issuer, token, first_use) = tokio::task::spawn_blocking(move || {
            let lock = Issuer::lock(&state_dir)?;
            let issuer = lock.load()?.ok_or(OidcError::NotInitialized)?;
            // The lock may have been held a while: a lease that expired
            // meanwhile reserves no name.
            let elapsed = u64::try_from(entered.elapsed().as_millis()).unwrap_or(u64::MAX);
            if expires_at_ms <= now_ms.saturating_add(elapsed) {
                return Err(OidcError::Exchange("the lease has expired".to_owned()));
            }
            let first_use = issuer.check_grant(&grant, &binding)?;
            let request = TokenRequest {
                grant: &grant,
                audience: &audience,
                lease_id: &lease_id,
            };
            let token = issuer.mint(&master, &request, now_ms / 1_000)?;
            Ok::<_, OidcError>((lock, issuer, token, first_use))
        })
        .await
        .map_err(stopped)??;
        // A revoke that landed while waiting for the lock reserves no name;
        // the lock is still held, so nothing has been saved.
        if revoked() {
            return Err(OidcError::Revoked);
        }
        if first_use {
            // Reserve the name only once a token was signed; if that fails
            // the token is dropped unused.
            let (grant, binding) = (grant_name.to_owned(), grant_binding(target));
            tokio::task::spawn_blocking(move || {
                issuer.bind_grant(&grant, &binding, now_ms / 1_000)?;
                lock.save(&issuer)
            })
            .await
            .map_err(stopped)??;
        }
        Ok(token)
    }
}

/// Returns once a purge lands and `revoked` then holds; never otherwise.
async fn revoked_at_purge(
    purged: &mut tokio::sync::watch::Receiver<u64>,
    revoked: &(dyn Fn() -> bool + Sync),
) {
    loop {
        if purged.changed().await.is_err() {
            return std::future::pending().await;
        }
        if revoked() {
            return;
        }
    }
}

/// What a grant name is tied to on first use: the AWS role it assumes, or
/// the GCP workload identity provider.
fn grant_binding(target: &Target<'_>) -> String {
    match (target.provider, target.role_arn) {
        (Provider::Aws, Some(role)) => format!("aws:{role}"),
        (Provider::Aws, None) => "aws:".to_owned(),
        (Provider::Gcp, _) => format!("gcp:{}", target.audience),
    }
}

/// The JWT `aud`. GCP expects the provider's resource name as an https URL.
fn token_audience(target: &Target<'_>) -> String {
    match target.provider {
        Provider::Gcp if target.audience.starts_with("//") => format!("https:{}", target.audience),
        _ => target.audience.to_owned(),
    }
}

async fn aws_exchange(
    client: &reqwest::Client,
    lease: &LeaseContext,
    target: &Target<'_>,
    token: &str,
) -> Result<(Credentials, u64), OidcError> {
    let role = target
        .role_arn
        .ok_or_else(|| OidcError::Invalid("aws OIDC routes need role_arn".to_owned()))?;
    let session = lease.rendered_id();
    let duration = AWS_SESSION_SECS.to_string();
    let form = [
        ("Action", "AssumeRoleWithWebIdentity"),
        ("Version", "2011-06-15"),
        ("RoleArn", role),
        ("RoleSessionName", session.as_str()),
        ("DurationSeconds", duration.as_str()),
        ("WebIdentityToken", token),
    ];
    let (status, body) = post(client, &target.endpoint, &form).await?;
    let parsed = parse_assume_role(&body);
    if !status.is_success() {
        return Err(match parsed {
            Err(e) => e,
            Ok(_) => OidcError::Exchange(format!("AWS STS returned {status}")),
        });
    }
    let parsed = parsed?;
    let credentials = Credentials::Aws(AwsCredentials {
        access_key_id: parsed.access_key_id,
        secret_access_key: parsed.secret_access_key,
        session_token: parsed.session_token,
    });
    Ok((credentials, AWS_SESSION_SECS * 1_000))
}

async fn gcp_exchange(
    client: &reqwest::Client,
    target: &Target<'_>,
    token: &str,
) -> Result<(Credentials, u64), OidcError> {
    let form = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("audience", target.audience),
        ("scope", GCP_SCOPE),
        (
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
        ("subject_token", token),
    ];
    let (status, body) = post(client, &target.endpoint, &form).await?;
    let reply: Value = serde_json::from_str(&body)
        .map_err(|_| OidcError::Exchange("Google STS reply is not JSON".to_owned()))?;
    if !status.is_success() {
        let code = reply
            .get("error")
            .and_then(Value::as_str)
            .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .unwrap_or("unknown");
        return Err(OidcError::Exchange(format!("Google STS refused: {code}")));
    }
    let access = reply
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| OidcError::Exchange("Google STS reply has no access_token".to_owned()))?;
    let lifetime = reply
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(3_600)
        .min(3_600);
    Ok((
        Credentials::Bearer(Zeroizing::new(access.to_owned())),
        lifetime * 1_000,
    ))
}

/// POSTs a form and reads at most [`MAX_REPLY_BYTES`] of the reply.
async fn post(
    client: &reqwest::Client,
    endpoint: &Url,
    form: &[(&str, &str)],
) -> Result<(reqwest::StatusCode, Zeroizing<String>), OidcError> {
    let unreachable = |_| OidcError::Exchange(format!("cannot reach {endpoint}"));
    let mut response = client
        .post(endpoint.clone())
        .form(form)
        .send()
        .await
        .map_err(unreachable)?;
    let status = response.status();
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > MAX_REPLY_BYTES {
            return Err(OidcError::Exchange(format!(
                "{endpoint} replied with more than {MAX_REPLY_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    let text = std::str::from_utf8(&body)
        .map_err(|_| OidcError::Exchange(format!("{endpoint} replied with non-UTF-8")))?;
    Ok((status, Zeroizing::new(text.to_owned())))
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "exchange_timing_tests.rs"]
mod timing_tests;

#[cfg(test)]
#[path = "exchange_revoke_tests.rs"]
mod revoke_tests;
