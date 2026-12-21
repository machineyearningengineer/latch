//! Issuer state: identity, keys and their rotation, token minting, and the
//! static discovery files.
//!
//! Every key is published before it signs, the first one included. `new`
//! and `prepare` add a next key that appears in the JWKS but signs nothing;
//! `activate` switches signing to it only once the live JWKS lists it and it
//! has signed with this machine's custody. The old key stays published until
//! every token it signed has expired, plus clock skew.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch_kernel::brand;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::OidcError;
use super::key::{IssuerKey, KeyBackend};
use super::store::write_atomic;
use crate::custody::crypto::MasterKey;

/// Lifetime of a minted token. Tokens are exchanged at once, never stored.
pub const TOKEN_TTL_SECS: u64 = 300;

/// Allowance for provider clock skew when retiring a key.
pub const CLOCK_SKEW_SECS: u64 = 60;

/// Longest grant name or issuer instance ID.
pub const MAX_NAME_LEN: usize = 64;

const STATE_VERSION: u32 = 1;
pub(super) const STATE_DIR: &str = "oidc";
const STATE_FILE: &str = "issuer.json";
const WELL_KNOWN: &str = ".well-known";
const DISCOVERY_FILE: &str = "openid-configuration";
const JWKS_FILE: &str = "jwks.json";

/// Where a key is in its rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum KeyState {
    /// Published, not yet signing.
    Next,
    /// Signing new tokens.
    Active,
    /// No longer signing; published until `until` (unix seconds).
    Retired { until: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyEntry {
    key: IssuerKey,
    #[serde(flatten)]
    state: KeyState,
    created: u64,
    /// When `publish` last wrote this key into the JWKS files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published: Option<u64>,
}

/// What one token asserts.
#[derive(Debug, Clone, Copy)]
pub struct TokenRequest<'a> {
    /// Stable grant name; `sub` is built from it.
    pub grant: &'a str,
    /// Provider audience (`aud`), for example `sts.amazonaws.com`.
    pub audience: &'a str,
    /// Lease that will act with the exchanged credentials.
    pub lease_id: &'a str,
}

/// One latch OIDC issuer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issuer {
    version: u32,
    issuer: String,
    instance: String,
    keys: Vec<KeyEntry>,
    /// Every grant name that has ever been in a `sub`. Entries are never
    /// removed: a name stays tied to its first role, and once retired it
    /// signs nothing again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    grants: BTreeMap<String, GrantRecord>,
}

/// What a grant name is reserved for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    /// `aws:<role ARN>` or `gcp:<audience>`; empty if retired before use.
    pub binding: String,
    pub since: u64,
    /// When the grant was retired (unix seconds); a tombstone from then on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<u64>,
}

impl Issuer {
    /// A new issuer whose first key is next, not yet signing: publish it,
    /// upload the files, then `activate` it, so no provider ever sees a token
    /// from a key it cannot fetch.
    pub fn new(issuer: &str, instance: &str, key: IssuerKey, now: u64) -> Result<Self, OidcError> {
        validate_name(instance)?;
        Ok(Self {
            version: STATE_VERSION,
            issuer: validate_issuer_url(issuer)?,
            instance: instance.to_owned(),
            keys: vec![KeyEntry {
                key,
                state: KeyState::Next,
                created: now,
                published: None,
            }],
            grants: BTreeMap::new(),
        })
    }

    /// Loads the issuer kept under `state_dir`, if there is one.
    pub fn load(state_dir: &Path) -> Result<Option<Self>, OidcError> {
        let path = state_path(state_dir);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let issuer: Self = serde_json::from_slice(&bytes)?;
        issuer.check_version()?;
        Ok(Some(issuer))
    }

    /// Refuses issuer state written in a format this binary does not know.
    pub fn check_version(&self) -> Result<(), OidcError> {
        if self.version != STATE_VERSION {
            return Err(OidcError::Invalid(format!(
                "unsupported issuer state version {}",
                self.version
            )));
        }
        Ok(())
    }

    /// The `iss` value and discovery `issuer`, byte-identical.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The instance part of every `sub`.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Where the JWKS is published.
    #[must_use]
    pub fn jwks_uri(&self) -> String {
        format!("{}/{WELL_KNOWN}/{JWKS_FILE}", self.issuer)
    }

    /// `latch:<instance>:grant:<name>`: stable for the life of the grant, so
    /// a cloud trust policy pinned to it never needs editing on lease renewal.
    pub fn subject(&self, grant: &str) -> Result<String, OidcError> {
        validate_name(grant)?;
        Ok(format!(
            "{}:{}:grant:{grant}",
            brand::APP_NAME,
            self.instance
        ))
    }

    /// Whether `grant` may sign for `binding` (`aws:<role>` or
    /// `gcp:<audience>`). `Ok(true)` means it is unused and must be recorded
    /// with [`Self::bind_grant`] under the issuer lock before signing.
    pub fn check_grant(&self, grant: &str, binding: &str) -> Result<bool, OidcError> {
        validate_name(grant)?;
        match self.grants.get(grant) {
            None => Ok(true),
            Some(r) if r.retired.is_some() => Err(OidcError::Invalid(format!(
                "grant '{grant}' was retired; its name stays reserved, choose another"
            ))),
            Some(r) if r.binding == binding => Ok(false),
            Some(r) => Err(OidcError::Invalid(format!(
                "grant '{grant}' is reserved for {}; choose another name",
                r.binding
            ))),
        }
    }

    /// The `sub` for `grant`, refused once the grant is retired, so no
    /// copy of the issuer state can sign for a retired name.
    fn signable_subject(&self, grant: &str) -> Result<String, OidcError> {
        if self.grants.get(grant).is_some_and(|r| r.retired.is_some()) {
            return Err(OidcError::Invalid(format!("grant '{grant}' was retired")));
        }
        self.subject(grant)
    }

    /// Ties an unused grant name to `binding` for good.
    pub fn bind_grant(&mut self, grant: &str, binding: &str, now: u64) -> Result<(), OidcError> {
        if self.check_grant(grant, binding)? {
            self.grants.insert(
                grant.to_owned(),
                GrantRecord {
                    binding: binding.to_owned(),
                    since: now,
                    retired: None,
                },
            );
        }
        Ok(())
    }

    /// Retires a grant name: no token is signed for it again, and it can
    /// never be bound to anything else. An unused name is reserved too.
    pub fn retire_grant(&mut self, grant: &str, now: u64) -> Result<(), OidcError> {
        validate_name(grant)?;
        let record = self
            .grants
            .entry(grant.to_owned())
            .or_insert_with(|| GrantRecord {
                binding: String::new(),
                since: now,
                retired: None,
            });
        record.retired.get_or_insert(now);
        Ok(())
    }

    /// Every grant name this issuer has used or retired.
    pub fn grants(&self) -> impl Iterator<Item = (&str, &GrantRecord)> {
        self.grants.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Keys with their rotation state, signing key first.
    pub fn keys(&self) -> impl Iterator<Item = (&IssuerKey, KeyState)> {
        let rank = |s: &KeyState| match s {
            KeyState::Active => 0,
            KeyState::Next => 1,
            KeyState::Retired { .. } => 2,
        };
        let mut keys: Vec<_> = self.keys.iter().collect();
        keys.sort_by_key(|e| rank(&e.state));
        keys.into_iter().map(|e| (&e.key, e.state))
    }

    /// Signs a token for one exchange. The result is a bearer credential for
    /// that exchange only: never log, print or store it.
    pub fn mint(
        &self,
        master: &MasterKey,
        req: &TokenRequest<'_>,
        now: u64,
    ) -> Result<Zeroizing<String>, OidcError> {
        let key = self
            .keys
            .iter()
            .find(|e| e.state == KeyState::Active)
            .map(|e| &e.key)
            .ok_or_else(|| {
                OidcError::Key(
                    "no active issuer key; publish, upload the files, then rotate --activate"
                        .to_owned(),
                )
            })?;
        let header = json!({ "alg": "ES256", "kid": key.kid(), "typ": "JWT" });
        let claims = json!({
            "iss": self.issuer,
            "sub": self.signable_subject(req.grant)?,
            "aud": validate_audience(req.audience)?,
            "iat": now,
            "nbf": now,
            "exp": now + TOKEN_TTL_SECS,
            "jti": fresh_jti()?,
            lease_claim(): validate_lease_id(req.lease_id)?,
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?)
        );
        let sig = key.sign(master, signing_input.as_bytes())?;
        Ok(Zeroizing::new(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(sig)
        )))
    }

    /// The OpenID Provider metadata document.
    #[must_use]
    pub fn discovery(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "jwks_uri": self.jwks_uri(),
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "claims_supported": ["iss", "sub", "aud", "iat", "nbf", "exp", "jti", lease_claim()],
        })
    }

    /// The JWKS: next, active and not-yet-expired retired keys.
    pub fn jwks(&self, now: u64) -> Result<Value, OidcError> {
        let keys = self
            .keys
            .iter()
            .filter(|e| is_published(e.state, now))
            .map(|e| e.key.jwk())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({ "keys": keys }))
    }

    /// Writes `.well-known/openid-configuration`, `.well-known/jwks.json`
    /// and `.nojekyll` (so GitHub Pages serves the dot-directory) under
    /// `out`, each atomically, after dropping expired retired keys. Records
    /// what was published; save the issuer afterwards under the same lock.
    pub fn publish(&mut self, out: &Path, now: u64) -> Result<Vec<PathBuf>, OidcError> {
        self.prune(now);
        let well_known = out.join(WELL_KNOWN);
        fs::create_dir_all(&well_known)?;
        let discovery = well_known.join(DISCOVERY_FILE);
        let jwks = well_known.join(JWKS_FILE);
        let nojekyll = out.join(".nojekyll");
        write_atomic(&discovery, &pretty(&self.discovery())?, 0o644)?;
        write_atomic(&jwks, &pretty(&self.jwks(now)?)?, 0o644)?;
        write_atomic(&nojekyll, b"", 0o644)?;
        for entry in &mut self.keys {
            entry.published = Some(now);
        }
        Ok(vec![discovery, jwks, nojekyll])
    }

    /// Adds a next key. It is published by the next `publish` and signs
    /// nothing until `activate`. With `replace_next`, a next Secure Enclave
    /// key that cannot sign here (restored onto another Mac) is replaced:
    /// it has signed nothing. Its kid is returned. Only the operator asks
    /// for that, so a passing Enclave error never discards a usable key, and
    /// a key that signs, or a software key, is never replaced.
    pub fn prepare(
        &mut self,
        master: &MasterKey,
        key: IssuerKey,
        now: u64,
        replace_next: bool,
    ) -> Result<Option<String>, OidcError> {
        let mut replaced = None;
        if let Some(i) = self.keys.iter().position(|e| e.state == KeyState::Next) {
            let next = &self.keys[i].key;
            if !replace_next {
                return Err(OidcError::Rotation(
                    "a next key is already prepared; publish it, then activate it (or \
                     --replace-next if it is a Secure Enclave key that cannot sign here)"
                        .to_owned(),
                ));
            }
            let stranded = next.backend() == KeyBackend::Enclave
                && next
                    .sign(master, b"latch oidc issuer key prepare probe")
                    .is_err();
            if !stranded {
                return Err(OidcError::Rotation(format!(
                    "next key {} signs here or is not an Enclave key; publish and activate it",
                    next.kid()
                )));
            }
            replaced = Some(next.kid().to_owned());
            self.keys.remove(i);
        }
        self.prune(now);
        self.keys.push(KeyEntry {
            key,
            state: KeyState::Next,
            created: now,
            published: None,
        });
        Ok(replaced)
    }

    /// Switches signing to the next key, but only when it has been
    /// published, `live_jwks` (fetched from the public `jwks_uri`) lists every
    /// key this issuer publishes exactly once and unchanged, and the next key
    /// signs with `master`. The old key retires and stays published until its
    /// last token has expired.
    pub fn activate(
        &mut self,
        master: &MasterKey,
        live_jwks: &Value,
        now: u64,
    ) -> Result<String, OidcError> {
        let next = self
            .keys
            .iter()
            .position(|e| e.state == KeyState::Next)
            .ok_or_else(|| OidcError::Rotation("no next key; run rotate --prepare".to_owned()))?;
        let entry = self
            .keys
            .get(next)
            .ok_or_else(|| OidcError::Rotation("no next key".to_owned()))?;
        if entry.published.is_none() {
            return Err(OidcError::Rotation(
                "the next key has not been published yet; run publish and upload the files"
                    .to_owned(),
            ));
        }
        self.check_live(live_jwks, now)?;
        entry
            .key
            .sign(master, b"latch oidc issuer key activation probe")
            .map_err(|e| {
                OidcError::Rotation(format!(
                    "key {} cannot sign here, so it stays next: {e}",
                    entry.key.kid()
                ))
            })?;
        let kid = entry.key.kid().to_owned();
        let until = now + TOKEN_TTL_SECS + CLOCK_SKEW_SECS;
        for (i, e) in self.keys.iter_mut().enumerate() {
            if i == next {
                e.state = KeyState::Active;
            } else if e.state == KeyState::Active {
                e.state = KeyState::Retired { until };
            }
        }
        Ok(kid)
    }

    /// Every key published now must appear in `live` once, with the same
    /// public point and signing metadata.
    fn check_live(&self, live: &Value, now: u64) -> Result<(), OidcError> {
        let listed = live
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| OidcError::Rotation("the live JWKS has no keys list".to_owned()))?;
        for entry in self.keys.iter().filter(|e| is_published(e.state, now)) {
            let want = entry.key.jwk()?;
            let mut matches = listed.iter().filter(|k| k.get("kid") == want.get("kid"));
            let ok = matches.next().is_some_and(|k| same_key(k, &want)) && matches.next().is_none();
            if !ok {
                return Err(OidcError::Rotation(format!(
                    "the live JWKS does not list key {} exactly once as published; upload the published files first",
                    entry.key.kid()
                )));
            }
        }
        Ok(())
    }

    fn prune(&mut self, now: u64) {
        self.keys.retain(|e| is_published(e.state, now));
    }
}

/// Validates an issuer URL: `https`, a host, no userinfo, query, fragment
/// or trailing `/`, and unchanged by URL parsing (so `iss` matches exactly).
pub fn validate_issuer_url(raw: &str) -> Result<String, OidcError> {
    let bad = |why: &str| OidcError::Invalid(format!("issuer URL {why}"));
    if raw.ends_with('/') || raw.contains(['?', '#', '@']) {
        return Err(bad(
            "must not end in '/' or carry a query, fragment or userinfo",
        ));
    }
    let url = url::Url::parse(raw).map_err(|_| bad("is not a valid URL"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(bad("must be https with a host"));
    }
    if url.as_str().trim_end_matches('/') != raw {
        return Err(bad(
            "must be written in canonical form (lowercase host, no default port)",
        ));
    }
    Ok(raw.to_owned())
}

/// Validates a grant name or instance ID: 1-64 of `a-z 0-9 . _ -`, starting
/// with a letter or digit. No `:`, which separates `sub` parts.
pub fn validate_name(name: &str) -> Result<(), OidcError> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(OidcError::Invalid(format!(
            "'{name}' must be 1-{MAX_NAME_LEN} of a-z, 0-9, '.', '_', '-', starting with a letter or digit"
        )))
    }
}

pub fn validate_audience(aud: &str) -> Result<&str, OidcError> {
    if aud.is_empty() || aud.len() > 256 || !aud.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(OidcError::Invalid(
            "audience must be 1-256 printable characters".to_owned(),
        ));
    }
    Ok(aud)
}

/// The lease ID also becomes the AWS `RoleSessionName` (`[\w+=,.@-]{2,64}`).
fn validate_lease_id(id: &str) -> Result<&str, OidcError> {
    let ok = (2..=64).contains(&id.len())
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
        });
    if ok {
        Ok(id)
    } else {
        Err(OidcError::Invalid(
            "lease ID cannot be a session name".to_owned(),
        ))
    }
}

/// Claim carrying the lease ID, so cloud audit logs show which lease acted.
fn lease_claim() -> String {
    format!("{}_lease", brand::APP_NAME)
}

fn fresh_jti() -> Result<String, OidcError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| OidcError::Key("rng failed".to_owned()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn is_published(state: KeyState, now: u64) -> bool {
    match state {
        KeyState::Next | KeyState::Active => true,
        KeyState::Retired { until } => now < until,
    }
}

fn same_key(live: &Value, want: &Value) -> bool {
    ["kty", "crv", "x", "y", "kid", "use", "alg"]
        .iter()
        .all(|f| live.get(f).is_some() && live.get(f) == want.get(f))
}

pub(super) fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_DIR).join(STATE_FILE)
}

fn pretty(value: &Value) -> Result<Vec<u8>, OidcError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
#[path = "issuer_tests.rs"]
mod tests;
