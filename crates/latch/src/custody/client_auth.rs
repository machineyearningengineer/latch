//! How latch proves which OAuth client it is at a token endpoint: a public client by its ID and
//! PKCE alone, or a client registered in advance (Google, Slack) by its secret as well.
//!
//! A static client's secret is typed at `latch login` and kept only inside the sealed
//! [`OAuthTokenSet`], next to the refresh token it is needed for. It is never in the config.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::RequestBuilder;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::custody::crypto::MasterKey;
use crate::custody::oauth::DiscoveredOAuth;
use crate::custody::{AuthPrompt, CustodyError, OAuthStaticConfig, OAuthTokenSet};
use crate::store::{AccountRow, Store};

pub(crate) const NONE: &str = "none";
const POST: &str = "client_secret_post";
const BASIC: &str = "client_secret_basic";

/// Longest part of a provider's own error text that latch repeats.
const MAX_ERROR_CHARS: usize = 300;

/// What a token endpoint's error code says is at fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Only a new login helps, not another try.
    Login,
    /// The request or the provider, which says nothing about the login.
    Request,
    Unclear,
}

/// The error codes latch knows, in lower case: AWS writes some of its codes in capitals. They
/// are those of OAuth (RFC 6749, 6750, 8628 and 8707) and OpenID Connect, all that AWS lists for
/// its sign-in service, and the common ones of GitHub, Google and Slack.
const CODES: &[(&str, Fault)] = &[
    ("invalid_grant", Fault::Login),
    ("invalid_client", Fault::Login),
    ("unauthorized_client", Fault::Login),
    ("invalid_refresh_token", Fault::Login),
    ("invalid_client_id", Fault::Login),
    ("bad_client_secret", Fault::Login),
    ("token_expired", Fault::Login),
    ("token_revoked", Fault::Login),
    ("user_credentials_changed", Fault::Login),
    ("invalid_request", Fault::Request),
    ("invalid_scope", Fault::Request),
    ("invalid_target", Fault::Request),
    ("unsupported_grant_type", Fault::Request),
    ("server_error", Fault::Request),
    ("temporarily_unavailable", Fault::Request),
    ("service_unavailable", Fault::Request),
    ("slow_down", Fault::Request),
    ("rate_exceeded", Fault::Request),
    ("access_denied", Fault::Unclear),
    ("account_inactive", Fault::Unclear),
    ("admin_policy_enforced", Fault::Unclear),
    ("authcode_expired", Fault::Unclear),
    ("bad_refresh_token", Fault::Unclear),
    ("conflict", Fault::Unclear),
    ("consent_required", Fault::Unclear),
    ("expired_token", Fault::Unclear),
    ("fatal_error", Fault::Unclear),
    ("incorrect_client_credentials", Fault::Unclear),
    ("insufficient_permissions", Fault::Unclear),
    ("insufficient_scope", Fault::Unclear),
    ("interaction_required", Fault::Unclear),
    ("internal_error", Fault::Unclear),
    ("internal_failure", Fault::Unclear),
    ("invalid_auth", Fault::Unclear),
    ("invalid_token", Fault::Unclear),
    ("login_required", Fault::Unclear),
    ("org_internal", Fault::Unclear),
    ("rate_limit_exceeded", Fault::Unclear),
    ("ratelimited", Fault::Unclear),
    ("resource_not_found", Fault::Unclear),
    ("service_quota_exceeded", Fault::Unclear),
];

/// Where a static client's secret came from, for the hint when the provider refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretSource {
    Absent,
    /// The route's method sends no secret, so entering one cannot help.
    Unusable,
    Entered,
    Stored,
}

/// A static client's secret and how to send it.
pub(crate) struct StaticClientAuth {
    pub(crate) secret: Option<Zeroizing<String>>,
    pub(crate) method: String,
    pub(crate) source: SecretSource,
}

impl StaticClientAuth {
    /// Says what to do about the client's secret when the provider refused the client.
    pub(crate) fn explain(&self, err: CustodyError) -> CustodyError {
        let CustodyError::OAuth(msg) = err else {
            return err;
        };
        if !(msg.contains("client") || msg.contains("HTTP 401")) {
            return CustodyError::OAuth(msg);
        }
        let hint = match self.source {
            SecretSource::Absent => "if this client has a secret, repeat the login with",
            SecretSource::Stored => {
                "the stored client secret was used; if it changed, repeat the login with"
            }
            SecretSource::Unusable | SecretSource::Entered => return CustodyError::OAuth(msg),
        };
        CustodyError::OAuth(format!("{msg}; {hint} --client-secret-stdin"))
    }
}

/// Finds the secret of the static client `client_id`: the one just entered, else the one sealed
/// with this account's last login, held for a move or not, if that login was with the same client
/// at the same provider, else, if the config names a method that needs one, the one `prompt` asks
/// for.
#[allow(clippy::too_many_arguments)]
pub(crate) fn static_client_auth(
    store: &Store,
    master_key: &MasterKey,
    account: &AccountRow,
    client_id: &str,
    cfg: &OAuthStaticConfig,
    discovered: &DiscoveredOAuth,
    entered: Option<Zeroizing<String>>,
    prompt: &dyn AuthPrompt,
) -> Result<StaticClientAuth, CustodyError> {
    let configured = cfg.token_endpoint_auth_method.as_deref();
    if configured == Some(NONE) {
        if entered.is_some() {
            return Err(CustodyError::OAuth(
                "a client secret was entered, but the route's token_endpoint_auth_method is \"none\""
                    .to_owned(),
            ));
        }
        return Ok(public(NONE, SecretSource::Unusable));
    }

    let (secret, source) = if let Some(secret) = entered {
        (secret, SecretSource::Entered)
    } else if let Some(secret) = stored_secret(store, master_key, account, client_id, discovered)? {
        (secret, SecretSource::Stored)
    } else if matches!(configured, Some(POST | BASIC)) {
        (
            prompt.client_secret(&account.route_key)?,
            SecretSource::Entered,
        )
    } else {
        return Ok(match configured {
            Some(method) => public(method, SecretSource::Unusable),
            None => public(NONE, SecretSource::Absent),
        });
    };
    Ok(StaticClientAuth {
        method: secret_method(
            configured,
            discovered.token_endpoint_auth_methods_supported.as_deref(),
        )?
        .to_owned(),
        secret: Some(secret),
        source,
    })
}

fn public(method: &str, source: SecretSource) -> StaticClientAuth {
    StaticClientAuth {
        secret: None,
        method: method.to_owned(),
        source,
    }
}

/// The secret goes only to the provider it was entered for: a route whose server now names
/// another one needs it entered again.
fn stored_secret(
    store: &Store,
    master_key: &MasterKey,
    account: &AccountRow,
    client_id: &str,
    discovered: &DiscoveredOAuth,
) -> Result<Option<Zeroizing<String>>, CustodyError> {
    // A login held for an unconfirmed move (`custody/moving.rs`) still has the client's secret.
    let sealed = match store.get_secret(account.id)? {
        Some(row) => Some(row.ciphertext),
        None => store.fence_of(account.id)?.map(|held| held.ciphertext),
    };
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    // This login replaces a record that cannot be read, so it does not have to be readable.
    let Ok(raw) = master_key.unseal(&account.id, &sealed) else {
        return Ok(None);
    };
    let Ok(tokens) = serde_json::from_slice::<OAuthTokenSet>(raw.as_slice()) else {
        return Ok(None);
    };
    let same = tokens.client_id == client_id
        && tokens.issuer == discovered.issuer
        && tokens.token_endpoint == discovered.token_endpoint;
    Ok(tokens.client_secret.map(Zeroizing::new).filter(|_| same))
}

fn secret_method(
    configured: Option<&str>,
    supported: Option<&[String]>,
) -> Result<&'static str, CustodyError> {
    let offers = |method: &str| supported.is_some_and(|s| s.iter().any(|m| m == method));
    match configured {
        Some(POST) => Ok(POST),
        Some(BASIC) => Ok(BASIC),
        Some(other) => Err(CustodyError::OAuth(format!(
            "token_endpoint_auth_method '{other}' is not supported with a client secret (use {POST} or {BASIC})"
        ))),
        None if offers(POST) => Ok(POST),
        // RFC 8414: a server that lists no methods takes HTTP Basic.
        None if offers(BASIC) || supported.is_none() => Ok(BASIC),
        None => Err(CustodyError::OAuth(format!(
            "the provider accepts neither {POST} nor {BASIC}"
        ))),
    }
}

/// Adds `form` and the client's proof of identity to a token request.
pub(crate) fn token_request<'a>(
    request: RequestBuilder,
    mut form: Vec<(&'a str, &'a str)>,
    client_id: &'a str,
    client_secret: Option<&'a str>,
    method: &str,
) -> RequestBuilder {
    match client_secret {
        Some(secret) if method == BASIC => {
            // RFC 6749 section 2.3.1: each half is form-encoded first.
            let secret = form_encode(secret);
            request
                .basic_auth(form_encode(client_id).as_str(), Some(secret.as_str()))
                .form(&form)
        }
        Some(secret) if method != NONE => {
            form.push(("client_id", client_id));
            form.push(("client_secret", secret));
            request.form(&form)
        }
        _ => {
            form.push(("client_id", client_id));
            request.form(&form)
        }
    }
}

fn form_encode(raw: &str) -> Zeroizing<String> {
    Zeroizing::new(url::form_urlencoded::byte_serialize(raw.as_bytes()).collect())
}

/// Reads an `access_token`, which is no login when it is empty.
pub(crate) fn non_empty_token<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let token = String::deserialize(d)?;
    if token.is_empty() {
        return Err(D::Error::custom("empty access_token"));
    }
    Ok(token)
}

/// Reads a part of a token answer that latch can do without, or nothing if it can't be read. The
/// answer may hold the only refresh token that still works, so it must not be lost over this.
fn if_readable<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Ok(serde_json::from_value(Value::deserialize(d)?).unwrap_or_default())
}

/// Reads `expires_in`: seconds, which some providers write as `3600.0` or `"3600"`.
pub(crate) fn lifetime<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Number(n) => n.as_u64().or_else(|| {
            let secs = n.as_f64().filter(|s| *s >= 0.0 && s.fract() == 0.0);
            // One past the largest number there is becomes that.
            secs.map(|secs| secs as u64)
        }),
        Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

/// What a provider answers to a refresh.
#[derive(Deserialize)]
pub(super) struct RefreshResponse {
    #[serde(deserialize_with = "non_empty_token")]
    pub(super) access_token: String,
    pub(super) refresh_token: Option<String>,
    #[serde(default, deserialize_with = "lifetime")]
    pub(super) expires_in: Option<u64>,
    #[serde(default, deserialize_with = "if_readable")]
    pub(super) token_type: Option<String>,
    #[serde(default, deserialize_with = "if_readable")]
    pub(super) scope: Option<String>,
}

/// The tokens alone, from an answer whose other parts can't be read, such as one given twice.
#[derive(Deserialize)]
struct NewTokens {
    #[serde(deserialize_with = "non_empty_token")]
    access_token: String,
    refresh_token: Option<String>,
}

impl RefreshResponse {
    pub(super) fn parse(body: &str) -> serde_json::Result<Self> {
        // A list would be read as the fields in their order, and replace a login that works.
        if !body.trim_start().starts_with('{') {
            return Err(serde_json::Error::custom("not an object"));
        }
        serde_json::from_str(body).or_else(|_| {
            let new: NewTokens = serde_json::from_str(body)?;
            Ok(Self {
                access_token: new.access_token,
                refresh_token: new.refresh_token,
                expires_in: None,
                token_type: None,
                scope: None,
            })
        })
    }
}

/// An error a token endpoint gave as JSON (RFC 6749 section 5.2). Slack answers these with
/// HTTP 200.
#[derive(Deserialize)]
pub(crate) struct TokenError {
    error: String,
    error_description: Option<String>,
    access_token: Option<serde_json::Value>,
}

impl TokenError {
    /// None for an answer with a token in it, whatever else it says: that token may be the
    /// only one left that works.
    pub(crate) fn parse(body: &str) -> Option<Self> {
        serde_json::from_str::<Self>(body).ok().filter(|e| {
            let token = e.access_token.as_ref().and_then(|t| t.as_str());
            token.is_none_or(str::is_empty)
        })
    }

    /// The provider's error code as latch's own list has it, and what is at fault. None for a code
    /// latch doesn't know, which may hold what the provider was sent.
    pub(crate) fn code(&self) -> Option<(&'static str, Fault)> {
        let known = |(code, _): &&(&str, Fault)| self.error.eq_ignore_ascii_case(code);
        CODES.iter().find(known).copied()
    }

    /// The provider's words, without the client's secret or any of `others`, in any form they
    /// were sent in, should it repeat its request.
    pub(crate) fn describe(
        &self,
        client_id: &str,
        client_secret: Option<&str>,
        others: &[&str],
    ) -> String {
        let mut text = self.error.clone();
        if let Some(detail) = &self.error_description {
            text.push_str(": ");
            text.push_str(detail);
        }
        if let Some(secret) = client_secret {
            let pair = Zeroizing::new(format!(
                "{}:{}",
                form_encode(client_id).as_str(),
                form_encode(secret).as_str()
            ));
            let basic = Zeroizing::new(STANDARD.encode(pair.as_bytes()));
            text = text.replace(basic.as_str(), "[redacted]");
        }
        let secrets: Vec<_> = client_secret.iter().chain(others).copied().collect();
        repeated(text, &secrets)
    }
}

/// A provider's `text` as latch repeats it: short, and without `secrets` or control characters.
pub(crate) fn repeated(mut text: String, secrets: &[&str]) -> String {
    let mut secrets = secrets.to_vec();
    // One may be part of another: the rest of that would stay.
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for secret in secrets.into_iter().filter(|s| !s.is_empty()) {
        text = text
            .replace(form_encode(secret).as_str(), "[redacted]")
            .replace(secret, "[redacted]");
    }
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_follows_config_then_metadata_then_rfc_default() {
        let list = |m: &[&str]| m.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            secret_method(Some(BASIC), Some(&list(&[POST]))).unwrap(),
            BASIC
        );
        assert_eq!(
            secret_method(None, Some(&list(&[BASIC, POST]))).unwrap(),
            POST
        );
        assert_eq!(secret_method(None, Some(&list(&[BASIC]))).unwrap(), BASIC);
        assert_eq!(secret_method(None, None).unwrap(), BASIC);
        assert!(secret_method(None, Some(&list(&["private_key_jwt"]))).is_err());
        assert!(secret_method(Some("private_key_jwt"), None).is_err());
    }

    #[test]
    fn a_lifetime_is_read_as_providers_write_it() {
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default, deserialize_with = "lifetime")]
            expires_in: Option<u64>,
        }
        for (raw, secs) in [
            ("3600", Some(3600)),
            ("3600.0", Some(3600)),
            ("3.6e3", Some(3600)),
            ("\"3600\"", Some(3600)),
            ("0", Some(0)),
            ("18446744073709551615", Some(u64::MAX)),
            ("18446744073709551616", Some(u64::MAX)),
            ("1e20", Some(u64::MAX)),
            ("3600.5", None),
            ("-1", None),
            ("null", None),
            ("true", None),
            ("\"\"", None),
            ("\"1 hour\"", None),
            ("[3600]", None),
            ("{\"s\":3600}", None),
        ] {
            let answer = format!(r#"{{"expires_in":{raw}}}"#);
            let read: Answer = serde_json::from_str(&answer).unwrap();
            assert_eq!(read.expires_in, secs, "{raw}");
        }
        assert_eq!(
            serde_json::from_str::<Answer>("{}").unwrap().expires_in,
            None
        );
    }

    #[test]
    fn a_secret_is_suggested_only_where_login_can_send_one() {
        let hint = |source| {
            let refused = CustodyError::OAuth("HTTP 401".to_owned());
            public(NONE, source).explain(refused).to_string()
        };
        assert!(hint(SecretSource::Absent).contains("--client-secret-stdin"));
        assert!(!hint(SecretSource::Unusable).contains("--client-secret-stdin"));
    }

    #[test]
    fn provider_errors_are_repeated_without_the_secret_or_control_characters() {
        let err = TokenError::parse(
            r#"{"error":"invalid_client","error_description":"bad \u001b[31mhush-1"}"#,
        )
        .unwrap();
        assert_eq!(err.code(), Some(("invalid_client", Fault::Login)));
        assert_eq!(
            err.describe("id", Some("hush-1"), &[""]),
            "invalid_client: bad [31m[redacted]"
        );
        // The secret as each way of sending it writes it.
        let echo = STANDARD.encode("id+1:hush%3A1%2F");
        let err = TokenError::parse(&format!(
            r#"{{"error":"bad","error_description":"client_secret=hush%3A1%2F Basic {echo} code=c%2F1"}}"#
        ))
        .unwrap();
        assert_eq!(
            err.describe("id 1", Some("hush:1/"), &["c/1"]),
            "bad: client_secret=[redacted] Basic [redacted] code=[redacted]"
        );
        let err = TokenError::parse(r#"{"error":"no http://a/?k=hush&b=c"}"#).unwrap();
        assert_eq!(
            err.describe("id", Some("hush"), &["http://a/?k=hush&b=c"]),
            "no [redacted]"
        );
        assert!(TokenError::parse(r#"{"error":"","access_token":"at"}"#).is_none());
        assert!(TokenError::parse(r#"{"error":"invalid_grant","access_token":""}"#).is_some());
        assert!(TokenError::parse("<html>").is_none());
        let busy = TokenError::parse(r#"{"ok":false,"error":"ratelimited"}"#).unwrap();
        assert_eq!(busy.code(), Some(("ratelimited", Fault::Unclear)));
    }
}
