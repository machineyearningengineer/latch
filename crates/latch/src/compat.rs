//! Protocol version negotiation, capability discovery, and forward/backward compatibility helpers.
//!
//! Design rule: binary version skew (`0.1.0` vs `0.1.1` vs `0.2.0`) NEVER breaks communication on
//! its own. Peers only fail closed when a major wire protocol generation is unsupported (`426`),
//! a specific capability is absent, a SQLite schema is newer than this binary, or a manifest
//! explicitly declares `min_version` above the running binary.

use http::Response;
use http::header::{HeaderMap, HeaderName, HeaderValue};

/// The form in which `latch mcp serve` hands itself to the next build. A build only takes over
/// from one that writes the form it reads.
pub(crate) const STATE_FORM: u16 = 2;

/// Current Edge <-> Hub wire protocol generation.
pub const HUB_PROTOCOL_VERSION: u16 = 1;
/// Lowest Edge <-> Hub wire protocol generation accepted by this Hub.
pub const HUB_MIN_PROTOCOL_VERSION: u16 = 1;
/// Highest Edge <-> Hub wire protocol generation accepted by this Hub.
pub const HUB_MAX_PROTOCOL_VERSION: u16 = 1;
/// Current local CLI <-> daemon Unix-socket IPC protocol generation.
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// HTTP header carrying the sender's integer protocol generation (`1`).
pub const HEADER_PROTOCOL: &str = "x-latch-protocol";
/// HTTP header carrying the sender's semver binary version (observability only).
pub const HEADER_VERSION: &str = "x-latch-version";

/// HTTP header of a Hub's answer to a request at [`HUB_CALL_PATH`], which says that it knows it.
pub const HEADER_TOOL_RULES: &str = "x-latch-tool-rules";

/// Where a Hub takes requests for an upstream.
pub const HUB_UP_PATH: &str = "/v1/up/";
/// The same for a request that may be a tool call. A Hub up to 0.4.0 holds no raw call to its
/// route's rules. It doesn't know this path either, so it sends such a request nowhere.
pub const HUB_CALL_PATH: &str = "/v1/call/";
/// Where a Hub takes custody pushes.
pub const HUB_PUSH_PATH: &str = "/v1/custody/push";
/// The same for a push with tool rules, which a Hub up to 0.4.0 would drop.
pub const HUB_PUSH_RULES_PATH: &str = "/v1/custody/push-rules";

/// Capabilities advertised by this Hub on `GET /v1/health`.
pub const HUB_FEATURES: &[&str] = &[
    "dpop",
    "spake2",
    "oidc",
    "webhooks",
    "gates",
    "revocations_sse",
    "budget_attenuation",
    "meta_pull",
    "custody_push",
];

/// Returns the running `latch` crate semver string (e.g. `"0.1.1"`).
#[must_use]
pub const fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Validates an incoming `X-Latch-Protocol` header against the Hub's supported range.
///
/// Missing header defaults gracefully to protocol `1` so older clients (`v0.1.0`) and plain
/// health-check probes keep working without friction.
pub fn check_hub_protocol_header(headers: &HeaderMap) -> Result<u16, String> {
    let Some(raw) = headers.get(HEADER_PROTOCOL) else {
        return Ok(HUB_MIN_PROTOCOL_VERSION);
    };
    let text = raw
        .to_str()
        .map_err(|_| "invalid non-ASCII X-Latch-Protocol header".to_owned())?
        .trim();
    let proto: u16 = text
        .parse()
        .map_err(|_| format!("invalid X-Latch-Protocol '{text}' (expected integer)"))?;
    if !(HUB_MIN_PROTOCOL_VERSION..=HUB_MAX_PROTOCOL_VERSION).contains(&proto) {
        return Err(format!(
            "unsupported client protocol v{proto}; hub {} supports protocol v{HUB_MIN_PROTOCOL_VERSION}..=v{HUB_MAX_PROTOCOL_VERSION} (upgrade hub or client)",
            current_version()
        ));
    }
    Ok(proto)
}

/// The version a Hub says it runs in an answer.
pub(crate) fn version_in(headers: &HeaderMap) -> &str {
    let version = headers.get(HEADER_VERSION).and_then(|v| v.to_str().ok());
    version.unwrap_or("an older version")
}

/// Stamps `X-Latch-Protocol` and `X-Latch-Version` onto every outgoing Hub HTTP response.
pub fn stamp_hub_response_headers<B>(resp: &mut Response<B>) {
    let headers = resp.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&HUB_PROTOCOL_VERSION.to_string()) {
        headers.insert(HeaderName::from_static(HEADER_PROTOCOL), val);
    }
    if let Ok(val) = HeaderValue::from_str(current_version()) {
        headers.insert(HeaderName::from_static(HEADER_VERSION), val);
    }
}

/// Stamps default `X-Latch-Protocol` and `X-Latch-Version` onto outgoing Hub client requests
/// without overwriting headers explicitly set by the caller.
pub fn stamp_client_request_headers(headers: &mut HeaderMap) {
    let proto_name = HeaderName::from_static(HEADER_PROTOCOL);
    if !headers.contains_key(&proto_name)
        && let Ok(val) = HeaderValue::from_str(&HUB_PROTOCOL_VERSION.to_string())
    {
        headers.insert(proto_name, val);
    }
    let ver_name = HeaderName::from_static(HEADER_VERSION);
    if !headers.contains_key(&ver_name)
        && let Ok(val) = HeaderValue::from_str(current_version())
    {
        headers.insert(ver_name, val);
    }
}

/// Parses a `MAJOR.MINOR.PATCH` semver string (ignoring optional leading `v` and pre-release/build tags).
#[must_use]
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let stripped = raw.trim().trim_start_matches('v');
    let core = stripped.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Enforces an optional explicit `min_version` requirement declared in a config or repo manifest.
pub fn check_min_version(source: &str, required: &str) -> Result<(), String> {
    let Some(req) = parse_semver(required) else {
        return Err(format!(
            "{source}: invalid min_version '{required}' (expected MAJOR.MINOR.PATCH)"
        ));
    };
    let Some(cur) = parse_semver(current_version()) else {
        return Ok(());
    };
    if cur < req {
        return Err(format!(
            "{source} requires latch >= {required}, but this binary is {} — upgrade latch",
            current_version()
        ));
    }
    Ok(())
}

/// The stricter of two `min_version`s. One that can't be read counts for nothing.
pub(crate) fn newer_min_version(a: Option<String>, b: &Option<String>) -> Option<String> {
    let of = |v: &Option<String>| v.as_deref().and_then(parse_semver);
    if of(b) > of(&a) { b.clone() } else { a }
}

/// Finds unknown top-level keys in a TOML document without failing deserialization.
#[must_use]
pub fn find_unknown_toml_keys(raw: &str, allowed_keys: &[&str]) -> Vec<String> {
    let Ok(val) = toml::from_str::<toml::Value>(raw) else {
        return Vec::new();
    };
    let Some(table) = val.as_table() else {
        return Vec::new();
    };
    table
        .keys()
        .filter(|k| !allowed_keys.contains(&k.as_str()))
        .cloned()
        .collect()
}

/// Emits non-fatal stderr warnings for unknown top-level TOML keys (catches typos while preserving
/// forward compatibility when sharing config across newer/older binaries).
pub fn warn_unknown_toml_keys(source: &str, raw: &str, allowed_keys: &[&str]) {
    for key in find_unknown_toml_keys(raw, allowed_keys) {
        eprintln!(
            "warning: unknown key '{key}' in {source} (ignored; check spelling or upgrade latch)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_header_defaults_to_v1_when_absent_and_rejects_unsupported_major() {
        let empty = HeaderMap::new();
        assert_eq!(check_hub_protocol_header(&empty).ok(), Some(1));

        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(
            HeaderName::from_static(HEADER_PROTOCOL),
            HeaderValue::from_static("1"),
        );
        assert_eq!(check_hub_protocol_header(&ok_headers).ok(), Some(1));

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            HeaderName::from_static(HEADER_PROTOCOL),
            HeaderValue::from_static("99"),
        );
        let err = check_hub_protocol_header(&bad_headers)
            .err()
            .unwrap_or_default();
        assert!(err.contains("unsupported client protocol v99"));
    }

    #[test]
    fn semver_min_version_and_unknown_toml_keys_behave_cleanly() {
        assert_eq!(parse_semver("v0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("1.2.3-rc.1"), Some((1, 2, 3)));
        assert!(check_min_version("latch.toml", "0.1.0").is_ok());
        assert!(check_min_version("latch.toml", "99.0.0").is_err());

        let unknown = find_unknown_toml_keys(
            "routes = {}\nblocked_tool = []\n",
            &["defaults", "routes", "scopes", "profiles", "min_version"],
        );
        assert_eq!(unknown, vec!["blocked_tool".to_owned()]);
    }
}
