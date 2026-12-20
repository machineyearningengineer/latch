//! Shared shape of one outbound HTTP request: what authorization checks and
//! what request signing (for example AWS SigV4) signs.
//!
//! Unlike [`CanonicalPath`](crate::CanonicalPath), nothing here is rewritten.
//! The path keeps `//`, a trailing slash and the caller's percent-escape case,
//! because those can change which S3 object a path names. Input that an HTTP
//! client would rewrite on the way out (dot segments, characters WHATWG URL
//! parsing percent-encodes) is rejected instead, so the request authorized,
//! the request signed and the request sent stay byte-identical.

use thiserror::Error;

use crate::canonical::{CanonicalPath, HttpMethod, MAX_PATH_BYTES, MAX_PATH_SEGMENTS};

/// Maximum byte length of a raw query string.
pub const MAX_QUERY_BYTES: usize = 8192;

/// Maximum number of `&`-separated query parameters.
pub const MAX_QUERY_PARAMS: usize = 256;

/// Maximum byte length of an upstream host, including an optional `:port`.
pub const MAX_HOST_BYTES: usize = 261;

/// Maximum number of forwarded caller headers.
pub const MAX_HEADERS: usize = 128;

/// Maximum combined byte length of forwarded header names and values.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Header names never forwarded from a caller: credentials (latch injects or
/// signs its own), hop-by-hop transport headers, browser-origin headers and
/// headers that carry signing state.
pub const STRIPPED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-goog-api-key",
    "x-amz-security-token",
    "x-amz-date",
    "x-amz-content-sha256",
    "dpop",
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "origin",
    "referer",
];

/// Header-name prefixes never forwarded from a caller (latch control headers).
pub const STRIPPED_HEADER_PREFIXES: &[&str] = &["x-latch-"];

/// Why a request could not be represented unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RequestError {
    #[error("path is empty")]
    EmptyPath,
    #[error("path must start with '/'")]
    MissingLeadingSlash,
    #[error("path exceeds {max} bytes")]
    PathTooLong { max: usize },
    #[error("path exceeds {max} segments")]
    TooManySegments { max: usize },
    #[error("path contains a character that would be rewritten or is not allowed")]
    PathCharacter,
    #[error("path contains a malformed or disallowed percent-escape")]
    PathEscape,
    #[error("path contains a '.' or '..' segment")]
    DotSegment,
    #[error("base path must be empty or start with '/' and not end with '/'")]
    BasePath,
    #[error("query exceeds {max} bytes")]
    QueryTooLong { max: usize },
    #[error("query exceeds {max} parameters")]
    TooManyQueryParams { max: usize },
    #[error("query contains a character that would be rewritten or is not allowed")]
    QueryCharacter,
    #[error("query contains an empty parameter or name")]
    EmptyQueryParam,
    #[error("upstream host is invalid")]
    Host,
    #[error("header name is invalid")]
    HeaderName,
    #[error("header value contains a control character")]
    HeaderValue,
    #[error("too many headers or header bytes")]
    TooManyHeaders,
}

/// An exact request path, validated so it is sent byte-for-byte as received.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawPath(String);

impl RawPath {
    /// Validates a path without changing a byte of it.
    ///
    /// Accepts RFC 3986 path characters and well-formed `%HH` escapes. Rejects
    /// whitespace, controls, non-ASCII, `?`, `#`, `\`, characters a URL parser
    /// would percent-encode (`"`, `<`, `>`, `` ` ``, `{`, `}`), other
    /// non-RFC 3986 characters (`[`, `]`, `^`, `|`), escapes that decode to a
    /// control byte, `%`, `\` or DEL, and any `.` or `..` segment, including
    /// encoded ones and those formed by an encoded `/`.
    pub fn parse(raw: &str) -> Result<Self, RequestError> {
        if raw.is_empty() {
            return Err(RequestError::EmptyPath);
        }
        if raw.len() > MAX_PATH_BYTES {
            return Err(RequestError::PathTooLong {
                max: MAX_PATH_BYTES,
            });
        }
        let Some(tail) = raw.strip_prefix('/') else {
            return Err(RequestError::MissingLeadingSlash);
        };
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if b == b'%' {
                let decoded = escape_at(bytes, i).ok_or(RequestError::PathEscape)?;
                if decoded < 0x20 || decoded == 0x7f || matches!(decoded, b'%' | b'\\') {
                    return Err(RequestError::PathEscape);
                }
                i += 3;
                continue;
            }
            if !is_path_byte(b) {
                return Err(RequestError::PathCharacter);
            }
            i += 1;
        }
        let mut count = 0usize;
        for segment in tail.split('/') {
            for sub in decode(segment).split(|&b| b == b'/') {
                count += 1;
                if count > MAX_PATH_SEGMENTS {
                    return Err(RequestError::TooManySegments {
                        max: MAX_PATH_SEGMENTS,
                    });
                }
                if sub == b"." || sub == b".." {
                    return Err(RequestError::DotSegment);
                }
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// The path exactly as received.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Percent-decoded segments, split on `/` and on encoded `/` (`%2F`), with
    /// empty segments kept. `/` is `[""]`; `/a//b/` is `["a", "", "b", ""]`.
    ///
    /// Splitting on `%2F` assumes the upstream may decode it to `/`, as S3 does,
    /// so a rule cannot be dodged by encoding a separator.
    #[must_use]
    pub fn segments(&self) -> Vec<Vec<u8>> {
        let tail = self.0.strip_prefix('/').unwrap_or(&self.0);
        tail.split('/')
            .flat_map(|segment| {
                decode(segment)
                    .split(|&b| b == b'/')
                    .map(<[u8]>::to_vec)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Segment-wise prefix match on decoded segments, never collapsing empty
    /// ones: `/b/a` does not match `/b//a`, and `/v1/users` does not match
    /// `/v1/users_admin`. A trailing `/` on `prefix` is ignored, so `/b/` and
    /// `/b` both match `/b/key`; `/` matches every path.
    #[must_use]
    pub fn matches_prefix(&self, prefix: &Self) -> bool {
        let mut want = prefix.segments();
        if want.last().is_some_and(Vec::is_empty) {
            want.pop();
        }
        let have = self.segments();
        have.len() >= want.len() && have.iter().zip(&want).all(|(h, w)| h == w)
    }

    /// The equivalent [`CanonicalPath`], only when canonicalization would not
    /// change a byte. Paths with `//`, a trailing slash, lowercase escapes or
    /// escapes `CanonicalPath` refuses return `None`, so policy written against
    /// `CanonicalPath` denies them rather than matching a rewritten path.
    #[must_use]
    pub fn to_canonical(&self) -> Option<CanonicalPath> {
        CanonicalPath::parse(&self.0)
            .ok()
            .filter(|c| c.as_str() == self.0)
    }
}

/// A raw query string whose parameters keep their order, duplicates and
/// encoding. `?` with nothing after it is an empty query, distinct from no
/// query at all (`Option<RawQuery>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawQuery(String);

/// One query parameter, still percent-encoded as received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryParam<'a> {
    /// Encoded name.
    pub name: &'a str,
    /// Encoded value, or `None` when the parameter had no `=`.
    pub value: Option<&'a str>,
}

impl RawQuery {
    /// Validates a query string (without the leading `?`) unchanged.
    ///
    /// Rejects characters a URL parser would percent-encode in an `http(s)`
    /// query (controls, space, `"`, `#`, `<`, `>`, `'`), other non-RFC 3986
    /// characters, malformed escapes, and empty parameters or names
    /// (`a&&b`, `&a`, `=v`).
    pub fn parse(raw: &str) -> Result<Self, RequestError> {
        if raw.len() > MAX_QUERY_BYTES {
            return Err(RequestError::QueryTooLong {
                max: MAX_QUERY_BYTES,
            });
        }
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if b == b'%' {
                escape_at(bytes, i).ok_or(RequestError::QueryCharacter)?;
                i += 3;
                continue;
            }
            if !is_query_byte(b) {
                return Err(RequestError::QueryCharacter);
            }
            i += 1;
        }
        if !raw.is_empty() {
            let mut count = 0usize;
            for pair in raw.split('&') {
                count += 1;
                if count > MAX_QUERY_PARAMS {
                    return Err(RequestError::TooManyQueryParams {
                        max: MAX_QUERY_PARAMS,
                    });
                }
                if pair.is_empty() || pair.starts_with('=') {
                    return Err(RequestError::EmptyQueryParam);
                }
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// The query exactly as received, without the leading `?`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parameters in the order received, duplicates kept.
    pub fn params(&self) -> impl Iterator<Item = QueryParam<'_>> {
        self.0
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((name, value)) => QueryParam {
                    name,
                    value: Some(value),
                },
                None => QueryParam {
                    name: pair,
                    value: None,
                },
            })
    }
}

/// The upstream host a route sends to, taken from route configuration (never
/// from the caller's `Host` header). Lowercase, with an optional port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpstreamHost {
    authority: String,
    port: Option<u16>,
}

impl UpstreamHost {
    /// Parses `name`, `name:port`, an IPv4 literal or a bracketed IPv6 literal.
    /// ASCII letters are lowercased, as URL parsing does; userinfo is refused.
    pub fn parse(raw: &str) -> Result<Self, RequestError> {
        if raw.is_empty() || raw.len() > MAX_HOST_BYTES {
            return Err(RequestError::Host);
        }
        let lower = raw.to_ascii_lowercase();
        let (name, port) = split_port(&lower)?;
        let valid = if let Some(inner) = name.strip_prefix('[') {
            inner.strip_suffix(']').is_some_and(|v6| {
                v6.contains(':')
                    && v6
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            })
        } else {
            name.len() <= 253
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        };
        if !valid {
            return Err(RequestError::Host);
        }
        Ok(Self {
            authority: lower,
            port,
        })
    }

    /// `host[:port]` as given (lowercased).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.authority
    }

    /// Host name or bracketed IPv6 literal, without the port.
    #[must_use]
    pub fn name(&self) -> &str {
        match self.port {
            Some(_) => self
                .authority
                .rsplit_once(':')
                .map_or(self.authority.as_str(), |(n, _)| n),
            None => &self.authority,
        }
    }

    /// Explicit port, if one was given.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

/// Caller headers that may be forwarded: names lowercased, order and
/// duplicates kept, every name in [`STRIPPED_HEADERS`] or with a prefix in
/// [`STRIPPED_HEADER_PREFIXES`] removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedHeaders(Vec<(String, Vec<u8>)>);

impl AllowedHeaders {
    /// Filters and validates caller headers. A stripped header is dropped; an
    /// invalid name or a value with a control byte other than tab rejects the
    /// whole request.
    pub fn from_caller<'a, I>(headers: I) -> Result<Self, RequestError>
    where
        I: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        let mut kept = Vec::new();
        let mut total = 0usize;
        for (name, value) in headers {
            if name.is_empty() || !name.bytes().all(is_token_byte) {
                return Err(RequestError::HeaderName);
            }
            if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err(RequestError::HeaderValue);
            }
            let lower = name.to_ascii_lowercase();
            if is_stripped_header(&lower) {
                continue;
            }
            total = total
                .saturating_add(lower.len())
                .saturating_add(value.len());
            if kept.len() >= MAX_HEADERS || total > MAX_HEADER_BYTES {
                return Err(RequestError::TooManyHeaders);
            }
            kept.push((lower, value.to_vec()));
        }
        Ok(Self(kept))
    }

    /// Headers in the order received.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_slice()))
    }

    /// Number of forwarded headers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// `true` when no header is forwarded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// `true` when a lowercase header name is never forwarded from a caller.
#[must_use]
pub fn is_stripped_header(lower_name: &str) -> bool {
    STRIPPED_HEADERS.contains(&lower_name)
        || STRIPPED_HEADER_PREFIXES
            .iter()
            .any(|p| lower_name.starts_with(p))
}

/// One outbound HTTP request: method, upstream host and base path from route
/// configuration, the caller's exact path and query, and the caller headers
/// that may be forwarded. Authorization matches it and signing signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRequest {
    method: HttpMethod,
    host: UpstreamHost,
    base_path: String,
    path: RawPath,
    query: Option<RawQuery>,
    headers: AllowedHeaders,
}

impl UpstreamRequest {
    /// Assembles a request. `base_path` is the route's configured path prefix:
    /// empty, or a [`RawPath`]-valid path without a trailing `/`.
    pub fn new(
        method: HttpMethod,
        host: UpstreamHost,
        base_path: &str,
        path: RawPath,
        query: Option<RawQuery>,
        headers: AllowedHeaders,
    ) -> Result<Self, RequestError> {
        if !base_path.is_empty() && (base_path.ends_with('/') || RawPath::parse(base_path).is_err())
        {
            return Err(RequestError::BasePath);
        }
        let joined = base_path.len().saturating_add(path.as_str().len());
        if joined > MAX_PATH_BYTES {
            return Err(RequestError::PathTooLong {
                max: MAX_PATH_BYTES,
            });
        }
        Ok(Self {
            method,
            host,
            base_path: base_path.to_owned(),
            path,
            query,
            headers,
        })
    }

    #[must_use]
    pub const fn method(&self) -> HttpMethod {
        self.method
    }

    #[must_use]
    pub const fn host(&self) -> &UpstreamHost {
        &self.host
    }

    /// Route-relative path, as the caller sent it. Policy matches this.
    #[must_use]
    pub const fn path(&self) -> &RawPath {
        &self.path
    }

    #[must_use]
    pub const fn query(&self) -> Option<&RawQuery> {
        self.query.as_ref()
    }

    #[must_use]
    pub const fn headers(&self) -> &AllowedHeaders {
        &self.headers
    }

    /// Path sent upstream: base path followed by the caller's path.
    #[must_use]
    pub fn upstream_path(&self) -> String {
        format!("{}{}", self.base_path, self.path.as_str())
    }

    /// Path and query sent upstream, e.g. `/v1/x?a=1`.
    #[must_use]
    pub fn path_and_query(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.upstream_path(), q.as_str()),
            None => self.upstream_path(),
        }
    }
}

fn split_port(lower: &str) -> Result<(&str, Option<u16>), RequestError> {
    let port_sep = if lower.starts_with('[') {
        lower.rfind("]:").map(|i| i + 1)
    } else {
        lower.rfind(':')
    };
    let Some(idx) = port_sep else {
        return Ok((lower, None));
    };
    let (name, rest) = lower.split_at(idx);
    let digits = rest.strip_prefix(':').ok_or(RequestError::Host)?;
    if digits.is_empty()
        || digits.len() > 5
        || digits.starts_with('0')
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(RequestError::Host);
    }
    let port = digits.parse::<u16>().map_err(|_| RequestError::Host)?;
    Ok((name, Some(port)))
}

/// RFC 3986 `pchar` plus `/`, excluding `%` (handled as an escape).
const fn is_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
        )
}

/// RFC 3986 query characters, minus `'` (percent-encoded by URL parsing in
/// `http(s)` queries) and `%` (handled as an escape).
const fn is_query_byte(b: u8) -> bool {
    b != b'\'' && (is_path_byte(b) || b == b'?')
}

/// RFC 9110 `tchar`.
const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Decodes the `%HH` escape starting at `i`.
fn escape_at(bytes: &[u8], i: usize) -> Option<u8> {
    let hi = hex_value(*bytes.get(i.checked_add(1)?)?)?;
    let lo = hex_value(*bytes.get(i.checked_add(2)?)?)?;
    Some((hi << 4) | lo)
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes a segment already validated by [`RawPath::parse`].
fn decode(segment: &str) -> Vec<u8> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let Some(d) = escape_at(bytes, i)
        {
            out.push(d);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;
