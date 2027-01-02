//! AWS Signature Version 4 for S3, computed over the exact request latch
//! sends.
//!
//! The request is the kernel's [`UpstreamRequest`]: the route's host and base
//! path, and the caller's path and query unchanged. The URL is rebuilt from
//! those bytes and refused if URL parsing would change any of them, so what
//! policy matched, what is signed and what goes on the wire are one string.
//! Caller credentials never ride along: [`AllowedHeaders::from_caller`] drops
//! them, the kernel refuses presign query parameters, and the headers latch
//! adds replace anything with their names.

use hmac::{Hmac, Mac};
use latch_kernel::{
    AllowedHeaders, HttpMethod, RawPath, RawQuery, RequestError, UpstreamHost, UpstreamRequest,
};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use super::AwsCredentials;

/// The only service this build signs for.
pub const SERVICE: &str = "s3";

/// Caller headers refused before any exchange: a copy source makes S3 read
/// from somewhere the path does not name, and SSE-C keys and MFA codes are
/// caller secrets latch will not carry or log.
const REFUSED_PREFIXES: &[&str] = &[
    "x-amz-copy-source",
    "x-amz-server-side-encryption-customer-",
    "x-amz-mfa",
];

/// Query parameters refused before any exchange: `?delete` (DeleteObjects)
/// names its keys in the body, where path policy cannot see them.
const REFUSED_PARAMS: &[&str] = &["delete"];

/// Response headers an S3 reply keeps; the rest are dropped.
const KEPT_RESPONSE_HEADERS: &[&str] = &[
    "accept-ranges",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-range",
    "content-type",
    "etag",
    "expires",
    "last-modified",
    "x-amz-delete-marker",
    "x-amz-request-id",
    "x-amz-version-id",
];

/// A request ready to send: its URL and every header to set on it.
pub struct SignedRequest {
    pub url: Url,
    pub headers: Vec<(http::HeaderName, http::HeaderValue)>,
}

impl std::fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("SignedRequest")
            .field("url", &self.url.as_str())
            .field("headers", &names)
            .finish()
    }
}

/// What a route sends to: its configured base URL and region.
#[derive(Debug, Clone, Copy)]
pub struct Destination<'a> {
    pub base: &'a Url,
    pub region: &'a str,
}

/// One S3 request, checked and not yet signed. Built before any credential
/// exchange, so a refused request never reaches STS.
pub struct UnsignedRequest<'a> {
    req: UpstreamRequest,
    url: Url,
    region: &'a str,
}

/// Builds one S3 request from the caller's path, query and headers.
///
/// `raw_path` and `raw_query` are the caller's, as received. The path must be
/// one policy can match unchanged: no percent-escapes, `//` or trailing slash
/// (such keys are refused until policy matches raw paths), and the query
/// must not contain `+`, which S3 may read as a space.
pub fn prepare<'a, 'h>(
    dest: Destination<'a>,
    method: HttpMethod,
    raw_path: &str,
    raw_query: Option<&str>,
    caller: impl IntoIterator<Item = (&'h str, &'h [u8])>,
) -> Result<UnsignedRequest<'a>, String> {
    let req = upstream_request(dest.base, method, raw_path, raw_query, caller)?;
    let url = exact_url(dest.base.scheme(), &req)?;
    Ok(UnsignedRequest {
        req,
        url,
        region: dest.region,
    })
}

impl std::fmt::Debug for UnsignedRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsignedRequest")
            .field("url", &self.url.as_str())
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

impl UnsignedRequest<'_> {
    /// Signs the request over `body`, the exact bytes that will be sent.
    pub fn sign(
        self,
        body: &[u8],
        creds: &AwsCredentials,
        now_secs: u64,
    ) -> Result<SignedRequest, String> {
        let req = &self.req;
        let payload = hex(&Sha256::digest(body));
        let headers = sign(
            req,
            &payload,
            &Key {
                access_key_id: &creds.access_key_id,
                secret_access_key: &creds.secret_access_key,
                session_token: Some(&creds.session_token),
            },
            self.region,
            now_secs,
        )?;
        let mut out = Vec::with_capacity(req.headers().len() + headers.len());
        for (name, value) in req
            .headers()
            .iter()
            .chain(headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())))
        {
            let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
            let mut value = http::HeaderValue::from_bytes(value).map_err(|e| e.to_string())?;
            if name == http::header::AUTHORIZATION || name.as_str() == "x-amz-security-token" {
                value.set_sensitive(true);
            }
            out.push((name, value));
        }
        Ok(SignedRequest {
            url: self.url,
            headers: out,
        })
    }
}

/// Destination limits for an AWS route, checked at config load: its url is
/// an S3 endpoint in its own region (path or virtual-hosted style) over
/// HTTPS, or a loopback mock on an `allow_loopback` route.
pub fn validate_destination(
    url: &str,
    region: Option<&str>,
    allow_loopback: bool,
) -> Result<(), String> {
    let region = region.ok_or("aws routes need a region")?;
    super::validate_region(region).map_err(|e| e.to_string())?;
    let u = Url::parse(url).map_err(|e| format!("route url: {e}"))?;
    // The base path is checked as written: parsing would resolve dot
    // segments and keep escapes, so the path sent would differ from it.
    let written = url.split_once("://").map_or(url, |(_, rest)| rest);
    let written_path = written.find('/').map_or("", |i| &written[i..]);
    if written_path
        .bytes()
        .any(|b| matches!(b, b'%' | b'\\') || !b.is_ascii_graphic())
        || written_path.split('/').any(|seg| seg == "." || seg == "..")
        || written_path.contains("//")
        || !matches!(u.scheme(), "https" | "http")
    {
        return Err("route url must be a plain http(s) origin and path".to_owned());
    }
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("route url must be a plain origin and path".to_owned());
    }
    let loopback = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    if allow_loopback && loopback {
        return Ok(());
    }
    let endpoint = format!("{SERVICE}.{region}.amazonaws.com");
    let host = u.host_str().unwrap_or_default();
    let s3 = host == endpoint
        || host
            .strip_suffix(&endpoint)
            .is_some_and(|bucket| bucket.len() > 1 && bucket.ends_with('.'));
    if u.scheme() != "https" || u.port().is_some() || !s3 {
        return Err(format!(
            "route url must be https://{endpoint} or a bucket under it"
        ));
    }
    Ok(())
}

fn upstream_request<'h>(
    base: &Url,
    method: HttpMethod,
    raw_path: &str,
    raw_query: Option<&str>,
    caller: impl IntoIterator<Item = (&'h str, &'h [u8])>,
) -> Result<UpstreamRequest, String> {
    let path = RawPath::parse(raw_path).map_err(|e| e.to_string())?;
    if path.to_canonical().is_none() {
        return Err(
            "AWS routes refuse paths with percent-escapes, '//' or a trailing slash".to_owned(),
        );
    }
    let query = raw_query
        .map(|q| {
            if q.contains('+') {
                return Err("AWS routes refuse '+' in the query; send %20 or %2B".to_owned());
            }
            RawQuery::parse(q).map_err(|e| e.to_string())
        })
        .transpose()?;
    let headers = AllowedHeaders::from_caller(caller).map_err(|e| e.to_string())?;
    if let Some((name, _)) = headers
        .iter()
        .find(|(n, _)| REFUSED_PREFIXES.iter().any(|p| n.starts_with(p)))
    {
        return Err(format!("AWS routes refuse the {name} header"));
    }
    if let Some((name, _)) = headers
        .iter()
        .find(|(n, v)| is_signed_header(n) && !is_printable(v))
    {
        return Err(format!("header {name} is not printable ASCII"));
    }
    if let Some(q) = &query
        && let Some(param) = q.as_str().split('&').find_map(|pair| {
            let name = decode(pair.split_once('=').map_or(pair, |(n, _)| n));
            REFUSED_PARAMS
                .iter()
                .find(|p| p.as_bytes().eq_ignore_ascii_case(&name))
        })
    {
        return Err(format!("AWS routes refuse ?{param}"));
    }
    if !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("route url must be a plain origin and path".to_owned());
    }
    let authority = match (base.host_str(), base.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        (None, _) => return Err("route url has no host".to_owned()),
    };
    let host = UpstreamHost::parse(&authority).map_err(|e| e.to_string())?;
    UpstreamRequest::new(
        method,
        host,
        base.path().strip_suffix('/').unwrap_or(base.path()),
        path,
        query,
        headers,
    )
    .map_err(|e: RequestError| e.to_string())
}

/// The URL for `req`, refused unless parsing keeps its path and query.
fn exact_url(scheme: &str, req: &UpstreamRequest) -> Result<Url, String> {
    let url = Url::parse(&format!(
        "{scheme}://{}{}",
        req.host().as_str(),
        req.path_and_query()
    ))
    .map_err(|e| e.to_string())?;
    if url.path() != req.upstream_path() || url.query() != req.query().map(RawQuery::as_str) {
        return Err("the request cannot be sent unchanged".to_owned());
    }
    Ok(url)
}

/// Signing material. Borrowed so known-answer tests can sign without a
/// session token.
pub(crate) struct Key<'a> {
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
}

/// The headers latch adds, `authorization` last: `x-amz-date`,
/// `x-amz-content-sha256`, `x-amz-security-token` when there is a session.
///
/// Signed: `host`, the ones latch adds, and the forwarded headers
/// [`is_signed_header`] names (S3 requires the `x-amz-*` ones).
pub(crate) fn sign(
    req: &UpstreamRequest,
    payload_sha256: &str,
    key: &Key<'_>,
    region: &str,
    now_secs: u64,
) -> Result<Vec<(String, String)>, String> {
    let amz_date = amz_date(now_secs);
    let mut added = vec![
        ("x-amz-date".to_owned(), amz_date.clone()),
        ("x-amz-content-sha256".to_owned(), payload_sha256.to_owned()),
    ];
    if let Some(token) = key.session_token {
        added.push(("x-amz-security-token".to_owned(), token.to_owned()));
    }
    let mut signed: Vec<(String, Vec<u8>)> =
        vec![("host".to_owned(), req.host().as_str().as_bytes().to_vec())];
    for (name, value) in req.headers().iter() {
        if is_signed_header(name) {
            signed.push((name.to_owned(), value.to_vec()));
        }
    }
    signed.extend(
        added
            .iter()
            .map(|(n, v)| (n.clone(), v.as_bytes().to_vec())),
    );
    let (canonical, signed_names) = canonical_request(
        req.method().as_str(),
        &req.upstream_path(),
        req.query().map(RawQuery::as_str),
        &signed,
        payload_sha256,
    )?;
    let date = amz_date.get(..8).unwrap_or_default();
    let scope = format!("{date}/{region}/{SERVICE}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let signature = hex(&hmac(
        &signing_key(key.secret_access_key, date, region),
        to_sign.as_bytes(),
    ));
    added.push((
        "authorization".to_owned(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={signed_names},Signature={signature}",
            key.access_key_id
        ),
    ));
    Ok(added)
}

/// Forwarded headers covered by the signature: those S3 requires
/// (`x-amz-*`), the body's type and digest, and the range and conditions
/// that change what a read returns or a write replaces.
fn is_signed_header(name: &str) -> bool {
    name.starts_with("x-amz-")
        || matches!(
            name,
            "content-md5"
                | "content-type"
                | "range"
                | "if-range"
                | "if-match"
                | "if-none-match"
                | "if-modified-since"
                | "if-unmodified-since"
        )
}

fn is_printable(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
}

/// Whether an S3 reply keeps this header.
#[must_use]
pub fn keep_s3_response_header(name: &http::HeaderName) -> bool {
    let name = name.as_str();
    KEPT_RESPONSE_HEADERS.contains(&name) || name.starts_with("x-amz-meta-")
}

/// Holds back an OIDC route's error reply body: an S3 error can echo the
/// canonical request, session token included, and a bearer upstream could
/// echo its token. S3 keeps only the error code, a bearer route a fixed
/// message. It runs inside the normal reply stream, so budget settlement,
/// audit and revocation apply as for any reply.
pub struct HeldErrorBody {
    held: Vec<u8>,
    bodyless: bool,
    /// The status for a bearer route's body; `None` for S3.
    bearer: Option<u16>,
    /// Whether the reply says what type its body is.
    typed: bool,
}

impl HeldErrorBody {
    const LIMIT: usize = 64 * 1024;

    /// `None` for a success, which passes through, and for a route that is
    /// neither signed nor given a bearer token by OIDC. A reply that carries
    /// no body (to HEAD, or a 304) stays empty.
    #[must_use]
    pub fn for_reply(
        signed: bool,
        bearer: bool,
        head: bool,
        status: http::StatusCode,
    ) -> Option<Self> {
        (!status.is_success() && (signed || bearer)).then(|| Self {
            held: Vec::new(),
            bodyless: head || status == http::StatusCode::NOT_MODIFIED,
            bearer: (!signed).then_some(status.as_u16()),
            typed: true,
        })
    }

    /// Sends no body at all in place of the upstream one.
    pub(crate) const fn empty() -> Self {
        Self {
            held: Vec::new(),
            bodyless: true,
            bearer: None,
            typed: false,
        }
    }

    /// Whether to drop this upstream header, which describes the body
    /// replaced here.
    #[must_use]
    pub fn drops(&self, name: &http::HeaderName) -> bool {
        use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG};
        [
            CONTENT_ENCODING,
            CONTENT_LENGTH,
            CONTENT_RANGE,
            CONTENT_TYPE,
            ETAG,
        ]
        .contains(name)
    }

    /// The type of the body sent in place of the upstream one.
    #[must_use]
    pub fn content_type(&self) -> Option<http::HeaderValue> {
        let of = if self.bearer.is_some() {
            "application/json"
        } else {
            "application/xml"
        };
        self.typed.then(|| http::HeaderValue::from_static(of))
    }

    /// Keeps at most the first 64 KiB of the upstream body.
    pub fn push(&mut self, chunk: &[u8]) {
        let room = Self::LIMIT.saturating_sub(self.held.len());
        if !self.bodyless && self.bearer.is_none() {
            self.held
                .extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
        }
    }

    /// The body to send in place of the upstream one.
    #[must_use]
    pub fn finish(self) -> bytes::Bytes {
        match (self.bodyless, self.bearer) {
            (true, _) => bytes::Bytes::new(),
            (false, Some(code)) => format!(
                "{{\"error\":{{\"code\":{code},\"message\":\"upstream returned an error; latch withholds its details\"}}}}"
            )
            .into(),
            (false, None) => s3_error_body(&self.held).into(),
        }
    }
}

/// The body latch returns for an S3 error: the error code alone. S3 error
/// bodies can echo the canonical request, session token included.
#[must_use]
pub fn s3_error_body(upstream: &[u8]) -> String {
    let code = std::str::from_utf8(upstream)
        .ok()
        .and_then(|s| s.split_once("<Code>"))
        .and_then(|(_, rest)| rest.split_once("</Code>"))
        .map(|(code, _)| code)
        .filter(|c| !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("UpstreamError");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code><Message>S3 returned an error; latch withholds its details</Message></Error>"
    )
}

/// The S3 canonical request and its `SignedHeaders` list.
///
/// `headers` are lowercase names; repeated names join with `,`, values are
/// trimmed and inner runs of spaces collapse to one.
pub(crate) fn canonical_request(
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(String, Vec<u8>)],
    payload_sha256: &str,
) -> Result<(String, String), String> {
    let mut sorted: Vec<(&str, String)> = Vec::new();
    for (name, value) in headers {
        let value = std::str::from_utf8(value)
            .ok()
            .filter(|v| is_printable(v.as_bytes()))
            .ok_or_else(|| format!("header {name} is not printable ASCII"))?;
        let value = value.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
        match sorted.iter_mut().find(|(n, _)| *n == name.as_str()) {
            Some((_, v)) => {
                v.push(',');
                v.push_str(&value);
            }
            None => sorted.push((name.as_str(), value)),
        }
    }
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let canonical_headers: String = sorted.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let signed_names = sorted.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(";");
    let canonical = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed_names}\n{payload_sha256}",
        uri_encode(&decode(path), false),
        canonical_query(query),
    );
    Ok((canonical, signed_names))
}

/// Each name and value decoded, then encoded, then sorted; a name without
/// `=` gets an empty value (`?acl` signs as `acl=`).
fn canonical_query(query: Option<&str>) -> String {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            (uri_encode(&decode(n), true), uri_encode(&decode(v), true))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// AWS `UriEncode`: every byte but `A-Z a-z 0-9 - . _ ~` as uppercase `%HH`;
/// `/` too when `encode_slash`.
fn uri_encode(bytes: &[u8], encode_slash: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else if b == b'/' && !encode_slash {
            out.push('/');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decodes; a malformed escape stays as it is. Does not read `+`.
fn decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let pair = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (c, pair) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn signing_key(secret: &str, date: &str, region: &str) -> Zeroizing<Vec<u8>> {
    let seed = Zeroizing::new(format!("AWS4{secret}"));
    let mut k = Zeroizing::new(hmac(seed.as_bytes(), date.as_bytes()));
    for part in [region, SERVICE, "aws4_request"] {
        k = Zeroizing::new(hmac(&k, part.as_bytes()));
    }
    k
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        unreachable!("HMAC accepts any key length")
    };
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `YYYYMMDD'T'HHMMSS'Z'` for Unix seconds (UTC).
pub(crate) fn amz_date(secs: u64) -> String {
    let secs = i64::try_from(secs).unwrap_or(i64::MAX);
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Days to civil date, after Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        sod / 3_600,
        sod % 3_600 / 60,
        sod % 60
    )
}

#[cfg(test)]
#[path = "sigv4_tests.rs"]
mod tests;
