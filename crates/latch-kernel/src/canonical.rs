//! Canonical HTTP path parsing and `<route>__<tool>` normalization.

use std::borrow::Cow;
use std::fmt;
use thiserror::Error;

/// Maximum byte length of a canonical HTTP path.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum number of path segments in a canonical HTTP path.
pub const MAX_PATH_SEGMENTS: usize = 64;

/// Maximum byte length of a route key.
pub const MAX_ROUTE_KEY_BYTES: usize = 64;

/// Maximum byte length of an MCP tool name.
pub const MAX_TOOL_NAME_BYTES: usize = 128;

/// Wire separator between `<route>` and `<tool>` in aggregated MCP schemas.
pub const TOOL_WIRE_SEPARATOR: &str = "__";

/// Errors produced during canonicalization of paths, routes, or tool names.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CanonicalError {
    #[error("value is empty")]
    Empty,
    #[error("value exceeds maximum length of {max} bytes")]
    TooLong { max: usize },
    #[error("path must start with '/'")]
    MissingLeadingSlash,
    #[error("path exceeds maximum segment count of {max}")]
    TooManySegments { max: usize },
    #[error("path contains disallowed traversal or empty segment")]
    PathTraversal,
    #[error("value contains disallowed character or encoding")]
    InvalidCharacter,
    #[error("unknown HTTP method")]
    UnknownMethod,
    #[error("invalid wire tool id; expected '<route>__<tool>'")]
    InvalidToolId,
}

/// Supported HTTP methods for policy matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl HttpMethod {
    /// Parses an ASCII HTTP method name (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, CanonicalError> {
        if raw.eq_ignore_ascii_case("GET") {
            Ok(Self::Get)
        } else if raw.eq_ignore_ascii_case("HEAD") {
            Ok(Self::Head)
        } else if raw.eq_ignore_ascii_case("POST") {
            Ok(Self::Post)
        } else if raw.eq_ignore_ascii_case("PUT") {
            Ok(Self::Put)
        } else if raw.eq_ignore_ascii_case("PATCH") {
            Ok(Self::Patch)
        } else if raw.eq_ignore_ascii_case("DELETE") {
            Ok(Self::Delete)
        } else if raw.eq_ignore_ascii_case("OPTIONS") {
            Ok(Self::Options)
        } else {
            Err(CanonicalError::UnknownMethod)
        }
    }

    /// Canonical uppercase wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
        }
    }

    /// Returns `true` for safe read-only HTTP methods.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

/// Strictly validated, canonicalized HTTP path.
///
/// Rejects path traversal (`.`, `..`, `%2e`, `%2f`, `%5c`, `\`), double
/// encoding (`%25`), duplicate slashes (`//`), control bytes, whitespace,
/// query strings (`?`), and fragments (`#`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    /// `/`, the prefix of every path.
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    /// Parses and canonicalizes an HTTP path component (without query/fragment).
    pub fn parse(raw: &str) -> Result<Self, CanonicalError> {
        if raw.is_empty() {
            return Err(CanonicalError::Empty);
        }
        if raw.len() > MAX_PATH_BYTES {
            return Err(CanonicalError::TooLong {
                max: MAX_PATH_BYTES,
            });
        }
        let bytes = raw.as_bytes();
        if bytes.first().copied() != Some(b'/') {
            return Err(CanonicalError::MissingLeadingSlash);
        }

        let mut normalized = String::with_capacity(raw.len());
        let mut input = raw.bytes();
        while let Some(b) = input.next() {
            if b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'?' | b'#') {
                return Err(CanonicalError::InvalidCharacter);
            }
            if b == b'%' {
                let hi = input.next().ok_or(CanonicalError::InvalidCharacter)?;
                let lo = input.next().ok_or(CanonicalError::InvalidCharacter)?;
                let decoded = decode_hex_pair(hi, lo).ok_or(CanonicalError::InvalidCharacter)?;
                // Reject double-encoding, control bytes, traversal, and path delimiters.
                if decoded <= 0x20
                    || decoded >= 0x7f
                    || matches!(decoded, b'%' | b'/' | b'\\' | b'.' | b'?' | b'#')
                {
                    return Err(CanonicalError::PathTraversal);
                }
                normalized.push('%');
                normalized.push(char::from(hi.to_ascii_uppercase()));
                normalized.push(char::from(lo.to_ascii_uppercase()));
                continue;
            }
            normalized.push(char::from(b));
        }

        if normalized.contains("//") {
            return Err(CanonicalError::PathTraversal);
        }

        // Strip a single trailing slash on non-root paths for idempotent normalization.
        if normalized.len() > 1 && normalized.ends_with('/') {
            normalized.pop();
        }

        if let Some(tail) = normalized.strip_prefix('/')
            && !tail.is_empty()
        {
            let mut segment_count = 0usize;
            for seg in tail.split('/') {
                segment_count += 1;
                if segment_count > MAX_PATH_SEGMENTS {
                    return Err(CanonicalError::TooManySegments {
                        max: MAX_PATH_SEGMENTS,
                    });
                }
                if seg.is_empty() || seg == "." || seg == ".." {
                    return Err(CanonicalError::PathTraversal);
                }
            }
        }

        Ok(Self(normalized))
    }

    /// Returns the canonical path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path with its escapes decoded, for comparing. Send [`Self::as_str`].
    #[must_use]
    pub fn decoded(&self) -> Cow<'_, str> {
        decode(&self.0)
    }

    /// Segment-boundary prefix match.
    ///
    /// `/v1/users` matches `/v1/users` and `/v1/users/42`, never `/v1/users_admin`.
    /// Escapes compare as what they stand for, as an upstream reads them, so
    /// `/v1/%75sers` matches too. `parse` refuses an escaped `/`, `.` or `%`, so
    /// decoding never moves a segment boundary.
    #[must_use]
    pub fn matches_prefix(&self, prefix: &Self) -> bool {
        if prefix.0 == "/" {
            return true;
        }
        let (path, prefix) = (self.decoded(), prefix.decoded());
        path.strip_prefix(&*prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

/// `path` with its escapes decoded. [`CanonicalPath::parse`] left only
/// well-formed ones, each for a printable ASCII character.
fn decode(path: &str) -> Cow<'_, str> {
    if !path.contains('%') {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    let mut chars = path.bytes();
    while let Some(b) = chars.next() {
        let decoded = if b == b'%' {
            match (chars.next(), chars.next()) {
                (Some(hi), Some(lo)) => decode_hex_pair(hi, lo).unwrap_or(b),
                _ => b,
            }
        } else {
            b
        };
        out.push(char::from(decoded));
    }
    Cow::Owned(out)
}

impl fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated route identifier (e.g., `vertex`, `executor-google`, `openaiDeveloperDocs`).
///
/// ASCII `[A-Za-z0-9_-]`, starting with `[A-Za-z0-9]`, and forbidden from
/// containing `__` or `.` so `<route>__<tool>` wire names remain strictly bijective
/// and LLM-regex safe. A route may end in one `_`; [`ToolId::parse_wire`] handles
/// the `___` that leaves before the tool name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteKey(String);

impl RouteKey {
    /// Parses a canonical route key.
    pub fn parse(raw: &str) -> Result<Self, CanonicalError> {
        if raw.is_empty() {
            return Err(CanonicalError::Empty);
        }
        if raw.len() > MAX_ROUTE_KEY_BYTES {
            return Err(CanonicalError::TooLong {
                max: MAX_ROUTE_KEY_BYTES,
            });
        }
        let bytes = raw.as_bytes();
        if !bytes.first().is_some_and(u8::is_ascii_alphanumeric) {
            return Err(CanonicalError::InvalidCharacter);
        }
        if raw.contains(TOOL_WIRE_SEPARATOR) {
            return Err(CanonicalError::InvalidCharacter);
        }
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err(CanonicalError::InvalidCharacter);
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated route key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RouteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated MCP tool name (no `.` or whitespace; LLM-regex safe `[A-Za-z0-9_-]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToolName(String);

impl ToolName {
    /// Parses a validated MCP tool name.
    pub fn parse(raw: &str) -> Result<Self, CanonicalError> {
        if raw.is_empty() {
            return Err(CanonicalError::Empty);
        }
        if raw.len() > MAX_TOOL_NAME_BYTES {
            return Err(CanonicalError::TooLong {
                max: MAX_TOOL_NAME_BYTES,
            });
        }
        let bytes = raw.as_bytes();
        if !bytes.first().is_some_and(u8::is_ascii_alphanumeric) {
            return Err(CanonicalError::InvalidCharacter);
        }
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err(CanonicalError::InvalidCharacter);
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated tool name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Namespaced MCP tool identifier serialized on the wire as `<route>__<tool>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToolId {
    route: RouteKey,
    tool: ToolName,
}

impl ToolId {
    /// Constructs a namespaced tool identifier from validated parts.
    #[must_use]
    pub const fn new(route: RouteKey, tool: ToolName) -> Self {
        Self { route, tool }
    }

    /// Parses a wire-format `<route>__<tool>` identifier.
    ///
    /// A route never contains `__`, so the first `__` belongs to the separator.
    /// A route may end in one `_` and a tool never starts with `_`, so `a___b`
    /// is route `a_` and tool `b`.
    pub fn parse_wire(wire: &str) -> Result<Self, CanonicalError> {
        let first = wire
            .find(TOOL_WIRE_SEPARATOR)
            .ok_or(CanonicalError::InvalidToolId)?;
        let cut = if wire.as_bytes().get(first + 2) == Some(&b'_') {
            first + 1
        } else {
            first
        };
        let route = RouteKey::parse(&wire[..cut])?;
        let tool = ToolName::parse(&wire[cut + 2..])?;
        Ok(Self { route, tool })
    }

    /// Formats as `<route>__<tool>` (never uses `.`).
    #[must_use]
    pub fn wire_name(&self) -> String {
        format!(
            "{}{}{}",
            self.route.as_str(),
            TOOL_WIRE_SEPARATOR,
            self.tool.as_str()
        )
    }

    /// Returns the route key.
    #[must_use]
    pub const fn route(&self) -> &RouteKey {
        &self.route
    }

    /// Returns the tool name.
    #[must_use]
    pub const fn tool(&self) -> &ToolName {
        &self.tool
    }
}

impl fmt::Display for ToolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}{}", self.route, TOOL_WIRE_SEPARATOR, self.tool)
    }
}

fn decode_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = hex_nibble(hi)?;
    let l = hex_nibble(lo)?;
    Some((h << 4) | l)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
