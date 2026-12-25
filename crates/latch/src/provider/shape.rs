//! The values every seam message is made of, checked as `seam/v1` states them.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

pub(super) const GENERATION: &str = "seam/v1";

/// Longest line, without its newline (SEAM, Wire).
pub(super) const MAX_LINE: usize = 1024 * 1024;

/// The largest `Uint53`.
pub(super) const MAX_INT: u64 = (1 << 53) - 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Tool {
    name: String,
    version: String,
}

impl Tool {
    pub(super) fn valid(&self) -> bool {
        name(&self.name, 32, lower, |c| lower(c) || digit(c) || c == b'-')
            && name(&self.version, 64, version, version)
    }
}

/// A member that may be absent but not null.
pub(super) fn present<'de, D, T>(from: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(from).map(Some)
}

pub(super) fn lower(c: u8) -> bool {
    c.is_ascii_lowercase()
}

pub(super) fn digit(c: u8) -> bool {
    c.is_ascii_digit()
}

fn version(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b".+-".contains(&c)
}

pub(super) fn opaque(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-".contains(&c)
}

pub(super) fn name(
    text: &str,
    max: usize,
    first: impl Fn(u8) -> bool,
    rest: impl Fn(u8) -> bool,
) -> bool {
    text.len() <= max && text.bytes().next().is_some_and(first) && text.bytes().skip(1).all(rest)
}

pub(super) fn generation(text: &str) -> bool {
    text.strip_prefix("seam/v")
        .is_some_and(|n| name(n, 4, |c| (b'1'..=b'9').contains(&c), digit))
}

/// The `N` bytes of canonical unpadded base64url.
pub(super) fn bytes<const N: usize>(text: &str) -> Option<[u8; N]> {
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

/// Whether `text` is canonical unpadded base64url of `min` to `max` bytes.
pub(super) fn bytes_between(text: &str, min: usize, max: usize) -> bool {
    URL_SAFE_NO_PAD
        .decode(text)
        .is_ok_and(|b| (min..=max).contains(&b.len()))
}

pub(super) fn capabilities(names: &[String]) -> bool {
    list(names, 0, 64, |c| {
        name(c, 64, lower, |c| {
            lower(c) || digit(c) || b"_.-".contains(&c)
        })
    })
}

/// Between `min` and `max` items, each valid and none twice.
pub(super) fn list(items: &[String], min: usize, max: usize, valid: impl Fn(&str) -> bool) -> bool {
    let unique: std::collections::BTreeSet<_> = items.iter().collect();
    (min..=max).contains(&items.len())
        && unique.len() == items.len()
        && items.iter().all(|item| valid(item))
}
