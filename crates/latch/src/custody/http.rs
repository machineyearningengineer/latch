//! Hardened outbound HTTP client helpers (no redirects, bogon SSRF guard, sensitive headers).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use http::HeaderValue;
use reqwest::redirect::Policy;
use url::Url;

use crate::custody::CustodyError;
use crate::secret::SecretBytes;

/// Builds an outbound `reqwest::Client` that never follows redirects automatically.
pub fn build_safe_client(timeout: Duration) -> Result<reqwest::Client, CustodyError> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .user_agent(format!(
            "{}/{}",
            latch_kernel::brand::APP_NAME,
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .map_err(|e| CustodyError::Http(e.to_string()))
}

/// Like [`build_safe_client`] with no deadline on a whole request; the caller bounds silence.
pub fn build_safe_client_without_deadline() -> Result<reqwest::Client, CustodyError> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!(
            "{}/{}",
            latch_kernel::brand::APP_NAME,
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .map_err(|e| CustodyError::Http(e.to_string()))
}

/// Validates a target URL and resolves its host, rejecting bogon/private/IMDS IPs.
///
/// Set `allow_loopback = true` only for explicitly configured local desktop routes
/// (e.g., `kino` on `http://127.0.0.1:45680/mcp`) or local test fixtures.
pub async fn validate_outbound_url(url: &Url, allow_loopback: bool) -> Result<(), CustodyError> {
    resolve_outbound_url(url, allow_loopback).await.map(|_| ())
}

/// Like [`validate_outbound_url`], returning the addresses it checked, for
/// [`build_pinned_client`].
pub async fn resolve_outbound_url(
    url: &Url,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, CustodyError> {
    let scheme = url.scheme();
    if scheme != "https" && !(allow_loopback && scheme == "http") {
        return Err(CustodyError::SsrfBlocked(format!(
            "disallowed URL scheme '{scheme}'"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| CustodyError::SsrfBlocked("missing host".to_owned()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| CustodyError::SsrfBlocked("missing port".to_owned()))?;

    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| CustodyError::Http(format!("dns lookup failed for {host}: {e}")))?;

    let mut checked = Vec::new();
    for sock_addr in addrs {
        if is_bogon_ip(sock_addr.ip(), allow_loopback) {
            return Err(CustodyError::SsrfBlocked(format!(
                "blocked private/bogon IP {} for host {host}",
                sock_addr.ip()
            )));
        }
        checked.push(sock_addr);
    }
    if checked.is_empty() {
        return Err(CustodyError::SsrfBlocked(format!(
            "no DNS records for {host}"
        )));
    }
    Ok(checked)
}

/// Like [`build_safe_client`], but `host` connects only to `addrs`, the addresses
/// [`resolve_outbound_url`] checked, so a DNS answer that changes after the check is never
/// used.
pub fn build_pinned_client(
    timeout: Duration,
    host: &str,
    addrs: &[SocketAddr],
) -> Result<reqwest::Client, CustodyError> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .resolve_to_addrs(host, addrs)
        .user_agent(format!(
            "{}/{}",
            latch_kernel::brand::APP_NAME,
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .map_err(|e| CustodyError::Http(e.to_string()))
}

/// Constructs an HTTP `Authorization: Bearer ...` header marked `sensitive(true)`
/// so HTTP/2 HPACK never indexes plaintext tokens in its dynamic table.
pub fn sensitive_bearer_header(token: &SecretBytes) -> Result<HeaderValue, CustodyError> {
    let token_str = std::str::from_utf8(token.as_slice())
        .map_err(|_| CustodyError::Crypto("bearer token is not valid UTF-8".to_owned()))?;
    let mut header = HeaderValue::from_str(&format!("Bearer {token_str}"))
        .map_err(|_| CustodyError::Http("invalid bearer header characters".to_owned()))?;
    header.set_sensitive(true);
    Ok(header)
}

/// Returns `true` if `ip` is link-local, IMDS, CGNAT, RFC1918, unspecified, multicast,
/// or loopback (when `!allow_loopback`).
#[must_use]
pub const fn is_bogon_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_bogon_v4(v4, allow_loopback),
        IpAddr::V6(v6) => is_bogon_v6(v6, allow_loopback),
    }
}

const fn is_bogon_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let [a, b, _, _] = ip.octets();
    if a == 127 {
        return !allow_loopback;
    }
    a == 0 // 0.0.0.0/8
        || a == 10 // RFC1918
        || (a == 100 && (b & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT / 100.100.100.100)
        || (a == 169 && b == 254) // link-local / AWS+GCP IMDS 169.254.169.254
        || (a == 172 && (b & 0b1111_0000) == 16) // RFC1918 172.16.0.0/12
        || (a == 192 && b == 168) // RFC1918 192.168.0.0/16
        || a >= 224 // multicast / reserved
}

const fn is_bogon_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return !allow_loopback;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_bogon_v4(v4, allow_loopback);
    }
    let seg0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bogon_classifier_blocks_imds_rfc1918_and_cgnat() {
        assert!(is_bogon_ip(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            false
        ));
        assert!(is_bogon_ip(
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            false
        ));
        assert!(is_bogon_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), false));
        assert!(is_bogon_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)), false));
        assert!(is_bogon_ip(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            false
        ));
        assert!(is_bogon_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), false));
        assert!(!is_bogon_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), true));
        assert!(!is_bogon_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), false));
    }

    #[test]
    fn bearer_header_is_marked_sensitive() {
        let token = SecretBytes::from_vec(b"tok_12345".to_vec());
        let hv = sensitive_bearer_header(&token).unwrap();
        assert!(hv.is_sensitive());
    }
}
