//! PQC TLS 1.3 (`rustls` + `aws-lc-rs` `X25519MLKEM768`) over HTTP/2 server & client builders.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use thiserror::Error;

/// Errors returned while constructing TLS 1.3 PQC server or client configurations.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PEM: {0}")]
    Pem(#[from] pem::Error),
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("failed generating dev TLS certificate: {0}")]
    CertGen(String),
    #[error("no valid TLS certificates found in PEM")]
    NoCerts,
    #[error("no valid TLS private key found in PEM")]
    NoPrivateKey,
}

/// Builds a `rustls` `CryptoProvider` backed by `aws-lc-rs` with hybrid post-quantum
/// `X25519MLKEM768` preferred first for TLS 1.3 key exchange.
#[must_use]
pub fn pqc_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

/// Ensures PEM cert & key exist (loading configured paths or generating a persistent
/// self-signed ECDSA P-256 certificate inside `state_dir` for dev/test Hubs).
pub fn load_or_generate_hub_cert(
    state_dir: &Path,
    cert_override: Option<&Path>,
    key_override: Option<&Path>,
    extra_san_host: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
    if let (Some(cert_p), Some(key_p)) = (cert_override, key_override) {
        return Ok((std::fs::read(cert_p)?, std::fs::read(key_p)?));
    }

    let cert_path = state_dir.join("hub-tls.crt");
    let key_path = state_dir.join("hub-tls.key");
    if cert_path.is_file() && key_path.is_file() {
        return Ok((std::fs::read(&cert_path)?, std::fs::read(&key_path)?));
    }

    std::fs::create_dir_all(state_dir)?;
    let mut sans = vec!["localhost".to_owned(), "127.0.0.1".to_owned()];
    if let Some(raw) = extra_san_host
        && let Some(host) = extract_san_host(raw)
        && !sans.iter().any(|s| s == &host)
    {
        sans.push(host);
    }
    let cert =
        rcgen::generate_simple_self_signed(sans).map_err(|e| TlsError::CertGen(e.to_string()))?;
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.key_pair.serialize_pem().into_bytes();

    std::fs::write(&cert_path, &cert_pem)?;
    std::fs::write(&key_path, &key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok((cert_pem, key_pem))
}

/// Builds a TLS 1.3-only `ServerConfig` with `X25519MLKEM768` preferred and ALPN `h2` / `http/1.1`.
pub fn build_hub_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::NoCerts);
    }
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| match e {
            pem::Error::NoItemsFound => TlsError::NoPrivateKey,
            e => TlsError::Pem(e),
        })?;

    let mut cfg = ServerConfig::builder_with_provider(pqc_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3-only `ClientConfig` with `X25519MLKEM768` preferred and ALPN `h2`.
///
/// If `ca_cert_pem` is provided, trusts that CA certificate (used for self-signed / private Hub CAs).
pub fn build_hub_client_config(ca_cert_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, TlsError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_cert_pem {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            return Err(TlsError::NoCerts);
        }
        for cert in certs {
            roots.add(cert)?;
        }
    } else {
        roots.extend(webpki_roots_fallback());
    }

    let mut cfg = ClientConfig::builder_with_provider(pqc_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Extracts a bare DNS hostname or IP literal suitable for an X.509 SAN from
/// `public_url` inputs such as `"https://henny-linux:8443"`, `"100.97.174.14:8443"`, or `"dev.example.com"`.
#[must_use]
pub fn extract_san_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    url::Url::parse(&candidate)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
}

fn webpki_roots_fallback() -> Vec<rustls::pki_types::TrustAnchor<'static>> {
    // Load OS system root certs from common Unix PEM bundles if no custom CA was supplied.
    for path in [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            let mut store = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
                let _ = store.add(cert);
            }
            if !store.is_empty() {
                return store.roots;
            }
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[tokio::test]
    async fn pqc_tls13_negotiates_x25519mlkem768() {
        let dir = std::env::temp_dir().join(format!("latch-tls-test-{}", uuid::Uuid::now_v7()));
        let (cert_pem, key_pem) = load_or_generate_hub_cert(&dir, None, None, None).unwrap();
        let srv_cfg = build_hub_server_config(&cert_pem, &key_pem).unwrap();
        let cli_cfg = build_hub_client_config(Some(&cert_pem)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let acceptor = TlsAcceptor::from(srv_cfg);
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let kx = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            kx
        });

        let connector = TlsConnector::from(cli_cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        let negotiated_kx = srv_task.await.unwrap();
        assert!(
            negotiated_kx.contains("X25519MLKEM768"),
            "expected X25519MLKEM768 hybrid PQC key exchange, got {negotiated_kx}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
