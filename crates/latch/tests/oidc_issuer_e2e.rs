//! A mock cloud provider trusts latch's issuer only through what a real one
//! sees: discovery and the JWKS over HTTPS from the issuer URL. It verifies
//! tokens with its own code and follows a full key rotation.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use latch::custody::crypto::MasterKey;
use latch::hub::tls::{
    build_hub_client_config, build_hub_server_config, load_or_generate_hub_cert,
};
use latch::oidc::{CLOCK_SKEW_SECS, Issuer, IssuerKey, KeyBackend, TOKEN_TTL_SECS, TokenRequest};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const AUDIENCE: &str = "sts.amazonaws.com";
const NOW: u64 = 1_800_000_000;

/// Serves `site` read-only over HTTPS on 127.0.0.1, HTTP/1.1, one request per
/// connection. Returns the issuer URL and the server's certificate.
async fn serve_site(site: PathBuf, tls_dir: &Path) -> (String, Vec<u8>) {
    let (cert, key) = load_or_generate_hub_cert(tls_dir, None, None, None).unwrap();
    let mut config = (*build_hub_server_config(&cert, &key).unwrap()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let site = site.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < 8192 {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&request);
                let path = line.split_whitespace().nth(1).unwrap_or("");
                let file = match path {
                    "/.well-known/openid-configuration" | "/.well-known/jwks.json" => {
                        std::fs::read(site.join(&path[1..])).ok()
                    }
                    _ => None,
                };
                let response = match file {
                    Some(body) => {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&body);
                        r
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = tls.write_all(&response).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (format!("https://localhost:{port}"), cert)
}

/// Verifies tokens the way STS does, from nothing but the issuer URL.
struct MockProvider {
    client: reqwest::Client,
    issuer: String,
    jwks: Value,
    fetches: usize,
}

impl MockProvider {
    fn new(issuer: &str, ca_pem: &[u8]) -> Self {
        let mut config = (*build_hub_client_config(Some(ca_pem)).unwrap()).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(config)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            client,
            issuer: issuer.to_owned(),
            jwks: Value::Null,
            fetches: 0,
        }
    }

    async fn get(&self, url: &str) -> Value {
        let response = self.client.get(url).send().await.unwrap();
        assert!(
            response.status().is_success(),
            "{url}: {}",
            response.status()
        );
        response.json().await.unwrap()
    }

    /// Discovery must name this exact issuer; its `jwks_uri` is fetched again.
    async fn refresh(&mut self) {
        let discovery = self
            .get(&format!("{}/.well-known/openid-configuration", self.issuer))
            .await;
        assert_eq!(discovery["issuer"], self.issuer.as_str());
        assert_eq!(
            discovery["id_token_signing_alg_values_supported"][0],
            "ES256"
        );
        let jwks_uri = discovery["jwks_uri"].as_str().unwrap().to_owned();
        assert!(jwks_uri.starts_with(&self.issuer));
        self.jwks = self.get(&jwks_uri).await;
        self.fetches += 1;
    }

    fn find_key(&self, kid: &str) -> Option<Value> {
        self.jwks["keys"]
            .as_array()?
            .iter()
            .find(|k| k["kid"] == kid)
            .cloned()
    }

    /// Returns the claims, or why the provider refuses the token. An unknown
    /// `kid` triggers one refetch, as providers do.
    async fn verify(&mut self, token: &str, now: u64) -> Result<Value, String> {
        let mut parts = token.split('.');
        let (Some(h), Some(c), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("not a JWS".to_owned());
        };
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        let kid = header["kid"].as_str().unwrap().to_owned();
        let jwk = match self.find_key(&kid) {
            Some(jwk) => jwk,
            None => {
                self.refresh().await;
                self.find_key(&kid)
                    .ok_or_else(|| format!("unknown kid {kid}"))?
            }
        };
        let mut point = vec![4u8];
        point.extend(URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap());
        point.extend(URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap());
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(
                format!("{h}.{c}").as_bytes(),
                &URL_SAFE_NO_PAD.decode(s).unwrap(),
            )
            .map_err(|_| "bad signature".to_owned())?;
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(c).unwrap()).unwrap();
        if claims["iss"] != self.issuer.as_str() {
            return Err("wrong issuer".to_owned());
        }
        if claims["aud"] != AUDIENCE {
            return Err("wrong audience".to_owned());
        }
        let exp = claims["exp"].as_u64().unwrap();
        let nbf = claims["nbf"].as_u64().unwrap();
        if now >= exp || now + CLOCK_SKEW_SECS < nbf {
            return Err("expired".to_owned());
        }
        Ok(claims)
    }
}

fn mint(issuer: &Issuer, master: &MasterKey, lease: &str, now: u64) -> String {
    let request = TokenRequest {
        grant: "ci-deploy",
        audience: AUDIENCE,
        lease_id: lease,
    };
    issuer.mint(master, &request, now).unwrap().to_string()
}

fn kid_of(token: &str) -> String {
    let header = token.split('.').next().unwrap();
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

/// One CLI-style step: lock the state, load it, change it, save it.
fn step<T>(state: &Path, f: impl FnOnce(&mut Issuer) -> T) -> T {
    let lock = Issuer::lock(state).unwrap();
    let mut issuer = lock.load().unwrap().unwrap();
    let out = f(&mut issuer);
    lock.save(&issuer).unwrap();
    out
}

fn load(state: &Path) -> Issuer {
    Issuer::load(state).unwrap().unwrap()
}

#[tokio::test]
async fn provider_trusts_the_hosted_issuer_through_a_full_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    let state = dir.path().join("state");
    let (issuer_url, ca) = serve_site(site.clone(), &dir.path().join("tls")).await;
    let master = MasterKey::generate().unwrap();
    let mut provider = MockProvider::new(&issuer_url, &ca);
    let jwks_url = format!("{issuer_url}/.well-known/jwks.json");

    // The first key signs nothing until the host serves it.
    let first = IssuerKey::create(KeyBackend::Software, &master).unwrap();
    let first_kid = first.kid().to_owned();
    let lock = Issuer::lock(&state).unwrap();
    lock.save(&Issuer::new(&issuer_url, "e2e", first, NOW).unwrap())
        .unwrap();
    drop(lock);
    let request = TokenRequest {
        grant: "ci-deploy",
        audience: AUDIENCE,
        lease_id: "lease-0000",
    };
    assert!(load(&state).mint(&master, &request, NOW).is_err());
    step(&state, |i| i.publish(&site, NOW).unwrap());
    let live = provider.get(&jwks_url).await;
    let other = MasterKey::generate().unwrap();
    assert!(step(&state, |i| i.activate(&other, &live, NOW)).is_err());
    assert_eq!(
        step(&state, |i| i.activate(&master, &live, NOW)).unwrap(),
        first_kid
    );
    provider.refresh().await;

    // A token verifies from the hosted files alone and carries the plan's claims.
    let token = mint(&load(&state), &master, "lease-0001", NOW);
    let claims = provider.verify(&token, NOW + 1).await.unwrap();
    assert_eq!(claims["sub"], "latch:e2e:grant:ci-deploy");
    assert_eq!(claims["latch_lease"], "lease-0001");
    assert!(provider.verify(&token, NOW + TOKEN_TTL_SECS).await.is_err());

    // A prepared key signs nothing and cannot activate before it is live.
    let second = IssuerKey::create(KeyBackend::Software, &master).unwrap();
    let second_kid = second.kid().to_owned();
    step(&state, |i| {
        i.prepare(&master, second, NOW + 10, false).unwrap()
    });
    assert_eq!(
        kid_of(&mint(&load(&state), &master, "lease-0002", NOW + 10)),
        first_kid
    );
    let jwks = provider.jwks.clone();
    assert!(step(&state, |i| i.activate(&master, &jwks, NOW + 10)).is_err());

    // Published but not yet uploaded: the live JWKS still lacks it.
    let staging = dir.path().join("staging");
    step(&state, |i| i.publish(&staging, NOW + 20).unwrap());
    let live = provider.get(&jwks_url).await;
    assert!(step(&state, |i| i.activate(&master, &live, NOW + 20)).is_err());

    // A host serving a tampered JWKS (the new key marked for encryption)
    // cannot complete the rotation.
    step(&state, |i| i.publish(&site, NOW + 25).unwrap());
    let jwks_path = site.join(".well-known/jwks.json");
    let good = std::fs::read(&jwks_path).unwrap();
    let tampered = String::from_utf8(good.clone())
        .unwrap()
        .replace(r#""use": "sig""#, r#""use": "enc""#);
    std::fs::write(&jwks_path, tampered).unwrap();
    let live = provider.get(&jwks_url).await;
    assert!(step(&state, |i| i.activate(&master, &live, NOW + 25)).is_err());
    std::fs::write(&jwks_path, good).unwrap();

    // Uploaded intact: activation succeeds against what the host serves.
    step(&state, |i| i.publish(&site, NOW + 30).unwrap());
    let live = provider.get(&jwks_url).await;
    let old_token = mint(&load(&state), &master, "lease-0003", NOW + 30);
    assert_eq!(
        step(&state, |i| i.activate(&master, &live, NOW + 40)).unwrap(),
        second_kid
    );

    // The provider learns the new key by refetching on an unknown kid, and
    // the old key's last token still verifies until it expires.
    let new_token = mint(&load(&state), &master, "lease-0004", NOW + 40);
    assert_eq!(kid_of(&new_token), second_kid);
    let before = provider.fetches;
    provider.verify(&new_token, NOW + 41).await.unwrap();
    assert_eq!(provider.fetches, before + 1);
    step(&state, |i| i.publish(&site, NOW + 42).unwrap());
    provider.refresh().await;
    provider.verify(&old_token, NOW + 42).await.unwrap();

    // Once every old token has expired, the next publish drops the old key.
    let retired = NOW + 40 + TOKEN_TTL_SECS + CLOCK_SKEW_SECS;
    step(&state, |i| i.publish(&site, retired).unwrap());
    provider.refresh().await;
    assert!(provider.find_key(&first_kid).is_none());
    assert!(provider.find_key(&second_kid).is_some());
    let err = provider.verify(&old_token, NOW + 42).await.unwrap_err();
    assert_eq!(err, format!("unknown kid {first_kid}"));
    provider
        .verify(
            &mint(&load(&state), &master, "lease-0005", retired),
            retired + 1,
        )
        .await
        .unwrap();
}

/// Publishes and activates `issuer`'s first key against its own JWKS.
fn activate_first(issuer: &mut Issuer, master: &MasterKey, site: &Path) {
    issuer.publish(site, NOW).unwrap();
    let live = issuer.jwks(NOW).unwrap();
    issuer.activate(master, &live, NOW).unwrap();
}

#[tokio::test]
async fn provider_refuses_tokens_for_another_audience_or_issuer() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    let (issuer_url, ca) = serve_site(site.clone(), &dir.path().join("tls")).await;
    let master = MasterKey::generate().unwrap();
    let key = IssuerKey::create(KeyBackend::Software, &master).unwrap();
    let same_key = key.clone();
    let mut issuer = Issuer::new(&issuer_url, "e2e", key, NOW).unwrap();
    activate_first(&mut issuer, &master, &site);

    let mut provider = MockProvider::new(&issuer_url, &ca);
    provider.refresh().await;
    let other_aud = issuer
        .mint(
            &master,
            &TokenRequest {
                grant: "ci-deploy",
                audience: "https://iam.googleapis.com/other",
                lease_id: "lease-0001",
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        provider.verify(&other_aud, NOW + 1).await.unwrap_err(),
        "wrong audience"
    );

    // The same key behind another issuer URL: kid and signature match, so
    // only the issuer check can refuse it.
    let mut impostor = Issuer::new("https://localhost:1", "e2e", same_key, NOW).unwrap();
    activate_first(&mut impostor, &master, &dir.path().join("elsewhere"));
    let foreign = mint(&impostor, &master, "lease-0001", NOW);
    assert_eq!(
        provider.verify(&foreign, NOW + 1).await.unwrap_err(),
        "wrong issuer"
    );
}
