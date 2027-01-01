//! The issuer's ES256 (P-256) signing key, separate from every Ed25519 key.
//!
//! On a Mac with a Secure Enclave the key is created there with no
//! user-presence requirement, so it signs unattended and can never be
//! extracted. Elsewhere it is a software key sealed under the master key,
//! which lives in the Keychain on macOS and in a `0600` file on Linux.

use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::OidcError;
use crate::custody::crypto::MasterKey;

/// Length of an uncompressed SEC1 P-256 point (`0x04 || x || y`).
const POINT_LEN: usize = 65;

/// Length of an ES256 JWS signature (`r || s`).
pub const SIGNATURE_LEN: usize = 64;

/// Where an issuer key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyBackend {
    /// Secure Enclave key, stored as CryptoKit's wrapped `dataRepresentation`.
    Enclave,
    /// Software key, stored as PKCS#8 sealed under the master key.
    Software,
}

impl fmt::Display for KeyBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enclave => "secure enclave",
            Self::Software => "software, sealed by the master key",
        })
    }
}

/// One issuer signing key: its public half, and the wrapped or sealed
/// private half, which is never usable outside this machine's custody.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerKey {
    kid: String,
    backend: KeyBackend,
    /// Base64 of the uncompressed public point.
    public: String,
    /// Base64 of the Enclave-wrapped key or the sealed PKCS#8.
    material: String,
}

impl fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerKey")
            .field("kid", &self.kid)
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

impl IssuerKey {
    /// Creates a key in `backend`. A Secure Enclave key is test-signed once
    /// before it is accepted.
    pub fn create(backend: KeyBackend, master: &MasterKey) -> Result<Self, OidcError> {
        match backend {
            KeyBackend::Software => {
                let rng = SystemRandom::new();
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| OidcError::Key("P-256 key generation failed".to_owned()))?;
                let pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                        .map_err(|_| OidcError::Key("generated P-256 key is invalid".to_owned()))?;
                let public = pair.public_key().as_ref().to_vec();
                let kid = thumbprint(&public)?;
                let sealed = master.seal(&aad(&kid), pkcs8.as_ref())?;
                Ok(Self {
                    kid,
                    backend,
                    public: STANDARD.encode(public),
                    material: STANDARD.encode(sealed),
                })
            }
            KeyBackend::Enclave => {
                let probe = b"latch oidc issuer key probe";
                let (public, wrapped, sig) = enclave(&[], probe)?;
                verify(&public, probe, &sig)?;
                if wrapped.is_empty() {
                    return Err(OidcError::Key(
                        "Secure Enclave returned no wrapped key".to_owned(),
                    ));
                }
                Ok(Self {
                    kid: thumbprint(&public)?,
                    backend,
                    public: STANDARD.encode(public),
                    material: STANDARD.encode(wrapped),
                })
            }
        }
    }

    /// RFC 7638 JWK thumbprint, used as the JWS `kid`.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    #[must_use]
    pub const fn backend(&self) -> KeyBackend {
        self.backend
    }

    /// Signs `message` (the JWS signing input) and returns `r || s`. Every
    /// signature is checked against the published public key before use, so
    /// a key that no longer loads fails here rather than at the provider.
    pub fn sign(&self, master: &MasterKey, message: &[u8]) -> Result<Vec<u8>, OidcError> {
        let material = decode(&self.material)?;
        let public = self.public_point()?;
        let sig = match self.backend {
            KeyBackend::Software => {
                let pkcs8 = master.unseal(&aad(&self.kid), &material).map_err(|_| {
                    OidcError::Key(format!(
                        "issuer key {} cannot be unsealed with this machine's master key; rotate the issuer key",
                        self.kid
                    ))
                })?;
                let pair =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_slice())
                        .map_err(|_| OidcError::Key("stored issuer key is invalid".to_owned()))?;
                pair.sign(&SystemRandom::new(), message)
                    .map_err(|_| OidcError::Key("ES256 signing failed".to_owned()))?
                    .as_ref()
                    .to_vec()
            }
            KeyBackend::Enclave => {
                let (returned, _, sig) = enclave(&material, message).map_err(|e| {
                    OidcError::Key(format!(
                        "issuer key {} is held by a Secure Enclave this machine cannot use ({e}); \
                         a key restored from another Mac never signs here, so rotate the issuer key",
                        self.kid
                    ))
                })?;
                if returned != public {
                    return Err(OidcError::Key(format!(
                        "Secure Enclave returned a different key for {}",
                        self.kid
                    )));
                }
                sig
            }
        };
        verify(&public, message, &sig).map_err(|_| {
            OidcError::Key(format!(
                "issuer key {} produced a signature its public key rejects; rotate the issuer key",
                self.kid
            ))
        })?;
        Ok(sig)
    }

    /// The public JWK as published in the JWKS.
    pub fn jwk(&self) -> Result<Value, OidcError> {
        let (x, y) = coordinates(&self.public_point()?)?;
        Ok(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
            "kid": self.kid,
            "use": "sig",
            "alg": "ES256",
        }))
    }

    fn public_point(&self) -> Result<Vec<u8>, OidcError> {
        decode(&self.public)
    }
}

/// RFC 7638 thumbprint of a P-256 public key.
pub(crate) fn thumbprint(public: &[u8]) -> Result<String, OidcError> {
    let (x, y) = coordinates(public)?;
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
}

fn coordinates(public: &[u8]) -> Result<(String, String), OidcError> {
    match public {
        [0x04, rest @ ..] if public.len() == POINT_LEN => {
            let (x, y) = rest.split_at(32);
            Ok((URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y)))
        }
        _ => Err(OidcError::Key(
            "issuer public key is not an uncompressed P-256 point".to_owned(),
        )),
    }
}

fn verify(public: &[u8], message: &[u8], sig: &[u8]) -> Result<(), OidcError> {
    if sig.len() != SIGNATURE_LEN {
        return Err(OidcError::Key(
            "ES256 signature has the wrong length".to_owned(),
        ));
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
        .verify(message, sig)
        .map_err(|_| OidcError::Key("ES256 signature does not verify".to_owned()))
}

fn aad(kid: &str) -> Vec<u8> {
    let mut aad = b"oidc-issuer-key v1\0".to_vec();
    aad.extend_from_slice(kid.as_bytes());
    aad
}

fn decode(raw: &str) -> Result<Vec<u8>, OidcError> {
    STANDARD
        .decode(raw)
        .map_err(|_| OidcError::Key("stored issuer key is corrupt".to_owned()))
}

#[cfg(target_os = "macos")]
fn enclave(wrapped: &[u8], message: &[u8]) -> Result<crate::store::presence::Signed, OidcError> {
    crate::store::presence::run_enclave_script(include_str!("issuer.swift"), wrapped, message)?
        .ok_or_else(|| {
            OidcError::Key(
                "Secure Enclave signing failed. Check the Xcode Command Line Tools, or use --key software."
                    .to_owned(),
            )
        })
}

#[cfg(not(target_os = "macos"))]
fn enclave(_: &[u8], _: &[u8]) -> Result<crate::store::presence::Signed, OidcError> {
    Err(OidcError::Key(
        "Secure Enclave keys need macOS; use --key software".to_owned(),
    ))
}
