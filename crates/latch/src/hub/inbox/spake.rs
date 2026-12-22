//! The verifier half of SEAM's SPAKE2+ pairing (RFC 9383,
//! P256-SHA256-HKDF-SHA256-HMAC-SHA256), as `seam/README.md` defines it.
//!
//! `latch-seam` is not published, so the shipped binary cannot depend on it.
//! This is the same arithmetic as `seam/v1/rust/src/pairing.rs`, verifier
//! side only; the tests below hold it to `seam/v1/fixtures/pairing.json`
//! byte for byte, and the inbox end-to-end test pairs against `latch-seam`'s
//! prover.

use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use p256::elliptic_curve::Group as _;
use p256::elliptic_curve::ops::Reduce as _;
use p256::elliptic_curve::sec1::{FromSec1Point as _, ToSec1Point as _};
use p256::{AffinePoint, ProjectivePoint, Scalar, U256};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// The context every pairing transcript starts with, and the scrypt salt's prefix.
pub(crate) const PAIRING_CONTEXT: &[u8] = b"latch-seam/v1/pairing\0";
const M: [u8; 33] = hex33("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f");
const N: [u8; 33] = hex33("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49");
const SCRYPT_LOG_N: u8 = 15;

/// An uncompressed SEC1 P-256 point.
pub(crate) type Point = [u8; 65];

/// What the verifier keeps from the code: `w0` and `L = w1·P`. The code
/// and `w1` are dropped once these are derived.
pub(crate) struct Registration {
    pub w0: Zeroizing<[u8; 32]>,
    pub l: Point,
}

/// Why a pairing step failed, as SEAM's error tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    BadShare,
    BadConfirmation,
}

impl Fault {
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::BadShare => "auth.bad_share",
            Self::BadConfirmation => "auth.bad_confirmation",
        }
    }
}

/// Stretches the code into the verifier's registration (RFC 9383 section 3.2,
/// with both identities empty, as SEAM fixes it).
pub(crate) fn register(code: &str, pairing_id: &str) -> Option<Registration> {
    let mut password = Vec::with_capacity(code.len() + 24);
    password.extend_from_slice(&u64_le(code.len()));
    password.extend_from_slice(code.as_bytes());
    password.extend_from_slice(&u64_le(0));
    password.extend_from_slice(&u64_le(0));
    let mut salt = PAIRING_CONTEXT.to_vec();
    salt.extend_from_slice(pairing_id.as_bytes());
    let mut out = Zeroizing::new([0u8; 80]);
    let params = scrypt::Params::new(SCRYPT_LOG_N, 8, 1, scrypt::Params::RECOMMENDED_LEN).ok()?;
    scrypt::scrypt(&password, &salt, &params, out.as_mut()).ok()?;
    let w0 = Zeroizing::new(scalar_bytes(&reduce_wide(&out[..40])));
    let w1 = reduce_wide(&out[40..]);
    Some(Registration {
        w0,
        l: encode(&(ProjectivePoint::GENERATOR * w1)),
    })
}

/// The pairing context: generation, pairing ID and both capability lists.
pub(crate) fn context(
    generation: &str,
    pairing_id: &str,
    hello: &[&str],
    share: &[&str],
) -> Vec<u8> {
    let list = |caps: &[&str]| {
        let mut out = Vec::new();
        for c in caps {
            push_field(&mut out, c.as_bytes());
        }
        out
    };
    let mut out = PAIRING_CONTEXT.to_vec();
    push_field(&mut out, generation.as_bytes());
    push_field(&mut out, pairing_id.as_bytes());
    push_field(&mut out, &list(hello));
    push_field(&mut out, &list(share));
    out
}

/// Decodes a 65-byte share: on the curve and not the identity.
pub(crate) fn share(bytes: &[u8]) -> Result<Point, Fault> {
    let point: Point = bytes.try_into().map_err(|_| Fault::BadShare)?;
    decode(&point)?;
    Ok(point)
}

/// The verifier's reply to `shareP`: `shareV`, `confirmV`, and what it keeps
/// to check `confirmP`.
pub(crate) struct Reply {
    pub share_v: Point,
    pub confirm_v: [u8; 32],
    pub k_confirm_p: Zeroizing<[u8; 32]>,
}

/// Computes `shareV = y·P + w0·N`, `Z = y·(X - w0·M)`, `V = y·L` and the
/// transcript keys. `prover_key` and `verifier_key` are raw Ed25519 keys.
pub(crate) fn reply(
    y: &[u8; 32],
    reg: &Registration,
    context: &[u8],
    prover_key: &[u8],
    verifier_key: &[u8],
    share_p: &Point,
) -> Result<Reply, Fault> {
    let w0 = scalar(&reg.w0);
    let y = scalar(y);
    let share_v = encode(&(ProjectivePoint::GENERATOR * y + constant(&N) * w0));
    let x = decode(share_p)?;
    let l = decode(&reg.l)?;
    let z = (x - constant(&M) * w0) * y;
    let v = l * y;
    if bool::from(z.is_identity()) || bool::from(v.is_identity()) {
        return Err(Fault::BadShare);
    }
    let fields: [&[u8]; 10] = [
        context,
        prover_key,
        verifier_key,
        &encode(&constant(&M)),
        &encode(&constant(&N)),
        share_p,
        &share_v,
        &encode(&z),
        &encode(&v),
        reg.w0.as_ref(),
    ];
    let mut transcript = Zeroizing::new(Vec::new());
    for field in fields {
        transcript.extend_from_slice(&u64_le(field.len()));
        transcript.extend_from_slice(field);
    }
    let k_main: [u8; 32] = Sha256::digest(transcript.as_slice()).into();
    let mut confirm = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, &k_main)
        .expand(b"ConfirmationKeys", confirm.as_mut())
        .map_err(|_| Fault::BadConfirmation)?;
    let mut k_confirm_p = Zeroizing::new([0u8; 32]);
    k_confirm_p.copy_from_slice(&confirm[..32]);
    let mut k_confirm_v = Zeroizing::new([0u8; 32]);
    k_confirm_v.copy_from_slice(&confirm[32..]);
    Ok(Reply {
        confirm_v: mac(&k_confirm_v, share_p)?,
        share_v,
        k_confirm_p,
    })
}

/// Checks `confirmP = HMAC(K_confirmP, shareV)` in constant time.
pub(crate) fn check_confirmation(
    key: &[u8; 32],
    share_v: &Point,
    received: &[u8],
) -> Result<(), Fault> {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Fault::BadConfirmation)?;
    hmac.update(share_v);
    hmac.verify_slice(received)
        .map_err(|_| Fault::BadConfirmation)
}

fn mac(key: &[u8; 32], message: &[u8]) -> Result<[u8; 32], Fault> {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Fault::BadConfirmation)?;
    hmac.update(message);
    Ok(hmac.finalize().into_bytes().into())
}

fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn u64_le(n: usize) -> [u8; 8] {
    u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes()
}

fn reduce_wide(bytes: &[u8]) -> Scalar {
    let split = bytes.len().saturating_sub(32);
    let (hi, lo) = bytes.split_at(split);
    let mut hi_padded = [0u8; 32];
    hi_padded[32 - hi.len()..].copy_from_slice(hi);
    let mut lo_padded = [0u8; 32];
    lo_padded[32 - lo.len()..].copy_from_slice(lo);
    let two_256 = Scalar::reduce(&U256::MAX) + Scalar::ONE;
    Scalar::reduce(&U256::from_be_slice(&hi_padded)) * two_256
        + Scalar::reduce(&U256::from_be_slice(&lo_padded))
}

fn scalar(bytes: &[u8; 32]) -> Scalar {
    Scalar::reduce(&U256::from_be_slice(bytes))
}

fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&s.to_bytes());
    out
}

fn encode(point: &ProjectivePoint) -> Point {
    let mut out = [0u8; 65];
    let sec1 = point.to_affine().to_sec1_point(false);
    if sec1.as_bytes().len() == out.len() {
        out.copy_from_slice(sec1.as_bytes());
    }
    out
}

fn decode(point: &Point) -> Result<ProjectivePoint, Fault> {
    let affine = AffinePoint::from_sec1_bytes(point).map_err(|_| Fault::BadShare)?;
    let projective = ProjectivePoint::from(affine);
    if bool::from(projective.is_identity()) {
        return Err(Fault::BadShare);
    }
    Ok(projective)
}

fn constant(compressed: &[u8; 33]) -> ProjectivePoint {
    AffinePoint::from_sec1_bytes(compressed)
        .map(ProjectivePoint::from)
        .unwrap_or(ProjectivePoint::IDENTITY)
}

const fn hex33(text: &str) -> [u8; 33] {
    let bytes = text.as_bytes();
    let mut out = [0u8; 33];
    let mut i = 0;
    while i < 33 {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::Value;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn verifier_reproduces_the_seam_pairing_fixture() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../seam/v1/fixtures/");
        let f: Value =
            serde_json::from_slice(&std::fs::read(format!("{root}pairing.json")).unwrap()).unwrap();
        let keys: Value =
            serde_json::from_slice(&std::fs::read(format!("{root}keys.json")).unwrap()).unwrap();
        let key = |label: &Value| {
            let b64 = keys["keys"][label.as_str().unwrap()]["public_key"]
                .as_str()
                .unwrap();
            URL_SAFE_NO_PAD.decode(b64).unwrap()
        };
        let s = |k: &str| f[k].as_str().unwrap();
        let reg = register(s("code"), s("pairing_id")).unwrap();
        assert_eq!(reg.w0.as_slice(), hex(s("w0")));
        assert_eq!(reg.l.as_slice(), hex(s("registration")));
        let msgs = f["messages"].as_array().unwrap();
        let caps = |m: &Value| -> Vec<String> {
            m["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect()
        };
        let (hello, share_caps) = (caps(&msgs[0]), caps(&msgs[1]));
        let hello: Vec<&str> = hello.iter().map(String::as_str).collect();
        let share_caps: Vec<&str> = share_caps.iter().map(String::as_str).collect();
        let ctx = context("seam/v1", s("pairing_id"), &hello, &share_caps);
        assert_eq!(ctx, hex(s("context")));
        let share_p = share(&hex(s("share_p"))).unwrap();
        let y: [u8; 32] = hex(s("y")).try_into().unwrap();
        let out = reply(
            &y,
            &reg,
            &ctx,
            &key(&f["prover_key"]),
            &key(&f["verifier_key"]),
            &share_p,
        )
        .unwrap();
        assert_eq!(out.share_v.as_slice(), hex(s("share_v")));
        assert_eq!(out.confirm_v.as_slice(), hex(s("confirm_v")));
        assert_eq!(out.k_confirm_p.as_slice(), hex(s("k_confirm_p")));
        let confirm_p = hex(s("confirm_p"));
        check_confirmation(&out.k_confirm_p, &out.share_v, &confirm_p).unwrap();
        let mut wrong = confirm_p.clone();
        wrong[0] ^= 1;
        assert_eq!(
            check_confirmation(&out.k_confirm_p, &out.share_v, &wrong),
            Err(Fault::BadConfirmation)
        );
    }

    #[test]
    fn identity_and_off_curve_shares_are_refused() {
        assert_eq!(share(&[0u8; 65]), Err(Fault::BadShare));
        let mut p = [0u8; 65];
        p[0] = 4;
        p[64] = 1;
        assert_eq!(share(&p), Err(Fault::BadShare));
        assert_eq!(share(&[4u8; 33]), Err(Fault::BadShare));
    }
}
