//! RFC 9383-style SPAKE2+ PAKE over Ristretto255 for `code@host` pairing
//! (`latch up 849-201@host`) with 5-minute TTL and strict brute-force rate limits.

use std::collections::BTreeMap;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default 5-minute pairing code TTL (ms).
pub const PAIRING_TTL_MS: i64 = 5 * 60 * 1_000;
/// Maximum failed pairing attempts before a pending code is invalidated.
pub const MAX_PAIRING_ATTEMPTS: u32 = 5;
/// Maximum concurrent active pairing codes held by a Hub (`TIGER_STYLE` bound).
const MAX_PENDING_PAIRINGS: usize = 128;
/// How many wrong codes a Hub takes, over all its open codes, before it closes them.
pub const MAX_UNKNOWN_CODES: u32 = 1_000;

/// Errors returned during SPAKE2+ pairing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpakeError {
    #[error("invalid pairing code format (expected NNN-NNN)")]
    InvalidCodeFormat,
    #[error("pairing session unknown, expired, or exhausted")]
    SessionUnavailable,
    #[error("too many failed pairing attempts")]
    RateLimited,
    #[error("invalid Ristretto255 point in PAKE message")]
    InvalidPoint,
    #[error("SPAKE2+ key confirmation failed")]
    ConfirmationFailed,
    #[error("rng error: {0}")]
    Rng(String),
}

/// Generates a fresh 6-digit `NNN-NNN` pairing code using OS CSPRNG.
pub fn generate_pairing_code() -> Result<String, SpakeError> {
    let mut raw = [0u8; 4];
    getrandom::fill(&mut raw).map_err(|e| SpakeError::Rng(e.to_string()))?;
    let val = u32::from_le_bytes(raw) % 1_000_000;
    Ok(format!("{:03}-{:03}", val / 1_000, val % 1_000))
}

/// Normalizes and validates a `NNN-NNN` (or 6-digit `NNNNNN`) pairing code.
pub fn normalize_pairing_code(raw: &str) -> Result<String, SpakeError> {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() != 6 {
        return Err(SpakeError::InvalidCodeFormat);
    }
    Ok(format!("{}-{}", &digits[..3], &digits[3..]))
}

/// Parses `<code@host[:port]>` into `(normalized_code, host_port)`.
pub fn parse_pair_target(raw: &str) -> Option<(String, String)> {
    let (code_raw, host_raw) = raw.split_once('@')?;
    let code = normalize_pairing_code(code_raw).ok()?;
    let host = host_raw.trim();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some((code, host.to_owned()))
}

/// Derived SPAKE2+ verifier secrets (`w0`, `L = w1 * G`) stored for a pending pairing slot.
#[derive(Clone)]
pub struct SpakeVerifier {
    w0: Scalar,
    l_point: RistrettoPoint,
}

impl SpakeVerifier {
    /// Derives `(w0, w1, L)` from the 6-digit pairing code and domain-separated context.
    #[must_use]
    pub fn from_code(code: &str, context: &[u8]) -> (Scalar, Scalar, Self) {
        let (w0, w1) = derive_w0_w1(code.as_bytes(), context);
        let l_point = w1 * G;
        (w0, w1, Self { w0, l_point })
    }
}

/// Client (Edge) side of a SPAKE2+ pairing handshake.
pub struct SpakeClient {
    context: Vec<u8>,
    w0: Scalar,
    w1: Scalar,
    x: Scalar,
    share_a: [u8; 32],
}

/// Final confirmed session keys produced by both sides of SPAKE2+.
pub struct SpakeSession {
    pub session_key: Zeroizing<[u8; 32]>,
    pub confirm_a: [u8; 32],
    pub confirm_b: [u8; 32],
}

impl SpakeClient {
    /// Starts a client SPAKE2+ exchange, returning the client state and 32-byte `share_a` (`pA`).
    pub fn start(code: &str, context: &[u8]) -> Result<(Self, [u8; 32]), SpakeError> {
        let normalized = normalize_pairing_code(code)?;
        let (w0, w1, _) = SpakeVerifier::from_code(&normalized, context);
        let x = random_scalar()?;
        let p_a = x * G + w0 * generator_m();
        let share_a = p_a.compress().to_bytes();
        Ok((
            Self {
                context: context.to_vec(),
                w0,
                w1,
                x,
                share_a,
            },
            share_a,
        ))
    }

    /// Completes the client side after receiving server `share_b` (`pB`) and `confirm_b`.
    pub fn finish(
        self,
        share_b: &[u8; 32],
        server_confirm_b: &[u8; 32],
    ) -> Result<SpakeSession, SpakeError> {
        let p_b = CompressedRistretto(*share_b)
            .decompress()
            .ok_or(SpakeError::InvalidPoint)?;
        let unblinded_b = p_b - self.w0 * generator_n();
        let z = self.x * unblinded_b;
        let v = self.w1 * unblinded_b;

        let sess = derive_schedule(
            &self.context,
            &self.share_a,
            share_b,
            &z.compress().to_bytes(),
            &v.compress().to_bytes(),
            &self.w0.to_bytes(),
        );
        if !ct_eq(&sess.confirm_b, server_confirm_b) {
            return Err(SpakeError::ConfirmationFailed);
        }
        Ok(sess)
    }
}

/// Server (Hub) pending pairing entry with TTL and brute-force counter.
pub struct PendingPairing {
    pub pair_id: String,
    pub subject: String,
    /// As the operator asked: see `pairing_role`.
    pub role: String,
    pub role_from_config: bool,
    /// The role by `hub.toml` when the code was made, if that was looked up.
    pub listed: Option<String>,
    pub context: Vec<u8>,
    pub verifier: SpakeVerifier,
    pub expires_at_ms: i64,
    pub failed_attempts: u32,
    pub in_flight_confirm_a: Option<[u8; 32]>,
    pub in_flight_key: Option<Zeroizing<[u8; 32]>>,
}

/// Bounded in-memory registry of active Hub pairing codes.
#[derive(Default)]
pub struct PairingRegistry {
    entries: BTreeMap<String, PendingPairing>,
    /// Wrong codes tried since a code was last created with no other open.
    unknown: u32,
    stopped: bool,
}

impl PairingRegistry {
    /// Registers a new pairing slot for a role that is given.
    pub fn create_slot(
        &mut self,
        subject: String,
        role: String,
        hub_pk: &[u8; 32],
        now_ms: i64,
        explicit_code: Option<&str>,
    ) -> Result<(String, String), SpakeError> {
        self.create(subject, (role, false, None), hub_pk, now_ms, explicit_code)
    }

    /// Registers a new pairing slot and returns `(pair_id, 6-digit code)`. With the role go
    /// whether the one in `hub.toml` is preferred when the device pairs, and that one as it is now.
    pub(super) fn create(
        &mut self,
        subject: String,
        (role, role_from_config, listed): (String, bool, Option<String>),
        hub_pk: &[u8; 32],
        now_ms: i64,
        explicit_code: Option<&str>,
    ) -> Result<(String, String), SpakeError> {
        self.prune_expired(now_ms);
        if self.entries.len() >= MAX_PENDING_PAIRINGS
            && let Some(oldest) = self.entries.keys().next().cloned()
        {
            self.entries.remove(&oldest);
        }

        let code = match explicit_code {
            Some(c) => normalize_pairing_code(c)?,
            None => generate_pairing_code()?,
        };
        let pair_id = pairing_slot_id(&code, hub_pk);
        let context = pairing_context(hub_pk);
        let (_, _, verifier) = SpakeVerifier::from_code(&code, &context);

        if self.entries.is_empty() {
            (self.unknown, self.stopped) = (0, false);
        }
        self.entries.insert(
            pair_id.clone(),
            PendingPairing {
                pair_id: pair_id.clone(),
                subject,
                role,
                role_from_config,
                listed,
                context,
                verifier,
                expires_at_ms: now_ms + PAIRING_TTL_MS,
                failed_attempts: 0,
                in_flight_confirm_a: None,
                in_flight_key: None,
            },
        );
        Ok((pair_id, code))
    }

    /// Round 1 on Hub: accepts `pair_id` + client `share_a`, returning `(share_b, confirm_b)`.
    pub fn respond_start(
        &mut self,
        pair_id: &str,
        share_a: &[u8; 32],
        now_ms: i64,
    ) -> Result<([u8; 32], [u8; 32]), SpakeError> {
        self.prune_expired(now_ms);
        let Some(entry) = self.entries.get_mut(pair_id) else {
            return Err(self.unknown_code());
        };
        if entry.failed_attempts >= MAX_PAIRING_ATTEMPTS {
            self.entries.remove(pair_id);
            return Err(SpakeError::RateLimited);
        }

        let (share_b, sess) = respond_spake_once(&entry.verifier, &entry.context, share_a)?;
        entry.in_flight_confirm_a = Some(sess.confirm_a);
        entry.in_flight_key = Some(sess.session_key);
        Ok((share_b, sess.confirm_b))
    }

    /// Round 2 on Hub, as `(subject, role, session key)`.
    pub fn verify_finish(
        &mut self,
        pair_id: &str,
        client_confirm_a: &[u8; 32],
        now_ms: i64,
    ) -> Result<(String, String, Zeroizing<[u8; 32]>), SpakeError> {
        let done = self.finish(pair_id, client_confirm_a, now_ms)?;
        let key = done.in_flight_key.ok_or(SpakeError::ConfirmationFailed)?;
        Ok((done.subject, done.role, key))
    }

    /// Round 2 on Hub: verifies client's `confirm_a` and consumes the slot atomically.
    pub(super) fn finish(
        &mut self,
        pair_id: &str,
        client_confirm_a: &[u8; 32],
        now_ms: i64,
    ) -> Result<PendingPairing, SpakeError> {
        self.prune_expired(now_ms);
        let Some(entry) = self.entries.get_mut(pair_id) else {
            return Err(self.unknown_code());
        };
        if entry.failed_attempts >= MAX_PAIRING_ATTEMPTS {
            self.entries.remove(pair_id);
            return Err(SpakeError::RateLimited);
        }
        let Some(expected) = entry.in_flight_confirm_a else {
            entry.failed_attempts += 1;
            return Err(SpakeError::ConfirmationFailed);
        };
        if !ct_eq(&expected, client_confirm_a) {
            entry.failed_attempts += 1;
            let exhausted = entry.failed_attempts >= MAX_PAIRING_ATTEMPTS;
            if exhausted {
                self.entries.remove(pair_id);
                return Err(SpakeError::RateLimited);
            }
            return Err(SpakeError::ConfirmationFailed);
        }

        self.entries
            .remove(pair_id)
            .ok_or(SpakeError::SessionUnavailable)
    }

    /// Whether every open code was closed after [`MAX_UNKNOWN_CODES`] wrong ones, with no new
    /// code since.
    #[must_use]
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// Counts a wrong code, and closes every open one at the limit. With none open there is
    /// nothing to count. The device is told the same either way.
    fn unknown_code(&mut self) -> SpakeError {
        if !self.entries.is_empty() {
            self.unknown += 1;
            if self.unknown >= MAX_UNKNOWN_CODES {
                self.entries.clear();
                self.stopped = true;
                tracing::warn!(
                    "closed every open pairing code after {MAX_UNKNOWN_CODES} wrong ones"
                );
            }
        }
        SpakeError::SessionUnavailable
    }

    fn prune_expired(&mut self, now_ms: i64) {
        self.entries.retain(|_, v| now_ms < v.expires_at_ms);
    }
}

/// Constant-time 32-byte equality check for SPAKE2+ confirmation tags.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_eq(a, b)
}

/// Performs one server-side SPAKE2+ response given a pre-derived [`SpakeVerifier`], domain
/// `context`, and client `share_a`, returning `(share_b, SpakeSession)`.
pub fn respond_spake_once(
    verifier: &SpakeVerifier,
    context: &[u8],
    share_a: &[u8; 32],
) -> Result<([u8; 32], SpakeSession), SpakeError> {
    let p_a = CompressedRistretto(*share_a)
        .decompress()
        .ok_or(SpakeError::InvalidPoint)?;
    let y = random_scalar()?;
    let p_b = y * G + verifier.w0 * generator_n();
    let share_b = p_b.compress().to_bytes();

    let unblinded_a = p_a - verifier.w0 * generator_m();
    let z = y * unblinded_a;
    let v = y * verifier.l_point;

    let sess = derive_schedule(
        context,
        share_a,
        &share_b,
        &z.compress().to_bytes(),
        &v.compress().to_bytes(),
        &verifier.w0.to_bytes(),
    );
    Ok((share_b, sess))
}

/// Computes the deterministic domain-separated SPAKE2+ context bound to the Hub's public key.
#[must_use]
pub fn pairing_context(hub_pk: &[u8; 32]) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(64);
    ctx.extend_from_slice(b"latch-spake2plus-ristretto255-v1\0");
    ctx.extend_from_slice(hub_pk);
    ctx
}

/// Computes a non-reversible lookup slot tag from `(code, hub_pk)` so multiple codes can coexist
/// without sending the raw code over the wire.
#[must_use]
pub fn pairing_slot_id(normalized_code: &str, hub_pk: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"latch-pair-slot-v1\0");
    hasher.update(hub_pk);
    hasher.update(normalized_code.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest.as_bytes()[..16] {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn generator_m() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(b"latch-spake2plus-generator-M-v1")
}

fn generator_n() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(b"latch-spake2plus-generator-N-v1")
}

fn derive_w0_w1(code: &[u8], context: &[u8]) -> (Scalar, Scalar) {
    let mut h0 = Sha512::new();
    h0.update(b"latch-spake2-w0\0");
    h0.update(context);
    h0.update(code);
    let w0 = Scalar::from_hash(h0);

    let mut h1 = Sha512::new();
    h1.update(b"latch-spake2-w1\0");
    h1.update(context);
    h1.update(code);
    let w1 = Scalar::from_hash(h1);
    (w0, w1)
}

fn derive_schedule(
    context: &[u8],
    share_a: &[u8; 32],
    share_b: &[u8; 32],
    z: &[u8; 32],
    v: &[u8; 32],
    w0_bytes: &[u8; 32],
) -> SpakeSession {
    let mut tt = Sha256::new();
    for part in [
        context,
        share_a.as_slice(),
        share_b.as_slice(),
        z.as_slice(),
        v.as_slice(),
        w0_bytes.as_slice(),
    ] {
        tt.update((part.len() as u64).to_le_bytes());
        tt.update(part);
    }
    let transcript = tt.finalize();

    let session_key = Zeroizing::new(hmac_sha256(&transcript, b"latch-spake2-session-key"));
    let k_confirm_a = hmac_sha256(&transcript, b"latch-spake2-confirm-key-a");
    let k_confirm_b = hmac_sha256(&transcript, b"latch-spake2-confirm-key-b");
    let confirm_a = hmac_sha256(&k_confirm_a, share_b);
    let confirm_b = hmac_sha256(&k_confirm_b, share_a);

    SpakeSession {
        session_key,
        confirm_a,
        confirm_b,
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut mac) = HmacSha256::new_from_slice(key) {
        mac.update(data);
        let bytes = mac.finalize().into_bytes();
        out.copy_from_slice(&bytes);
    }
    out
}

fn random_scalar() -> Result<Scalar, SpakeError> {
    let mut wide = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut *wide).map_err(|e| SpakeError::Rng(e.to_string()))?;
    Ok(Scalar::from_bytes_mod_order_wide(&wide))
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spake2_pairing_succeeds_and_wrong_code_fails_and_rate_limits() {
        let hub_pk = [42u8; 32];
        let mut reg = PairingRegistry::default();
        let (pair_id, code) = reg
            .create_slot(
                "alice".to_owned(),
                "member".to_owned(),
                &hub_pk,
                1_000,
                Some("849-201"),
            )
            .unwrap();
        assert_eq!(code, "849-201");

        // Wrong code fails confirmation cleanly.
        let ctx = pairing_context(&hub_pk);
        let (bad_client, bad_share_a) = SpakeClient::start("000-000", &ctx).unwrap();
        let (share_b, confirm_b) = reg.respond_start(&pair_id, &bad_share_a, 1_100).unwrap();
        assert_eq!(
            bad_client.finish(&share_b, &confirm_b).err(),
            Some(SpakeError::ConfirmationFailed)
        );
        // Submitting wrong confirm_a increments rate limit.
        for _ in 0..4 {
            assert_eq!(
                reg.verify_finish(&pair_id, &[0u8; 32], 1_200).err(),
                Some(SpakeError::ConfirmationFailed)
            );
        }
        assert_eq!(
            reg.verify_finish(&pair_id, &[0u8; 32], 1_300).err(),
            Some(SpakeError::RateLimited)
        );

        // Fresh slot with matching code succeeds and derives identical 32-byte session keys.
        let (pair_id2, code2) = reg
            .create_slot(
                "alice".to_owned(),
                "member".to_owned(),
                &hub_pk,
                2_000,
                None,
            )
            .unwrap();
        let (client, share_a) = SpakeClient::start(&code2, &ctx).unwrap();
        let (share_b2, confirm_b2) = reg.respond_start(&pair_id2, &share_a, 2_100).unwrap();
        let client_sess = client.finish(&share_b2, &confirm_b2).unwrap();
        let (subj, role, hub_key) = reg
            .verify_finish(&pair_id2, &client_sess.confirm_a, 2_200)
            .unwrap();
        assert_eq!(subj, "alice");
        assert_eq!(role, "member");
        assert_eq!(*hub_key, *client_sess.session_key);

        // Single-use: second finish fails.
        assert_eq!(
            reg.verify_finish(&pair_id2, &client_sess.confirm_a, 2_300)
                .err(),
            Some(SpakeError::SessionUnavailable)
        );
    }

    #[test]
    fn open_codes_close_after_1000_wrong_ones() {
        let hub_pk = [42u8; 32];
        let mut reg = PairingRegistry::default();
        let (_, share_a) = SpakeClient::start("000-000", &pairing_context(&hub_pk)).unwrap();
        let open = |reg: &mut PairingRegistry, now| {
            let (bob, member) = ("bob".to_owned(), "member".to_owned());
            reg.create_slot(bob, member, &hub_pk, now, None).unwrap().0
        };
        let wrong = |reg: &mut PairingRegistry, tries, now| {
            for n in 0..tries {
                let refused = match n % 2 {
                    0 => reg.respond_start("wrong", &share_a, now).err(),
                    _ => reg.verify_finish("wrong", &[0u8; 32], now).err(),
                };
                assert_eq!(refused, Some(SpakeError::SessionUnavailable));
            }
        };
        // With no code open, nothing counts.
        wrong(&mut reg, 2 * MAX_UNKNOWN_CODES, 1_000);
        assert!(!reg.stopped());

        let first = open(&mut reg, 1_000);
        wrong(&mut reg, 600, 1_100);
        // A second code does not start the count again.
        let second = open(&mut reg, 1_200);
        wrong(&mut reg, 399, 1_300);
        for id in [&first, &second] {
            assert!(reg.respond_start(id, &share_a, 1_400).is_ok());
        }
        wrong(&mut reg, 1, 1_500);
        assert!(reg.stopped());
        for id in [&first, &second] {
            assert!(reg.respond_start(id, &share_a, 1_600).is_err());
        }

        // The next code starts afresh, and so does one created after the last expired.
        let third = open(&mut reg, 2_000);
        assert!(!reg.stopped());
        wrong(&mut reg, 999, 2_100);
        assert!(reg.respond_start(&third, &share_a, 2_200).is_ok());
        let later = 2_000 + PAIRING_TTL_MS;
        let fourth = open(&mut reg, later);
        wrong(&mut reg, 999, later);
        assert!(reg.respond_start(&fourth, &share_a, later).is_ok());
    }
}
