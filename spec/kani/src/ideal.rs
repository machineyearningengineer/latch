//! Ideal models of the two cryptographic primitives the kernel calls.
//!
//! CBMC cannot finish on Ed25519 curve arithmetic or SHA-512, and BLAKE3's
//! runtime CPU detection is outside what Kani supports. Each harness that
//! reaches them replaces exactly these entry points with stubs:
//!
//! - **Signatures** are an exact ideal (unforgeable) signature scheme: a
//!   public key is the 32 bytes the key was built from; `sign` appends
//!   `(public key, message)` to a log and returns a signature naming the
//!   log entry; `verify_strict` accepts only a signature that names an entry
//!   with the same key and message. Only signatures that were produced verify,
//!   so any law proven here assumes Ed25519 is unforgeable, nothing more.
//! - **Hashing** is an exact random oracle: the stub records every distinct
//!   byte stream fed to BLAKE3 and returns the stream's index in that record.
//!   Equal streams give equal digests and distinct streams give distinct
//!   digests, so it assumes BLAKE3 is collision-free, nothing more.
//!
//! The stubs compare bytes only with slice equality (CBMC's `memcmp`), so a
//! harness bounds `memcmp.0` separately from its other loops.
//!
//! Every byte of kernel code between these calls runs unchanged.

use blake3::{Hash, Hasher};
use ed25519_dalek::{Signature, SignatureError, SigningKey, VerifyingKey};

static mut SIGNED: Vec<([u8; 32], Vec<u8>)> = Vec::new();
static mut STREAM: Vec<u8> = Vec::new();
static mut STREAMS: Vec<Vec<u8>> = Vec::new();

/// Writes `bytes` over the first 32 bytes of `T`'s storage. The stubs read
/// identity back from the same place, so the real field layout never matters.
fn with_identity<T>(bytes: [u8; 32]) -> T {
    assert!(core::mem::size_of::<T>() >= 32);
    // SAFETY: both key types hold only byte arrays and integer limbs, for
    // which all-zero is a valid value, and are at least 32 bytes long.
    let mut value: T = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
    // SAFETY: in bounds (checked above); `[u8; 32]` has alignment 1.
    unsafe { core::ptr::write((&raw mut value).cast::<[u8; 32]>(), bytes) };
    value
}

fn identity<T>(value: &T) -> [u8; 32] {
    // SAFETY: written by `with_identity`; at least 32 bytes long.
    unsafe { core::ptr::read((&raw const *value).cast::<[u8; 32]>()) }
}

/// A signing key whose public key is `seed`. It is never dropped: dropping
/// runs a 32-step `zeroize` loop that costs CBMC time and proves nothing here.
pub fn key(seed: [u8; 32]) -> core::mem::ManuallyDrop<SigningKey> {
    core::mem::ManuallyDrop::new(with_identity(seed))
}

pub fn stub_signing_verifying_key(key: &SigningKey) -> VerifyingKey {
    with_identity(identity(key))
}

pub fn stub_verifying_to_bytes(key: &VerifyingKey) -> [u8; 32] {
    identity(key)
}

pub fn stub_verifying_from_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey, SignatureError> {
    Ok(with_identity(*bytes))
}

pub fn stub_try_sign(key: &SigningKey, message: &[u8]) -> Result<Signature, SignatureError> {
    let pk = identity(key);
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded.
    let log = unsafe { &mut SIGNED };
    let index = log.len();
    assert!(index < 256);
    log.push((pk, message.to_vec()));
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&pk);
    sig[32] = index as u8;
    sig[33] = 1;
    Ok(Signature::from_bytes(&sig))
}

pub fn stub_verify_strict(
    key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), SignatureError> {
    let pk = identity(key);
    let sig = signature.to_bytes();
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded.
    let log = unsafe { &SIGNED };
    let valid = sig[..32] == pk
        && sig[33] == 1
        && sig[34..] == [0u8; 30]
        && log
            .get(usize::from(sig[32]))
            .is_some_and(|(signer, signed)| *signer == pk && signed.as_slice() == message);
    if valid {
        Ok(())
    } else {
        Err(SignatureError::new())
    }
}

pub fn stub_platform_detect() -> blake3::platform::Platform {
    blake3::platform::Platform::Portable
}

pub fn stub_hasher_update<'a>(hasher: &'a mut Hasher, input: &[u8]) -> &'a mut Hasher {
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded.
    unsafe {
        STREAM.extend_from_slice(input)
    };
    hasher
}

pub fn stub_hasher_finalize(_hasher: &Hasher) -> Hash {
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded; one hasher is live at a time.
    let stream = unsafe { core::mem::take(&mut STREAM) };
    record(stream)
}

pub fn stub_hash(input: &[u8]) -> Hash {
    record(input.to_vec())
}

fn record(stream: Vec<u8>) -> Hash {
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded.
    let log = unsafe { &mut STREAMS };
    let index = match log.iter().position(|seen| *seen == stream) {
        Some(index) => index,
        None => {
            log.push(stream);
            log.len() - 1
        }
    };
    assert!(index < 256);
    let mut digest = [0u8; 32];
    digest[0] = index as u8;
    digest[1] = 1;
    Hash::from_bytes(digest)
}

/// Wraps a harness with every stub above.
macro_rules! ideal_crypto {
    ($(#[$meta:meta])* fn $name:ident() $body:block) => {
        #[kani::proof]
        #[kani::stub(ed25519_dalek::SigningKey::verifying_key, crate::ideal::stub_signing_verifying_key)]
        #[kani::stub(ed25519_dalek::VerifyingKey::to_bytes, crate::ideal::stub_verifying_to_bytes)]
        #[kani::stub(ed25519_dalek::VerifyingKey::from_bytes, crate::ideal::stub_verifying_from_bytes)]
        #[kani::stub(ed25519_dalek::VerifyingKey::verify_strict, crate::ideal::stub_verify_strict)]
        #[kani::stub(<ed25519_dalek::SigningKey as ed25519_dalek::Signer<ed25519_dalek::Signature>>::try_sign, crate::ideal::stub_try_sign)]
        #[kani::stub(blake3::platform::Platform::detect, crate::ideal::stub_platform_detect)]
        #[kani::stub(blake3::Hasher::update, crate::ideal::stub_hasher_update)]
        #[kani::stub(blake3::Hasher::finalize, crate::ideal::stub_hasher_finalize)]
        #[kani::stub(blake3::hash, crate::ideal::stub_hash)]
        $(#[$meta])*
        fn $name() $body
    };
}
pub(crate) use ideal_crypto;
