//! The relay hosts whose keys a person pinned (SEAM C1, the provider channel).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;

use super::key_id;
use crate::store::RelayHost;

/// Reads a relay host's key as it shows it: 32 bytes in base64url. `None` for one the seam would
/// refuse: not the canonical encoding of a point, or of small order, which anyone can sign for.
#[must_use]
pub fn relay_host(text: &str, added_at_ms: i64) -> Option<RelayHost> {
    let public_key: [u8; 32] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
    let key = VerifyingKey::from_bytes(&public_key).ok()?;
    (canonical(&public_key) && !key.is_weak()).then(|| RelayHost {
        kid: key_id(&public_key),
        public_key,
        added_at_ms,
    })
}

/// Whether the encoded y, without the sign bit, is below p = 2^255 - 19. The only other
/// non-canonical encodings are of points of small order.
fn canonical(key: &[u8; 32]) -> bool {
    key[31] & 0x7f != 0x7f || key[1..31].iter().any(|b| *b != 0xff) || key[0] < 0xed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// latch pins exactly the keys the contract takes signatures from.
    #[test]
    fn a_key_is_pinned_only_if_the_contract_accepts_it() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../seam/v1/fixtures/ed25519.json"
        );
        let file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let hex = |s: &str| -> Vec<u8> {
            let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
            (0..s.len()).step_by(2).map(byte).collect()
        };
        let vectors = file["vectors"].as_array().unwrap().iter();
        let mut keys: Vec<Vec<u8>> = vectors.map(|v| hex(v["key"].as_str().unwrap())).collect();
        // Each y around p, where the last canonical ones are, with both sign bits.
        for low in 0xe0..=0xff_u8 {
            for high in [0x7f, 0xff] {
                let mut key = vec![0xff; 32];
                (key[0], key[31]) = (low, high);
                keys.push(key);
            }
        }
        let mut seen = [0, 0];
        for key in keys {
            let text = URL_SAFE_NO_PAD.encode(&key);
            let theirs = latch_seam::sign::public_key(&text).ok();
            let ours = relay_host(&text, 7);
            seen[usize::from(ours.is_some())] += 1;
            assert_eq!(
                ours.map(|h| (h.kid, h.added_at_ms)),
                theirs.map(|k| (latch_seam::sign::key_id(&k), 7)),
                "{key:x?}"
            );
        }
        assert!(seen[0] > 20 && seen[1] > 5, "{seen:?}");
        for text in [
            "",
            "c9PTXRESByL3b",
            "c9PTXRESByL3b-gtfdlPQ3ymQY65N8ivte1EF4MnndI=",
        ] {
            assert_eq!(relay_host(text, 7), None);
        }
    }
}
