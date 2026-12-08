#![no_main]

use latch_kernel::{decode_lease_chain, encode_lease_chain};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(chain) = decode_lease_chain(data) {
        let reencoded = encode_lease_chain(&chain);
        if let Ok(decoded_again) = decode_lease_chain(&reencoded) {
            assert_eq!(chain, decoded_again);
        }
    }
});
