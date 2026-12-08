#![no_main]

use latch::hub::dpop::DpopVerifier;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(jwt) = std::str::from_utf8(data) {
        let verifier = DpopVerifier::default();
        let _ = verifier.verify(
            jwt,
            "POST",
            "https://hub.example.com/v1/up/openai/v1/responses",
            "dummy-access-token",
            None,
            1_700_000_000,
        );
    }
});
