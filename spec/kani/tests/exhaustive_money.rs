//! Exhaustive native tests of law 8 at its stated bounds: every amount below
//! 1,000 units, and every currency of 3 or 4 upper-case letters. Tests, not
//! proofs; see `exhaustive.rs`.
//!
//! The formatter splices the currency in and the parser splits it off, so
//! these run every amount with one currency of each length, and every
//! currency with a few amounts, not every pair.

use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use latch_kernel::{
    CurrencyCode, ensure_currency_matches, format_money_micros, parse_money_micros,
};

const MAX_MICROS: u64 = 1_000_000_000;
const PARTS: u64 = 64;

/// Formatting then parsing gives back the amount and the currency.
fn round_trips(micros: u64, currency: &str) {
    let text = format_money_micros(micros, currency);
    let parsed = parse_money_micros(&text).unwrap();
    assert_eq!(parsed.micros, micros, "{text}");
    assert_eq!(
        parsed.currency.as_ref().map(CurrencyCode::as_str),
        Some(currency),
        "{text}"
    );
}

#[test]
#[ignore = "exhaustive: minutes in release"]
fn law8_every_amount_below_1000_units() {
    let seen = AtomicU64::new(0);
    let next = AtomicU64::new(0);
    let workers = thread::available_parallelism().map_or(4, usize::from);
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let part = next.fetch_add(1, Ordering::Relaxed);
                    if part >= PARTS {
                        return;
                    }
                    let (from, to) = (MAX_MICROS * part / PARTS, MAX_MICROS * (part + 1) / PARTS);
                    for micros in from..to {
                        round_trips(micros, if micros % 2 == 0 { "USD" } else { "USDC" });
                    }
                    seen.fetch_add(to - from, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(seen.into_inner(), MAX_MICROS);
}

/// Every string of `len` upper-case letters.
fn currencies(len: u32) -> impl Iterator<Item = String> {
    (0..26u32.pow(len)).map(move |mut n| {
        (0..len)
            .map(|_| {
                let letter = u8::try_from(n % 26).unwrap();
                n /= 26;
                char::from(b'A' + letter)
            })
            .collect()
    })
}

#[test]
#[ignore = "exhaustive: minutes in release"]
fn law8_every_currency_of_3_or_4_letters() {
    let mut last = CurrencyCode::parse("ZZZZZ").unwrap();
    let mut seen = 0;
    for currency in currencies(3).chain(currencies(4)) {
        for micros in [0, 1, 500_000, 1_000_000, 12_345_678, MAX_MICROS - 1] {
            round_trips(micros, &currency);
        }
        let code = CurrencyCode::parse(&currency).unwrap();
        assert!(ensure_currency_matches(Some(&code), &code).is_ok());
        assert!(ensure_currency_matches(Some(&code), &last).is_err());
        assert!(ensure_currency_matches(Some(&last), &code).is_err());
        last = code;
        seen += 1;
    }
    assert_eq!(seen, 26u32.pow(3) + 26u32.pow(4));
}
