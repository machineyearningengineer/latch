//! Law 8, money formatting is exact: `parse_money_micros(format_money_micros(m,
//! c))` returns `m` and `c`, `ensure_currency_matches` accepts `c` and rejects
//! any other currency.
//!
//! Bounds: `m` is any amount below `MAX_MICROS`; `c` and the other currency
//! are any 3 to 4 uppercase ASCII letters. Kani does not finish on the whole
//! `u64` range, because it unrolls `core::fmt`'s digit loop symbolically;
//! the unbounded statement is left to the Verus proof (`spec/verus`) or listed
//! as a gap in `spec/kani/README.md`.

use latch_kernel::{
    CurrencyCode, ensure_currency_matches, format_money_micros, parse_money_micros,
};

/// One thousand whole units: every fractional pattern, and whole parts of
/// one to three digits.
const MAX_MICROS: u64 = 1_000_000_000;

fn currency() -> String {
    let len: usize = kani::any();
    kani::assume((3..=4).contains(&len));
    let letters: [u8; 4] = kani::any();
    let mut out = String::with_capacity(4);
    for (i, b) in letters.iter().enumerate() {
        if i < len {
            kani::assume(b.is_ascii_uppercase());
            out.push(char::from(*b));
        }
    }
    out
}

#[kani::proof]
#[kani::unwind(24)]
fn law8_money_decimal_parse_format_exact() {
    let micros: u64 = kani::any();
    kani::assume(micros < MAX_MICROS);
    let cur = currency();
    let parsed = parse_money_micros(&format_money_micros(micros, &cur)).unwrap();
    assert_eq!(parsed.micros, micros);
    assert_eq!(
        parsed.currency.as_ref().map(CurrencyCode::as_str),
        Some(cur.as_str())
    );

    let expected = CurrencyCode::parse(&cur).unwrap();
    assert!(ensure_currency_matches(parsed.currency.as_ref(), &expected).is_ok());
    let other = CurrencyCode::parse(&currency()).unwrap();
    kani::assume(other != expected);
    kani::cover!(micros % 1_000_000 != 0, "a fractional amount");
    kani::cover!(micros >= 100_000_000, "three whole digits");
    assert!(ensure_currency_matches(parsed.currency.as_ref(), &other).is_err());
}
