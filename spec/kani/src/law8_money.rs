//! Law 8, money formatting is exact, in part: `ensure_currency_matches`
//! accepts a currency and rejects any other. Bounds: currencies of 3 or 4
//! upper-case letters.
//!
//! The rest of the law, that `parse_money_micros(format_money_micros(m, c))`
//! returns `m` and `c`, is not proven: CBMC runs out of memory on either half.
//! `tests/exhaustive_money.rs` tests it on every amount below 1,000 units.

use latch_kernel::{CurrencyCode, ensure_currency_matches};

use crate::sym::{money_proof, text};

/// Any `N` upper-case letters.
fn letters<const N: usize>() -> [u8; N] {
    let out: [u8; N] = kani::any();
    let mut i = 0;
    while i < N {
        kani::assume(out[i].is_ascii_uppercase());
        i += 1;
    }
    out
}

fn eq(a: &[u8], b: &[u8]) -> bool {
    let mut good = a.len() == b.len();
    let mut i = 0;
    while i < a.len() {
        good &= i < b.len() && a[i] == b[i];
        i += 1;
    }
    good
}

/// Two currencies of `A` and `B` letters; returns whether they are the same.
fn currency_must_match<const A: usize, const B: usize>() -> bool {
    let (a, b) = (letters::<A>(), letters::<B>());
    let equal = eq(&a, &b);
    let (Ok(a), Ok(b)) = (CurrencyCode::parse(text(&a)), CurrencyCode::parse(text(&b))) else {
        panic!("3 or 4 upper-case letters are a currency");
    };
    assert!(ensure_currency_matches(Some(&a), &b).is_ok() == equal);
    equal
}

money_proof! { 9, fn law8_currency_must_match_3_3() {
    let equal = currency_must_match::<3, 3>();
    kani::cover!(equal, "the same currency");
    kani::cover!(!equal, "another currency of the same length");
} }
money_proof! { 9, fn law8_currency_must_match_4_4() {
    let equal = currency_must_match::<4, 4>();
    kani::cover!(equal, "the same currency");
    kani::cover!(!equal, "another currency of the same length");
} }
money_proof! { 9, fn law8_currency_must_match_3_4() {
    currency_must_match::<3, 4>();
    kani::cover!(true, "a longer currency");
} }
money_proof! { 9, fn law8_currency_must_match_4_3() {
    currency_must_match::<4, 3>();
    kani::cover!(true, "a shorter currency");
} }
