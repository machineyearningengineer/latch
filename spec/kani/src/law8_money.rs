//! Law 8, money formatting is exact: `parse_money_micros(format_money_micros(m,
//! c))` returns `m` and `c`, `ensure_currency_matches` accepts `c` and rejects
//! any other currency.
//!
//! The law is split at the text written out digit by digit: `W` whole digits,
//! a point, `F` fraction digits, a space and the currency.
//!
//! 1. `law8_formats_as_written_*`: every amount formats as its digits;
//! 2. `law8_written_parses_exactly_*`: those digits parse to the amount and
//!    the currency;
//! 3. `law8_currency_must_match_*`: a currency matches itself and no other.
//!
//! Bounds: amounts below 1,000 units (`10^9` micros), so 1 to 3 whole digits
//! and 2 to 6 fraction digits; currencies of 3 or 4 upper-case letters. Every
//! length is a constant to CBMC. The unbounded statement is left to Verus.

use latch_kernel::{
    CurrencyCode, ensure_currency_matches, format_money_micros, parse_money_micros,
};

use crate::path_rule::same;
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

/// An amount with `W` whole and `F` fraction digits, as the text the
/// formatter must give for it and as micros. `L = W + 1 + F + 1 + C`.
fn written<const W: usize, const F: usize, const C: usize, const L: usize>(
    currency: &[u8; C],
) -> ([u8; L], u64) {
    assert!(W + F + C + 2 == L);
    let mut out = [b' '; L];
    let mut micros = 0u64;
    let mut i = 0;
    while i < W + F {
        let digit: u8 = kani::any();
        kani::assume(digit <= 9);
        // No leading zero, and no trailing zero past the second decimal.
        kani::assume(!(i == 0 && W > 1 && digit == 0));
        kani::assume(!(i + 1 == W + F && F > 2 && digit == 0));
        out[if i < W { i } else { i + 1 }] = b'0' + digit;
        micros = micros * 10 + u64::from(digit);
        i += 1;
    }
    while i < W + 6 {
        micros *= 10;
        i += 1;
    }
    out[W] = b'.';
    i = 0;
    while i < C {
        out[W + F + 2 + i] = currency[i];
        i += 1;
    }
    (out, micros)
}

fn formats_as_written<const W: usize, const F: usize, const C: usize, const L: usize>() {
    let currency = letters::<C>();
    let (expected, micros) = written::<W, F, C, L>(&currency);
    let formatted = format_money_micros(micros, text(&currency));
    assert!(same(formatted.as_bytes(), &expected));
}

fn written_parses_exactly<const W: usize, const F: usize, const C: usize, const L: usize>() {
    let currency = letters::<C>();
    let (amount, micros) = written::<W, F, C, L>(&currency);
    let parsed = parse_money_micros(text(&amount));
    assert!(parsed.is_ok_and(|p| {
        p.micros == micros
            && p.currency
                .is_some_and(|c| same(c.as_str().as_bytes(), &currency))
    }));
}

macro_rules! amounts {
    ($formats:ident, $parses:ident, $whole:literal, $fraction:literal) => {
        money_proof! { 10, fn $formats() {
            formats_as_written::<$whole, $fraction, 3, { $whole + $fraction + 5 }>();
            formats_as_written::<$whole, $fraction, 4, { $whole + $fraction + 6 }>();
            kani::cover!(true, "an amount of this shape");
        } }
        money_proof! { 16, fn $parses() {
            written_parses_exactly::<$whole, $fraction, 3, { $whole + $fraction + 5 }>();
            written_parses_exactly::<$whole, $fraction, 4, { $whole + $fraction + 6 }>();
            kani::cover!(true, "an amount of this shape");
        } }
    };
}

amounts!(
    law8_formats_as_written_1_2,
    law8_written_parses_exactly_1_2,
    1,
    2
);
amounts!(
    law8_formats_as_written_1_3,
    law8_written_parses_exactly_1_3,
    1,
    3
);
amounts!(
    law8_formats_as_written_1_4,
    law8_written_parses_exactly_1_4,
    1,
    4
);
amounts!(
    law8_formats_as_written_1_5,
    law8_written_parses_exactly_1_5,
    1,
    5
);
amounts!(
    law8_formats_as_written_1_6,
    law8_written_parses_exactly_1_6,
    1,
    6
);
amounts!(
    law8_formats_as_written_2_2,
    law8_written_parses_exactly_2_2,
    2,
    2
);
amounts!(
    law8_formats_as_written_2_3,
    law8_written_parses_exactly_2_3,
    2,
    3
);
amounts!(
    law8_formats_as_written_2_4,
    law8_written_parses_exactly_2_4,
    2,
    4
);
amounts!(
    law8_formats_as_written_2_5,
    law8_written_parses_exactly_2_5,
    2,
    5
);
amounts!(
    law8_formats_as_written_2_6,
    law8_written_parses_exactly_2_6,
    2,
    6
);
amounts!(
    law8_formats_as_written_3_2,
    law8_written_parses_exactly_3_2,
    3,
    2
);
amounts!(
    law8_formats_as_written_3_3,
    law8_written_parses_exactly_3_3,
    3,
    3
);
amounts!(
    law8_formats_as_written_3_4,
    law8_written_parses_exactly_3_4,
    3,
    4
);
amounts!(
    law8_formats_as_written_3_5,
    law8_written_parses_exactly_3_5,
    3,
    5
);
amounts!(
    law8_formats_as_written_3_6,
    law8_written_parses_exactly_3_6,
    3,
    6
);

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
