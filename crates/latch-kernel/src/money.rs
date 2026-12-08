//! Exact integer fixed-point money parsing, formatting, and ISO 4217 currency tagging.
//!
//! Zero floating-point arithmetic: all values are represented in integer micro-units
//! (`1.00 = 1_000_000`) to preserve exactness for sub-cent LLM token metering.

use std::fmt;

use thiserror::Error;

/// Sub-minor unit scale (`1.00 = 1_000_000` micro-units).
pub const MICROS_PER_UNIT: u64 = 1_000_000;

/// Errors raised while parsing currency codes or fixed-point monetary amounts.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MoneyError {
    #[error("empty monetary amount")]
    Empty,
    #[error("negative monetary amount is not allowed")]
    Negative,
    #[error("malformed decimal amount '{0}'")]
    InvalidDecimal(String),
    #[error("amount exceeds maximum precision of 6 fractional digits")]
    TooManyFractionalDigits,
    #[error("monetary amount overflows 64-bit micro-unit range")]
    Overflow,
    #[error(
        "invalid currency code '{0}' (expected 3-8 uppercase ASCII letters, e.g. USD, GBP, EUR)"
    )]
    InvalidCurrency(String),
    #[error("conflicting currency specifiers '{0}' and '{1}'")]
    ConflictingCurrency(String, String),
    #[error("currency mismatch: budget uses {budget} but pricing table uses {pricing}")]
    CurrencyMismatch { budget: String, pricing: String },
}

/// Validated ISO 4217 currency code (e.g. `USD`, `GBP`, `EUR`) or custom uppercase unit tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode(String);

impl CurrencyCode {
    /// Default ISO 4217 currency code (`USD`).
    #[must_use]
    pub fn usd() -> Self {
        Self("USD".to_owned())
    }

    /// Parses and normalizes an ISO 4217 currency code or custom 3..=8 uppercase ASCII unit tag.
    pub fn parse(raw: &str) -> Result<Self, MoneyError> {
        let upper = raw.trim().to_ascii_uppercase();
        if !(3..=8).contains(&upper.len()) || !upper.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(MoneyError::InvalidCurrency(raw.trim().to_owned()));
        }
        Ok(Self(upper))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parsed exact integer micro-unit amount with optional explicit currency tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoneyAmount {
    pub micros: u64,
    pub currency: Option<CurrencyCode>,
}

/// Parses a decimal string into exact integer micro-units (`1.00 = 1_000_000`) with zero `f64`.
///
/// Accepted forms:
/// - `"2.50"` (no explicit currency; inherits pricing table currency)
/// - `"$2.50"` (`USD`), `"£2.50"` (`GBP`), `"€2.50"` (`EUR`)
/// - `"2.50 USD"`, `"2.50GBP"`, `"0.000001 EUR"`
/// - `"10"`, `"0"`, `"0.5"`
pub fn parse_money_micros(raw: &str) -> Result<MoneyAmount, MoneyError> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err(MoneyError::Empty);
    }

    let mut prefix_currency: Option<CurrencyCode> = None;
    if let Some(rest) = s.strip_prefix('$') {
        prefix_currency = Some(CurrencyCode("USD".to_owned()));
        s = rest.trim_start();
    } else if let Some(rest) = s.strip_prefix('£') {
        prefix_currency = Some(CurrencyCode("GBP".to_owned()));
        s = rest.trim_start();
    } else if let Some(rest) = s.strip_prefix('€') {
        prefix_currency = Some(CurrencyCode("EUR".to_owned()));
        s = rest.trim_start();
    }

    if s.starts_with('-') {
        return Err(MoneyError::Negative);
    }
    if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }

    // Split numeric prefix from optional trailing currency code (with or without space).
    let suffix_start = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let num_part = s[..suffix_start].trim();
    let suffix_part = s[suffix_start..].trim();

    let suffix_currency = if suffix_part.is_empty() {
        None
    } else {
        Some(CurrencyCode::parse(suffix_part)?)
    };

    let currency = match (prefix_currency, suffix_currency) {
        (Some(a), Some(b)) if a != b => {
            return Err(MoneyError::ConflictingCurrency(
                a.as_str().to_owned(),
                b.as_str().to_owned(),
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if num_part.is_empty() {
        return Err(MoneyError::InvalidDecimal(raw.to_owned()));
    }

    let (whole_str, frac_str) = match num_part.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err(MoneyError::InvalidDecimal(raw.to_owned()));
            }
            (w, f)
        }
        None => (num_part, ""),
    };

    if whole_str.is_empty() && frac_str.is_empty() {
        return Err(MoneyError::InvalidDecimal(raw.to_owned()));
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(MoneyError::InvalidDecimal(raw.to_owned()));
    }
    if frac_str.len() > 6 {
        return Err(MoneyError::TooManyFractionalDigits);
    }

    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str.parse::<u64>().map_err(|_| MoneyError::Overflow)?
    };

    let mut frac: u64 = 0;
    for b in frac_str.bytes() {
        frac = frac * 10 + u64::from(b - b'0');
    }
    let scale = 10u64.pow(u32::try_from(6 - frac_str.len()).unwrap_or(0));
    let frac_micros = frac * scale;

    let micros = whole
        .checked_mul(MICROS_PER_UNIT)
        .and_then(|w| w.checked_add(frac_micros))
        .ok_or(MoneyError::Overflow)?;

    Ok(MoneyAmount { micros, currency })
}

/// Validates that an optional budget currency matches the active pricing table currency.
pub fn ensure_currency_matches(
    budget_currency: Option<&CurrencyCode>,
    pricing_currency: &CurrencyCode,
) -> Result<(), MoneyError> {
    if let Some(bc) = budget_currency
        && bc != pricing_currency
    {
        return Err(MoneyError::CurrencyMismatch {
            budget: bc.as_str().to_owned(),
            pricing: pricing_currency.as_str().to_owned(),
        });
    }
    Ok(())
}

/// Formats exact integer micro-units with ISO currency code (zero float rounding).
#[must_use]
pub fn format_money_micros(micros: u64, currency: &str) -> String {
    let whole = micros / MICROS_PER_UNIT;
    let frac = micros % MICROS_PER_UNIT;
    let frac_full = format!("{frac:06}");
    let trimmed = frac_full.trim_end_matches('0');
    let display_frac = if trimmed.len() < 2 {
        &frac_full[..2]
    } else {
        trimmed
    };
    format!("{whole}.{display_frac} {currency}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_decimal_parsing_and_currency_validation() {
        let a = parse_money_micros("2.50").unwrap();
        assert_eq!(a.micros, 2_500_000);
        assert_eq!(a.currency, None);

        let b = parse_money_micros("$0.10").unwrap();
        assert_eq!(b.micros, 100_000);
        assert_eq!(b.currency, Some(CurrencyCode::usd()));

        let c = parse_money_micros("12.345678 GBP").unwrap();
        assert_eq!(c.micros, 12_345_678);
        assert_eq!(c.currency.unwrap().as_str(), "GBP");

        let d = parse_money_micros("£5").unwrap();
        assert_eq!(d.micros, 5_000_000);
        assert_eq!(d.currency.unwrap().as_str(), "GBP");

        assert_eq!(parse_money_micros("-1.00"), Err(MoneyError::Negative));
        assert_eq!(
            parse_money_micros("1.0000001"),
            Err(MoneyError::TooManyFractionalDigits)
        );
        assert!(matches!(
            parse_money_micros("$2.50 GBP"),
            Err(MoneyError::ConflictingCurrency(_, _))
        ));

        assert_eq!(format_money_micros(2_500_000, "USD"), "2.50 USD");
        assert_eq!(format_money_micros(12_345_678, "GBP"), "12.345678 GBP");
        assert_eq!(format_money_micros(0, "EUR"), "0.00 EUR");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn verify_money_parse_never_panics_and_rejects_negative() {
        let raw: [u8; 8] = kani::any();
        if let Ok(s) = std::str::from_utf8(&raw) {
            let res = parse_money_micros(s);
            if s.trim().starts_with('-') {
                assert!(res.is_err());
            }
        }
    }
}
