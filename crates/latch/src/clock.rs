//! Injectable monotonic/wall [`Clock`] abstraction for deterministic TTL, skew, and budget tests.

use std::sync::atomic::{AtomicI64, Ordering};

use crate::custody::oauth::now_unix_ms;

/// Wall-clock time source (milliseconds since Unix epoch).
pub trait Clock: Send + Sync {
    /// Returns current Unix timestamp in milliseconds.
    fn now_ms(&self) -> i64;

    /// Returns current Unix timestamp in whole seconds.
    fn now_secs(&self) -> i64 {
        self.now_ms() / 1_000
    }
}

/// Production OS wall clock backed by `SystemTime::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        now_unix_ms()
    }
}

/// Deterministic controllable clock for zero-sleep unit & simulation tests.
#[derive(Debug)]
pub struct FixedClock {
    now_ms: AtomicI64,
}

impl FixedClock {
    /// Creates a deterministic clock initialized to `initial_ms`.
    #[must_use]
    pub const fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(initial_ms),
        }
    }

    /// Advances the clock forward by `delta_ms` milliseconds.
    pub fn advance_ms(&self, delta_ms: i64) -> i64 {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }

    /// Sets the clock to an exact timestamp.
    pub fn set_ms(&self, ms: i64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_advances_deterministically() {
        let clk = FixedClock::new(1_700_000_000_000);
        assert_eq!(clk.now_secs(), 1_700_000_000);
        clk.advance_ms(3_600_000);
        assert_eq!(clk.now_secs(), 1_700_003_600);
    }
}
